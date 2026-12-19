// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"net/netip"
	"slices"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

// A zone that fails closed has to keep a connection from starting when the
// daemon is gone. WinDivert cannot do that: it releases whatever it holds when
// the daemon's handle closes. The Windows Filtering Platform can, because its
// filters belong to the system and not to a process.
//
// The daemon puts two filters in front of each connection to such a zone. A
// block filter is persistent: it outlives the daemon, a crash and a restart of
// the computer. A permit filter, in the same sublayer and with a greater
// weight, belongs to a session the daemon holds open, and the system removes
// it when the process ends. While the daemon runs the permit wins and the
// connection reaches WinDivert and the policy. When the daemon is gone only
// the block is left.

// strictRule is one filter's worth of a zone's addresses: the connections of one
// IP version and one transport that start toward one of the ranges, on one of
// the ports. A rule with no ports covers every port.
type strictRule struct {
	// V6 says the rule is for IPv6.
	V6 bool
	// UDP says the rule is for UDP, which carries QUIC, and not for TCP.
	UDP      bool
	Prefixes []netip.Prefix
	Ports    []uint16
}

// strictPlan turns the ranges that fail closed into the rules the firewall
// has to hold. There are at most four: IPv4 and IPv6, TCP and UDP.
//
// Only a new connection is held. One that the daemon has judged is already
// established, and is not asked about again.
func strictPlan(ports interceptor.Ports) []strictRule {
	var v4, v6 []netip.Prefix
	for _, p := range ports.FailClosed {
		p = unmapPrefix(p)
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	var plan []strictRule
	for _, family := range []struct {
		v6       bool
		prefixes []netip.Prefix
	}{{false, v4}, {true, v6}} {
		if len(family.prefixes) == 0 {
			continue
		}
		plan = append(plan,
			strictRule{V6: family.v6, Prefixes: family.prefixes, Ports: slices.Clone(ports.TCP())},
			strictRule{V6: family.v6, UDP: true, Prefixes: family.prefixes, Ports: slices.Clone(ports.TLS)},
		)
	}
	return plan
}

// unmapPrefix writes a range of IPv4-mapped IPv6 addresses as the IPv4 range it
// is, because the system matches a connection by its own family. Every other
// range is returned as it is.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// strictGuard is what holds the filters. The interceptor is written against
// it, so that its behaviour can be tested without the platform.
type strictGuard interface {
	// Apply makes the firewall hold exactly these rules. An empty plan removes
	// everything the guard holds, including what a daemon that was killed left
	// behind.
	Apply(plan []strictRule) error
	// Close removes everything and ends the daemon's session.
	Close() error
	// Leave ends the daemon's session and keeps the persistent block filters,
	// so that the zones stay closed until a daemon runs again or the filters
	// are released.
	Leave() error
}

// newStrictGuard returns the guard of the platform, or nil where there is none.
var newStrictGuard = func() strictGuard { return nil }

// syncStrict makes the firewall hold what the policy asks for.
//
// It always runs, whether or not a zone fails closed. A daemon that finds the
// filters of an earlier one, whose policy had a zone the present one does not,
// has to take them away, or those addresses would stay closed with nothing to
// open them.
func (i *Interceptor) syncStrict() {
	i.mu.Lock()
	if i.guard == nil {
		i.guard = newStrictGuard()
	}
	guard := i.guard
	i.mu.Unlock()
	if guard == nil {
		return
	}
	var plan []strictRule
	// A daemon that only observes never answers a connection, so a filter
	// that waits for its answer would refuse the zone for good.
	if i.holdingEnforcer() != nil {
		plan = strictPlan(i.currentPorts())
	}
	err := guard.Apply(plan)
	i.mu.Lock()
	i.strictErr = err
	i.strictRules = len(plan)
	i.mu.Unlock()
	// The readers refuse by the ranges only while the filters are there to
	// keep the refusal going when the daemon is not.
	if err == nil && len(plan) > 0 {
		held := make([]netip.Prefix, 0, len(i.currentPorts().FailClosed))
		for _, p := range i.currentPorts().FailClosed {
			held = append(held, unmapPrefix(p))
		}
		i.held.Store(&held)
		return
	}
	i.held.Store(nil)
}

// failsClosedFor says whether a connection to an address is refused when the
// daemon cannot judge it, which is so for the addresses the filters hold.
func (i *Interceptor) failsClosedFor(addr netip.Addr) bool {
	held := i.held.Load()
	if held == nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range *held {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// releaseStrict takes the filters away, which is what a change of mode needs.
func (i *Interceptor) releaseStrict() { i.endStrict(false) }

// leaveStrict ends the daemon's part in the filters and keeps the blocks, which
// is what a daemon that is told to stop does when a zone fails closed. The
// permits go with the daemon's session, and the zone is closed from then until
// a daemon runs again or `pqc-netgate release` takes the blocks away.
func (i *Interceptor) leaveStrict() { i.endStrict(true) }

func (i *Interceptor) endStrict(keep bool) {
	i.mu.Lock()
	guard := i.guard
	i.guard = nil
	held := i.strictRules > 0
	i.strictRules = 0
	i.strictErr = nil
	i.mu.Unlock()
	i.held.Store(nil)
	if guard == nil {
		return
	}
	if keep && held {
		_ = guard.Leave()
		return
	}
	_ = guard.Close()
}

// FailsClosed says that the connections to the ranges in Ports.FailClosed stop
// when the daemon is gone, which holds when the daemon is holding packets and
// the platform's filters could be installed.
func (i *Interceptor) FailsClosed() bool {
	i.mu.Lock()
	guard, err := i.guard, i.strictErr
	i.mu.Unlock()
	return guard != nil && err == nil && i.holdingEnforcer() != nil
}

// FailClosedReason says why FailsClosed is false, for the warning the daemon
// gives.
func (i *Interceptor) FailClosedReason() string {
	i.mu.Lock()
	guard, err := i.guard, i.strictErr
	i.mu.Unlock()
	switch {
	case i.holdingEnforcer() == nil:
		return "the daemon is not holding packets, so it cannot refuse a connection"
	case guard == nil:
		return "the Windows Filtering Platform is not available"
	case err != nil:
		return "the filters could not be installed: " + err.Error()
	}
	return ""
}

// strictDescription says what the firewall is holding, for the doctor command.
func (i *Interceptor) strictDescription() string {
	i.mu.Lock()
	n := i.strictRules
	i.mu.Unlock()
	if n == 0 {
		return ""
	}
	return "zones that fail closed are held by the Windows Filtering Platform: a connection to them stops if the daemon is killed"
}
