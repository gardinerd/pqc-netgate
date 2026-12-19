// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/policy"
)

// describePolicy says which policy is in force, for the event log: its mode,
// its size, a fingerprint of the file and anything worth a warning.
func (d *Daemon) describePolicy(p *policy.Compiled, path string) string {
	noun := "zones"
	if len(p.Zones) == 1 {
		noun = "zone"
	}
	out := fmt.Sprintf("mode %s, %d %s", p.Mode, len(p.Zones), noun)
	if data, err := os.ReadFile(path); err == nil {
		sum := sha256.Sum256(data)
		out += fmt.Sprintf(", sha256 %x", sum[:])
	}
	return out + d.warningText(p)
}

// warnings are what the policy warns of, and what this daemon cannot do of what
// the policy asks. A zone that sets on_failure to block is a promise that the
// connection stays closed when the daemon cannot judge it, and an interceptor
// that does not sit in the packet path cannot keep it.
func (d *Daemon) warnings(p *policy.Compiled) []string {
	return append(p.Warnings(), d.unhonoured(p)...)
}

// unhonoured are the zones that ask to fail closed and that this daemon cannot
// keep closed, with the reason. Their connections fail open, which the policy
// did not ask for, so they are raised as a degradation as well as a warning.
func (d *Daemon) unhonoured(p *policy.Compiled) []string {
	var out []string
	for _, z := range p.Zones {
		if z.FailClosed && !d.holds(z) {
			out = append(out, fmt.Sprintf("zone %q sets on_failure = %q, which this daemon cannot honour here (%s), so connections to %s fail open", z.Name, policy.FailureBlock, d.cannotHold(z), z.Addresses()))
		}
	}
	return out
}

// canFailClose says whether the interceptor keeps the addresses of a range shut
// while the daemon is gone.
func (d *Daemon) canFailClose() bool {
	capable, ok := d.opts.Interceptor.(interceptor.FailClosedCapable)
	return ok && capable.FailsClosed()
}

// canHoldPinned says whether the interceptor keeps individual addresses shut
// while the daemon is gone, which a zone that fails closed for its pinned
// addresses needs.
func (d *Daemon) canHoldPinned() bool {
	capable, ok := d.opts.Interceptor.(interceptor.PinnedCapable)
	return ok && capable.FailsClosedPinned()
}

// holds says whether the interceptor can keep the zone closed.
func (d *Daemon) holds(z policy.Zone) bool {
	if z.FailsClosedWhenPinned() {
		return d.canHoldPinned()
	}
	return d.canFailClose()
}

// cannotHold says why the interceptor cannot keep the zone closed.
func (d *Daemon) cannotHold(z policy.Zone) string {
	if z.FailsClosedWhenPinned() && d.canFailClose() {
		return "this platform keeps a range of addresses closed while the daemon is gone and cannot do it for the pinned addresses alone"
	}
	return d.failClosedReason()
}

// announceUnhonoured records each zone that cannot fail closed as a degradation,
// so that the `degraded` alert reaches the people who were promised that the
// zone holds. The warning in the answer to the command is seen only by whoever
// ran it.
func (d *Daemon) announceUnhonoured(p *policy.Compiled) {
	for _, warning := range d.unhonoured(p) {
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Verdict:   verdictDegraded,
			Reason:    warning,
		})
	}
}

// failClosedReason says why this daemon cannot keep a connection closed while it
// is gone.
func (d *Daemon) failClosedReason() string {
	if r, ok := d.opts.Interceptor.(interceptor.FailClosedReasoner); ok {
		if given := r.FailClosedReason(); given != "" {
			return given
		}
	}
	return "this platform has no way to keep a connection closed while the daemon is gone"
}

// failClosedStatus says whether the zones that fail closed are held, for the
// status answer and the doctor command. It is empty when no zone asks for it.
func (d *Daemon) failClosedStatus() string {
	var held, pinned, missed []string
	reason := ""
	for _, z := range d.policies.Load().Zones {
		if !z.FailClosed {
			continue
		}
		name := strconv.Quote(z.Name)
		switch {
		case !d.holds(z):
			missed = append(missed, name)
			reason = d.cannotHold(z)
		case z.FailsClosedWhenPinned():
			pinned = append(pinned, name)
		default:
			held = append(held, name)
		}
	}
	var out []string
	if len(held) > 0 {
		out = append(out, "held for "+strings.Join(held, ", ")+": a connection to them stays closed if the daemon stops working")
	}
	if len(pinned) > 0 {
		out = append(out, "held for the pinned addresses of "+strings.Join(pinned, ", ")+": a connection to them stays closed if the daemon stops working")
	}
	if len(missed) > 0 {
		out = append(out, "not held for "+strings.Join(missed, ", ")+": "+reason)
	}
	return strings.Join(out, "; ")
}

func (d *Daemon) warningText(p *policy.Compiled) string {
	warnings := d.warnings(p)
	if len(warnings) == 0 {
		return ""
	}
	return "; warning: " + strings.Join(warnings, "; warning: ")
}

func (d *Daemon) withWarnings(answer map[string]any, p *policy.Compiled) map[string]any {
	if warnings := d.warnings(p); len(warnings) > 0 {
		answer["warnings"] = warnings
	}
	return answer
}

// portsOf is what a policy asks the interceptor to inspect.
func portsOf(p *policy.Compiled) interceptor.Ports {
	out := interceptor.Ports{TLS: p.Ports, FailClosed: p.FailClosedPrefixes(), FailClosedPinned: p.FailClosedPinnedPrefixes()}
	if len(out.TLS) == 0 {
		out.TLS = policy.DefaultPorts()
	}
	for name, protocol := range p.Protocols {
		if out.Protocols == nil {
			out.Protocols = map[string][]uint16{}
		}
		out.Protocols[name] = protocol.Ports
	}
	return out
}

func (d *Daemon) applyPorts(p *policy.Compiled) error {
	if c, ok := d.opts.Interceptor.(interceptor.Configurable); ok {
		if err := c.SetPorts(portsOf(p)); err != nil {
			return err
		}
	}
	d.holdPinned(p)
	return nil
}

// pinnedAddresses are the addresses that have a pin and lie in the ranges of a
// zone that fails closed for its pinned addresses.
func (d *Daemon) pinnedAddresses(p *policy.Compiled) []netip.Addr {
	ranges := p.FailClosedPinnedPrefixes()
	if len(ranges) == 0 {
		return nil
	}
	var out []netip.Addr
	for _, text := range d.ratchet.Addresses() {
		addr, err := netip.ParseAddr(text)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if slices.ContainsFunc(ranges, func(r netip.Prefix) bool { return r.Contains(addr) }) {
			out = append(out, addr)
		}
	}
	return out
}

// holdPinned gives the interceptor the addresses that the zones which fail
// closed for a pinned address have to hold, and records what could not be held.
func (d *Daemon) holdPinned(p *policy.Compiled) {
	holder, ok := d.opts.Interceptor.(interceptor.PinnedCapable)
	if !ok {
		return
	}
	// The generation is read first, so that a pin made while the addresses are
	// being read is picked up by the next look.
	d.pinsSeen.Store(d.ratchet.Generation())
	if err := holder.SetPinned(d.pinnedAddresses(p)); err != nil {
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Verdict:   verdictDegraded,
			Reason:    "the pinned addresses of the zones that fail closed could not all be held: " + err.Error(),
		})
	}
}

// followPins keeps the interceptor told of the addresses that have a pin, as
// pins are made and forgotten. It returns when the context is done.
func (d *Daemon) followPins(ctx context.Context) {
	ticker := time.NewTicker(pinFollowEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if d.ratchet.Generation() != d.pinsSeen.Load() {
				d.holdPinned(d.policies.Load())
			}
		}
	}
}

// pinFollowEvery is how often the daemon looks for a change in the addresses
// that have a pin.
const pinFollowEvery = 500 * time.Millisecond

func (d *Daemon) saveHistoryPeriodically(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			_ = d.history.save()
			_ = d.seen.save()
			return
		case <-ticker.C:
			_ = d.history.save()
			_ = d.seen.save()
		}
	}
}

func transportName(t string) string {
	if t == "tcp" {
		return ""
	}
	return t
}

// loadHostID returns the random identifier events from this host carry,
// making one the first time.
func loadHostID(stateDir string) (string, error) {
	path := filepath.Join(stateDir, "host-id")
	if data, err := os.ReadFile(path); err == nil {
		if id := strings.TrimSpace(string(data)); id != "" {
			return id, nil
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	if err := replaceFile(path, []byte(id+"\n")); err != nil {
		return "", err
	}
	return id, nil
}

// applyOutput puts the policy's logging and alert settings into force, and
// records any destination that could not be opened.
func (d *Daemon) applyOutput() {
	for _, problem := range d.output.apply(d.policies.Load()) {
		d.events.Emit(telemetry.Event{Verdict: verdictDegraded, Reason: problem.Error()})
	}
}

// applyMode tells the interceptor whether the policy wants it in the packet
// path.
func (d *Daemon) applyMode(p *policy.Compiled) error {
	m, ok := d.opts.Interceptor.(interceptor.Monitorable)
	if !ok {
		return nil
	}
	if err := m.SetMonitor(p.Mode == policy.ModeMonitor); err != nil {
		return fmt.Errorf("the interceptor could not change to %s mode: %w", p.Mode, err)
	}
	return nil
}

// describeInspection says, one line per protocol, which ports are inspected
// and whether a connection on them can be refused.
func describeInspection(p *policy.Compiled) []string {
	return describeInspectionFor(p, true)
}

// describeInspectionFor is describeInspection for an interceptor that may be
// unable to refuse a connection.
func describeInspectionFor(p *policy.Compiled, canRefuse bool) []string {
	list := func(ports []uint16) string {
		parts := make([]string, len(ports))
		for n, port := range ports {
			parts[n] = strconv.Itoa(int(port))
		}
		return strings.Join(parts, ", ")
	}
	refusing := canRefuse && p.Mode != policy.ModeMonitor
	out := []string{"TLS and QUIC on ports " + list(p.Ports)}
	names := make([]string, 0, len(p.Protocols))
	for name := range p.Protocols {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		how := "recorded, never refused"
		if p.Protocols[name].Block && refusing {
			how = "can be refused"
		}
		out = append(out, fmt.Sprintf("%s on ports %s (%s)", name, list(p.Protocols[name].Ports), how))
	}
	return out
}

// listRules describes the rule set in force, and says how often each rule
// matched in the period.
func (d *Daemon) listRules(since string) any {
	type rule struct {
		ID          int    `json:"id"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
		Off         bool   `json:"off,omitempty"`
		Matched     int    `json:"matched"`
	}
	out := []rule{}
	if d.opts.Rules == nil {
		return out
	}
	matched := map[int]int{}
	d.scanEvents(d.window(since).Start, func(e telemetry.Event) {
		for _, id := range e.Rules {
			matched[id]++
		}
	})
	for _, r := range d.opts.Rules.Rules {
		out = append(out, rule{ID: r.Id, Severity: string(r.Severity), Description: r.Description,
			Off: d.opts.Rules.Excluded(r.Id), Matched: matched[r.Id]})
	}
	return out
}

// openReadSocket opens the read-only socket if the policy names a group for
// it. A problem is recorded and does not stop the daemon.
func (d *Daemon) openReadSocket() func() {
	name := d.policies.Load().ReadGroup
	if name == "" {
		return func() {}
	}
	problem := func(err error) func() {
		d.events.Emit(telemetry.Event{Verdict: verdictDegraded, Reason: "the read-only socket is not available: " + err.Error()})
		return func() {}
	}
	server, err := control.ListenReadOnly(control.ReadPath(d.opts.ControlPath), name, d)
	if err != nil {
		return problem(err)
	}
	return func() { server.Close() }
}

// canRefuse says whether the interceptor in use is able to refuse a
// connection.
func (d *Daemon) canRefuse() bool {
	if r, ok := d.opts.Interceptor.(interceptor.Refuser); ok {
		return r.CanRefuse()
	}
	return true
}

// hostName is the name of this host in lower case, or empty when the system
// cannot say. The dashboard uses it to name the files it downloads.
func hostName() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return strings.ToLower(name)
}
