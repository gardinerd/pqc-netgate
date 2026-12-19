// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package policy compiles the operator's configuration into a form the
// packet path can consult without locking or allocating.
package policy

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// Action is what the daemon does with a flow that matches a zone.
type Action string

const (
	// ActionAudit records the flow and lets it through.
	ActionAudit Action = "audit"
	// ActionRatchet blocks a downgrade against an endpoint that has already
	// been seen negotiating a post-quantum key exchange.
	ActionRatchet Action = "ratchet"
	// ActionEnforce requires a post-quantum key exchange.
	ActionEnforce Action = "enforce"
	// ModeMonitor is a global mode in which the daemon only reads a copy of
	// the traffic. It is not an action a zone can take.
	ModeMonitor Action = "monitor"
)

// ParseAction turns an operator's word into an action.
func ParseAction(s string) (Action, error) {
	switch Action(strings.ToLower(strings.TrimSpace(s))) {
	case ActionAudit:
		return ActionAudit, nil
	case ActionRatchet:
		return ActionRatchet, nil
	case ActionEnforce:
		return ActionEnforce, nil
	case ModeMonitor:
		return ModeMonitor, nil
	default:
		return "", fmt.Errorf("unknown action %q: expected monitor, audit, ratchet or enforce", s)
	}
}

// File is the on-disk form of the policy.
type File struct {
	Mode   string       `toml:"mode"`
	MinTLS string       `toml:"min_tls"`
	Zones  []ZoneConfig `toml:"zones"`
	// Ports are the ports inspected for TLS and QUIC.
	Ports     []int                     `toml:"ports"`
	PinScope  string                    `toml:"pin_scope"`
	Learning  string                    `toml:"first_seen_learning"`
	Protocols map[string]ProtocolConfig `toml:"protocols"`
	Logging   LoggingConfig             `toml:"logging"`
	Alerts    AlertsConfig              `toml:"alerts"`
	Dashboard DashboardConfig           `toml:"dashboard"`
}

// DashboardConfig is the [dashboard] table.
type DashboardConfig struct {
	// ReadGroup is the group whose members may read what the daemon has
	// seen. Empty means nobody but the administrator.
	ReadGroup string `toml:"read_group"`
}

// ProtocolConfig turns on the inspection of a protocol other than TLS.
type ProtocolConfig struct {
	Ports []int `toml:"ports"`
	// Block lets the policy refuse connections of this protocol. Without it
	// they are inspected and recorded, and never refused.
	Block bool `toml:"block"`
}

// Protocol is the compiled form of a ProtocolConfig.
type Protocol struct {
	Ports []uint16
	Block bool
}

// ZoneConfig is one group of destinations that share an action.
type ZoneConfig struct {
	Name    string   `toml:"name"`
	Action  string   `toml:"action"`
	CIDRs   []string `toml:"cidrs"`
	SNI     []string `toml:"sni"`
	Process []string `toml:"process"`
	MinTLS  string   `toml:"min_tls"`
	// OnFailure says what happens to a connection the daemon cannot judge:
	// "allow", the default, or "block". See FailureBlock.
	OnFailure string `toml:"on_failure"`
	// Thresholds are the scores at which the zone's action takes effect.
	Thresholds Thresholds `toml:"scorethreshold"`
}

// The two things a zone can do with a connection the daemon cannot judge.
const (
	// FailureAllow lets the connection through and counts it. It is the
	// default for every zone.
	FailureAllow = "allow"
	// FailureBlock refuses the connection when the daemon cannot judge it, for
	// example because the daemon has stopped or has no time to answer. It is
	// only available to an enforce zone or a ratchet zone that matches by
	// address. In a ratchet zone it covers the addresses that have a pin.
	FailureBlock = "block"
)

// MaxFailClosedPrefixes is how many address ranges the zones of one policy
// may name with on_failure set to block. Each range becomes firewall rules.
const MaxFailClosedPrefixes = 32

// Thresholds are the scores at which a zone's action takes effect.
//
// A zone with no thresholds acts at every score, which is the behaviour a
// policy file had before the rules existed. A zone with thresholds acts only
// once the rules have scored the flow high enough, which is how a zone is
// introduced without changing what the estate sees on the first day.
type Thresholds struct {
	Audit   int `toml:"audit"`
	Ratchet int `toml:"ratchet"`
	Enforce int `toml:"enforce"`
}

// ThresholdFor returns the score at which the given action takes effect.
func (t Thresholds) ThresholdFor(action Action) int {
	switch action {
	case ActionRatchet:
		return t.Ratchet
	case ActionEnforce:
		return t.Enforce
	default:
		return t.Audit
	}
}

// Flow is what the policy engine is asked about.
type Flow struct {
	SrcIP netip.Addr
	DstIP netip.Addr
	// PeerIP is the address of the other end of the connection, whichever
	// side the packet was seen from. A zone that matches on an address is
	// about the server being talked to, not about the local host, so an
	// answer from that server matches the same zone as the request to it.
	PeerIP    netip.Addr
	DstPort   uint16
	SNI       string
	Process   string
	Direction string
}

// Zone is a compiled zone.
type Zone struct {
	Thresholds Thresholds
	Name       string
	Action     Action
	Prefixes   []netip.Prefix
	SNI        []string
	Process    []string
	// MinTLS is the lowest protocol version the zone allows, or zero to use
	// the policy's own.
	MinTLS uint16
	// FailClosed says that a connection to the zone's addresses that the
	// daemon cannot judge is refused and not allowed. In a ratchet zone this
	// holds only for an address that has a pin: see FailsClosedWhenPinned.
	FailClosed bool
}

// Matches reports whether a flow falls in the zone.
//
// A zone is matched by any of the criteria it carries. A zone that names a
// server name pattern and an address range covers both: the government
// hosts and the internal ones, not the intersection of the two, which would
// be empty. A zone with no criteria at all matches nothing, and the compiler
// refuses one.
func (z *Zone) Matches(f Flow) bool {
	if len(z.Prefixes) == 0 && len(z.SNI) == 0 && len(z.Process) == 0 {
		return false
	}
	if len(z.Prefixes) > 0 && z.matchesAddress(f.endpoint()) {
		return true
	}
	if len(z.SNI) > 0 && z.matchesSNI(f.SNI) {
		return true
	}
	if len(z.Process) > 0 && z.matchesProcess(f.Process) {
		return true
	}
	return false
}

func (z *Zone) matchesAddress(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range z.Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// endpoint is the address a zone that matches on an address is about: the
// remote end of the connection. A caller that does not know the remote end
// falls back to the destination of the packet.
func (f Flow) endpoint() netip.Addr {
	if f.PeerIP.IsValid() {
		return f.PeerIP
	}
	return f.DstIP
}

func (z *Zone) matchesSNI(sni string) bool {
	if sni == "" {
		return false
	}
	for _, pattern := range z.SNI {
		if matchGlob(pattern, sni) {
			return true
		}
	}
	return false
}

func (z *Zone) matchesProcess(process string) bool {
	if process == "" {
		return false
	}
	for _, prefix := range z.Process {
		if strings.HasPrefix(process, prefix) {
			return true
		}
	}
	return false
}

// Compiled is a policy that is ready to be consulted.
type Compiled struct {
	Mode Action
	// MinTLS is the lowest protocol version allowed when the action is not
	// audit, or zero for no minimum.
	MinTLS uint16
	Zones  []Zone
	Source string
	// Hash is the SHA-256 of the file the policy was compiled from.
	Hash string
	// Ports are the ports inspected for TLS and QUIC.
	Ports []uint16
	// Protocols are the other protocols that are inspected, by name.
	Protocols map[string]Protocol
	// PinByAddress keeps a pin to the one address it was learned from. By
	// default a pin covers the server name at any address.
	PinByAddress bool
	// Learning is how long the daemon learns what is normal before it marks
	// a destination as seen for the first time.
	Learning time.Duration
	Logging  Logging
	Alerts   Alerts
	// ReadGroup is the group that may use the read-only socket.
	ReadGroup string
}

// Decide returns the action that applies to a flow and the zone that decided
// it. A flow that matches no zone gets the global mode.
func (c *Compiled) Decide(f Flow) (Action, string) {
	return c.DecideWithScore(f, 0)
}

// ZoneFor returns the zone a flow falls in and the action that zone would
// take, without the score.
//
// The rules may look at the zone, and the zone's action waits for the score,
// so the zone is found before the rules run.
func (c *Compiled) ZoneFor(f Flow) (Action, string) {
	for i := range c.Zones {
		if c.Zones[i].Matches(f) {
			return c.Zones[i].Action, c.Zones[i].Name
		}
	}
	return c.Mode, ""
}

// DecideWithScore works out what happens to a flow that the rules have
// scored.
//
// A zone whose action needs a higher score than the flow has falls back to
// the global mode. That is how a zone is introduced without changing what
// the estate sees on the first day: the zone is there, the rules are
// counting, and the action waits for the score.
func (c *Compiled) DecideWithScore(f Flow, score int) (Action, string) {
	// Nothing is refused while the daemon is only watching, whatever the
	// zones say.
	if c.Mode == ModeMonitor {
		_, zone := c.ZoneFor(f)
		return ActionAudit, zone
	}
	for i := range c.Zones {
		if !c.Zones[i].Matches(f) {
			continue
		}
		if score >= c.Zones[i].Thresholds.ThresholdFor(c.Zones[i].Action) {
			return c.Zones[i].Action, c.Zones[i].Name
		}
		return c.Mode, c.Zones[i].Name
	}
	return c.Mode, ""
}

// ParseTLSVersion turns an operator's version number into the value used on
// the wire. An empty string means no minimum.
func ParseTLSVersion(s string) (uint16, error) {
	switch strings.TrimSpace(s) {
	case "":
		return 0, nil
	case "1.0":
		return 0x0301, nil
	case "1.1":
		return 0x0302, nil
	case "1.2":
		return 0x0303, nil
	case "1.3":
		return 0x0304, nil
	default:
		return 0, fmt.Errorf("unknown TLS version %q: expected 1.0, 1.1, 1.2 or 1.3", s)
	}
}

// MinTLSFor returns the lowest protocol version allowed in the named zone.
func (c *Compiled) MinTLSFor(zone string) uint16 {
	for i := range c.Zones {
		if c.Zones[i].Name == zone && c.Zones[i].MinTLS != 0 {
			return c.Zones[i].MinTLS
		}
	}
	return c.MinTLS
}

// Compile turns a configuration file into a policy. A configuration that
// cannot be understood is rejected outright, so that the running policy is
// never replaced by something broken.
func Compile(path string) (*Compiled, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return CompileBytes(data, path)
}

// CompileBytes turns configuration bytes into a policy.
func CompileBytes(data []byte, source string) (*Compiled, error) {
	var file File
	dec := toml.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	mode, err := ParseAction(orDefault(file.Mode, "audit"))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	compiled := &Compiled{Mode: mode, Source: source, Hash: fmt.Sprintf("%x", sha256.Sum256(data))}
	if compiled.MinTLS, err = ParseTLSVersion(file.MinTLS); err != nil {
		return nil, fmt.Errorf("%s: min_tls: %w", source, err)
	}
	if err := compiled.compileInspection(file); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	seen := map[string]bool{}
	for i, z := range file.Zones {
		if z.Name == "" {
			return nil, fmt.Errorf("%s: zone %d has no name", source, i)
		}
		if seen[z.Name] {
			return nil, fmt.Errorf("%s: zone %q is defined twice", source, z.Name)
		}
		seen[z.Name] = true
		zoneDefault := mode
		if mode == ModeMonitor {
			zoneDefault = ActionAudit
		}
		action, err := ParseAction(orDefault(z.Action, string(zoneDefault)))
		if err == nil && action == ModeMonitor {
			err = fmt.Errorf("monitor is a mode for the whole daemon: a zone can audit, ratchet or enforce")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: zone %q: %w", source, z.Name, err)
		}
		zone := Zone{Name: z.Name, Action: action, SNI: z.SNI, Process: z.Process, Thresholds: z.Thresholds}
		switch strings.ToLower(strings.TrimSpace(z.OnFailure)) {
		case "", FailureAllow:
		case FailureBlock:
			zone.FailClosed = true
		default:
			return nil, fmt.Errorf("%s: zone %q: on_failure %q is not recognised: expected %s or %s", source, z.Name, z.OnFailure, FailureAllow, FailureBlock)
		}
		if zone.MinTLS, err = ParseTLSVersion(z.MinTLS); err != nil {
			return nil, fmt.Errorf("%s: zone %q: min_tls: %w", source, z.Name, err)
		}
		if z.Thresholds.Audit < 0 || z.Thresholds.Ratchet < 0 || z.Thresholds.Enforce < 0 {
			return nil, fmt.Errorf("%s: zone %q: a score threshold cannot be negative", source, z.Name)
		}
		for _, c := range z.CIDRs {
			prefix, err := netip.ParsePrefix(c)
			if err != nil {
				return nil, fmt.Errorf("%s: zone %q: %w", source, z.Name, err)
			}
			zone.Prefixes = append(zone.Prefixes, prefix.Masked())
		}
		if len(zone.Prefixes) == 0 && len(zone.SNI) == 0 && len(zone.Process) == 0 {
			return nil, fmt.Errorf("%s: zone %q matches nothing", source, z.Name)
		}
		if zone.FailClosed {
			if err := checkFailClosed(zone); err != nil {
				return nil, fmt.Errorf("%s: zone %q: %w", source, z.Name, err)
			}
		}
		compiled.Zones = append(compiled.Zones, zone)
	}
	if n := len(compiled.FailClosedPrefixes()) + len(compiled.FailClosedPinnedPrefixes()); n > MaxFailClosedPrefixes {
		return nil, fmt.Errorf("%s: on_failure = %q names %d address ranges, and the limit is %d", source, FailureBlock, n, MaxFailClosedPrefixes)
	}
	return compiled, nil
}

// checkFailClosed refuses a zone that cannot be failed closed. The kernel
// decides what to do with a packet before the daemon has read it, so it can
// tell a zone by its address and by nothing else. A zone that only watches has
// nothing to refuse. A ratchet zone refuses only a downgrade of an endpoint
// that has already negotiated post-quantum key exchange, and a pin belongs to a
// server name and an address together. The kernel cannot tell the connections
// that would be refused from the ones that ratchet promises to allow, so for a
// ratchet zone the setting holds the addresses that have a pin and no others.
func checkFailClosed(z Zone) error {
	switch {
	case z.Action != ActionEnforce && z.Action != ActionRatchet:
		return fmt.Errorf("on_failure = %q needs the action enforce or ratchet, because a zone that only watches has nothing to refuse", FailureBlock)
	case len(z.Prefixes) == 0 || len(z.SNI) > 0 || len(z.Process) > 0:
		return fmt.Errorf("on_failure = %q needs a zone that matches by cidrs alone, because the firewall sees the address of a connection and not its server name or program", FailureBlock)
	case z.Thresholds != (Thresholds{}):
		return fmt.Errorf("on_failure = %q cannot be combined with score thresholds, because a zone that waits for a score does not always act", FailureBlock)
	}
	return nil
}

// FailsClosedWhenPinned says that the zone refuses a connection the daemon
// cannot judge only when the address has a pin, which is what on_failure does
// in a ratchet zone.
func (z Zone) FailsClosedWhenPinned() bool {
	return z.FailClosed && z.Action == ActionRatchet
}

// FailClosedPrefixes returns the address ranges of the zones that refuse every
// connection the daemon cannot judge, in the order the zones appear.
func (c *Compiled) FailClosedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, z := range c.Zones {
		if z.FailClosed && !z.FailsClosedWhenPinned() {
			out = append(out, z.Prefixes...)
		}
	}
	return out
}

// FailClosedPinnedPrefixes returns the address ranges of the zones that refuse
// a connection the daemon cannot judge when the address has a pin.
func (c *Compiled) FailClosedPinnedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, z := range c.Zones {
		if z.FailsClosedWhenPinned() {
			out = append(out, z.Prefixes...)
		}
	}
	return out
}

// FailClosedZone returns the zone that refuses a connection to the address
// when the daemon cannot judge it, if there is one. It does not look at the
// zones that refuse only a pinned address.
func (c *Compiled) FailClosedZone(addr netip.Addr) (string, bool) {
	return c.failClosedZone(addr, false)
}

// FailClosedPinnedZone returns the zone that refuses a connection to the
// address when the daemon cannot judge it and the address has a pin, if there
// is one.
func (c *Compiled) FailClosedPinnedZone(addr netip.Addr) (string, bool) {
	return c.failClosedZone(addr, true)
}

func (c *Compiled) failClosedZone(addr netip.Addr, pinned bool) (string, bool) {
	addr = addr.Unmap()
	for _, z := range c.Zones {
		if !z.FailClosed || z.FailsClosedWhenPinned() != pinned {
			continue
		}
		for _, p := range z.Prefixes {
			if p.Contains(addr) {
				return z.Name, true
			}
		}
	}
	return "", false
}

// FailsClosedFor reports whether a connection to the address is refused when
// the daemon cannot judge it, whatever it is. A zone that refuses only a pinned
// address is not counted.
func (c *Compiled) FailsClosedFor(addr netip.Addr) bool {
	_, ok := c.FailClosedZone(addr)
	return ok
}

func orDefault(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// matchGlob matches a host name against a glob, treating the pattern as
// matching the whole name.
//
// Host names are case insensitive, so the comparison is too: a zone that
// names "*.GOV" has to match the same names as one that names "*.gov".
func matchGlob(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(value)); err == nil && ok {
		return true
	}
	// A pattern such as *.gov should also match a name with a leading dot
	// stripped, and a bare suffix such as gov should not match anything.
	return false
}

// Store holds the active policy and swaps it atomically, so that a reload
// never stops the packet path.
type Store struct {
	current atomic.Pointer[Compiled]
}

// NewStore returns a store holding the given policy.
func NewStore(p *Compiled) *Store {
	s := &Store{}
	s.current.Store(p)
	return s
}

// Load returns the active policy.
func (s *Store) Load() *Compiled { return s.current.Load() }

// Set makes a compiled policy the active one.
func (s *Store) Set(p *Compiled) { s.current.Store(p) }

// Reload compiles a file and makes it the active policy. If the file cannot
// be compiled the active policy is left untouched and the error is returned.
func (s *Store) Reload(path string) (*Compiled, error) {
	compiled, err := Compile(path)
	if err != nil {
		return s.current.Load(), err
	}
	s.current.Store(compiled)
	return compiled, nil
}

// Describe renders the policy for the operator.
func (c *Compiled) Describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "mode: %s\n", c.Mode)
	for _, z := range c.Zones {
		fmt.Fprintf(&b, "zone %s: %s", z.Name, z.Action)
		if len(z.Prefixes) > 0 {
			parts := make([]string, 0, len(z.Prefixes))
			for _, p := range z.Prefixes {
				parts = append(parts, p.String())
			}
			fmt.Fprintf(&b, " cidrs=%s", strings.Join(parts, ","))
		}
		if len(z.SNI) > 0 {
			fmt.Fprintf(&b, " sni=%s", strings.Join(z.SNI, ","))
		}
		if len(z.Process) > 0 {
			fmt.Fprintf(&b, " process=%s", strings.Join(z.Process, ","))
		}
		if z.FailClosed {
			fmt.Fprintf(&b, " on_failure=%s", FailureBlock)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// SortPrefixes is a helper for the operator's output.
func SortPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	out := append([]netip.Prefix{}, prefixes...)
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// ModTime is a helper for the file watcher.
func ModTime(path string) (time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}
