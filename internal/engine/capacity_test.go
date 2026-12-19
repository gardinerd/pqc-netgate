// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// capped is an engine that tracks eight connections, and two more that it
// could have to refuse.
type capped struct {
	*Engine
	t        *testing.T
	pins     *ratchet.Store
	policies *policy.Store
	counters *telemetry.Counters
}

const (
	pinnedName   = "vault.example"
	pinnedServer = "203.0.113.7"
	otherServer  = "198.51.100.9"
)

func newCapped(t *testing.T, mode policy.Action) *capped {
	t.Helper()
	pins, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	pins.Pin(pinnedName, pinnedServer, tlsinspect.GroupX25519MLKEM768, "X25519MLKEM768")
	c := &capped{t: t, pins: pins, policies: policy.NewStore(&policy.Compiled{Mode: mode}), counters: &telemetry.Counters{}}
	c.Engine = New(Options{Policies: c.policies, Ratchet: pins, Counters: c.counters, MaxTracked: 8})
	return c
}

func (c *capped) hello(port uint16, sni, server string, groups ...uint16) Decision {
	c.t.Helper()
	p := Packet{Direction: tlsinspect.Outbound,
		SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: port, DstIP: netip.MustParseAddr(server), DstPort: 443,
		Payload: wire.ClientHello(wire.ClientHelloOptions{LegacyVersion: tlsinspect.VersionTLS12, CipherSuites: []uint16{0x1301},
			Groups: groups, KeyShare: groups, Versions: []uint16{tlsinspect.VersionTLS13}, SNI: sni})}
	d := c.Decide(p)
	c.count(p, d)
	return d
}

func (c *capped) answer(port uint16, server string, version, group uint16) Decision {
	return c.Decide(Packet{Direction: tlsinspect.Inbound,
		SrcIP: netip.MustParseAddr(server), SrcPort: 443, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: port,
		Payload: wire.ServerHello(version, 0x1301, group)})
}

func (c *capped) fill() {
	for port := uint16(1); port <= 8; port++ {
		c.hello(port, "noise.example", otherServer, tlsinspect.GroupX25519MLKEM768)
	}
}

const (
	hybrid    = tlsinspect.GroupX25519MLKEM768
	classical = tlsinspect.GroupX25519
	tls13     = tlsinspect.VersionTLS13
)

func TestAFullTableTakesNoMoreOrdinaryConnections(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	for port := uint16(100); port < 600; port++ {
		c.hello(port, "noise.example", otherServer, hybrid)
	}
	if got := c.tracked.Load(); got != 8 {
		t.Fatalf("%d connections are tracked, want 8", got)
	}
	if got := c.counters.FlowsUntracked.Load(); got != 500 {
		t.Fatalf("%d connections were counted as untracked, want 500", got)
	}
}

func TestAFullTableKeepsWhatItHas(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	for port := uint16(100); port < 600; port++ {
		c.hello(port, "noise.example", otherServer, hybrid)
	}
	for port := uint16(1); port <= 8; port++ {
		if d := c.answer(port, otherServer, tls13, classical); d.SNI != "noise.example" {
			t.Fatalf("connection %d was pushed out of the table: %+v", port, d)
		}
	}
}

func TestARetransmittedHelloDoesNotUseAnotherSlot(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	for n := 0; n < 50; n++ {
		c.hello(1, "noise.example", otherServer, hybrid)
	}
	if got := c.tracked.Load(); got != 1 {
		t.Fatalf("%d slots are used by one connection", got)
	}
}

// Filling the table must not be a way to get a downgrade past the daemon.
func TestADowngradeFromAPinnedServerIsRefusedWithTheTableFull(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	c.hello(1000, pinnedName, pinnedServer, hybrid, classical)
	d := c.answer(1000, pinnedServer, tls13, classical)
	if d.Verdict != VerdictDrop || d.Reason != "PQC_DOWNGRADE_BLOCKED" || d.SNI != pinnedName {
		t.Fatalf("got %+v", d)
	}
}

// A pin is by name, so it holds at an address it has never been seen at. That
// takes the client's hello, which is what the reserve is for.
func TestTheReserveKeepsNamePinsWorking(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	c.hello(1000, pinnedName, "203.0.113.99", hybrid, classical)
	d := c.answer(1000, "203.0.113.99", tls13, classical)
	if d.Verdict != VerdictDrop || d.Reason != "PQC_DOWNGRADE_BLOCKED" {
		t.Fatalf("got %+v", d)
	}
}

func TestTheReserveHasALimit(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	for port := uint16(1000); port < 1500; port++ {
		c.hello(port, pinnedName, pinnedServer, hybrid)
	}
	if got := c.tracked.Load(); got != 10 {
		t.Fatalf("%d connections are tracked, want 8 and a reserve of 2", got)
	}
}

func TestWithTheReserveGoneAPinnedAddressIsStillProtected(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	for port := uint16(1000); port < 1010; port++ {
		c.hello(port, pinnedName, pinnedServer, hybrid)
	}
	c.hello(2000, pinnedName, pinnedServer, hybrid, classical)
	if c.recallFlow(Packet{SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 2000, DstIP: netip.MustParseAddr(pinnedServer), DstPort: 443}) != nil {
		t.Fatal("the connection was tracked, so this tests nothing")
	}
	d := c.answer(2000, pinnedServer, tls13, classical)
	if d.Verdict != VerdictDrop || d.Reason != "PQC_DOWNGRADE_BLOCKED" {
		t.Fatalf("a classical answer: %+v", d)
	}
	if d := c.answer(2000, pinnedServer, tls13, hybrid); d.Verdict == VerdictDrop {
		t.Fatalf("a hybrid answer was refused: %+v", d)
	}
}

func TestAnUnpinnedServerIsLeftAloneWithTheTableFull(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	c.hello(1000, "plain.example", otherServer, hybrid)
	if d := c.answer(1000, otherServer, tls13, classical); d.Verdict != VerdictAccept {
		t.Fatalf("got %+v", d)
	}
}

func TestEnforceStillAppliesWithTheTableFull(t *testing.T) {
	c := newCapped(t, policy.ActionEnforce)
	for port := uint16(1); port <= 40; port++ {
		c.hello(port, "noise.example", otherServer, hybrid)
	}
	if d := c.answer(5000, otherServer, tls13, classical); d.Verdict != VerdictDrop || d.Reason != "PQC_NOT_NEGOTIATED" {
		t.Fatalf("got %+v", d)
	}
}

func TestTheMinimumVersionStillAppliesWithTheTableFull(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.policies.Set(&policy.Compiled{Mode: policy.ActionRatchet, MinTLS: tls13})
	c.fill()
	c.hello(1000, "plain.example", otherServer, hybrid)
	if d := c.answer(1000, otherServer, tlsinspect.VersionTLS12, 0); d.Verdict != VerdictDrop || d.Reason != "TLS_VERSION_BELOW_MINIMUM" {
		t.Fatalf("got %+v", d)
	}
}

func TestAuditRefusesNothingWithTheTableFull(t *testing.T) {
	c := newCapped(t, policy.ActionAudit)
	c.fill()
	c.hello(1000, pinnedName, pinnedServer, hybrid)
	if d := c.answer(1000, pinnedServer, tls13, classical); d.Verdict != VerdictAccept {
		t.Fatalf("got %+v", d)
	}
}

// An answer with no hello on record is normal just after the daemon starts.
func TestAnUnknownAnswerIsNotJudgedWhileThereIsRoom(t *testing.T) {
	c := newCapped(t, policy.ActionEnforce)
	if d := c.answer(5000, otherServer, tls13, classical); d.Verdict != VerdictAccept || d.Reason != "no client hello seen" {
		t.Fatalf("got %+v", d)
	}
}

func TestARefusedHelloTakesNoSlot(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	for port := uint16(1); port <= 100; port++ {
		if d := c.hello(port, pinnedName, pinnedServer, classical); d.Verdict != VerdictDrop {
			t.Fatalf("got %+v", d)
		}
	}
	if got := c.tracked.Load(); got != 0 {
		t.Fatalf("%d slots are used by connections that were refused", got)
	}
}

func TestExpiredConnectionsGiveTheirSlotsBack(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	c.fill()
	for _, shard := range c.shards {
		for _, f := range shard.flows {
			f.Seen = time.Now().Add(-time.Hour)
		}
		for _, n := range shard.counted {
			n.seen = time.Now().Add(-time.Hour)
		}
	}
	for port := uint16(100); port < 1100; port++ {
		c.hello(port, "noise.example", otherServer, hybrid)
	}
	live := 0
	for _, shard := range c.shards {
		for _, f := range shard.flows {
			if time.Since(f.Seen) < time.Minute {
				live++
			}
		}
	}
	if live == 0 {
		t.Fatal("no new connection was tracked after the old ones expired")
	}
}

func TestTheCountingTableIsCappedToo(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	for port := uint16(1); port <= 1000; port++ {
		c.hello(port, "noise.example", otherServer, hybrid)
	}
	held := 0
	for _, shard := range c.shards {
		held += len(shard.counted)
	}
	if held > 10 {
		t.Fatalf("%d connections are held for counting, want at most 10", held)
	}
	if got := c.counters.FlowsSeen.Load(); got != 1000 {
		t.Fatalf("%d connections were counted, want 1000", got)
	}
}

func TestAFullTableIsReportedOnceAndNotPerConnection(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	var mu sync.Mutex
	var reports []telemetry.Event
	w, err := telemetry.NewWriter(telemetry.Options{Capacity: 4096})
	if err != nil {
		t.Fatal(err)
	}
	w.Observer = func(e telemetry.Event) {
		if e.Verdict == "degraded" {
			mu.Lock()
			reports = append(reports, e)
			mu.Unlock()
		}
	}
	c.events = w
	for port := uint16(1); port <= 500; port++ {
		c.hello(port, "noise.example", otherServer, hybrid)
	}
	w.Close()
	if len(reports) != 1 {
		t.Fatalf("%d warnings were raised, want 1", len(reports))
	}
}

func TestTheCapHoldsUnderConcurrency(t *testing.T) {
	c := newCapped(t, policy.ActionRatchet)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for n := 0; n < 500; n++ {
				c.hello(uint16(1+g*500+n), "noise.example", otherServer, hybrid)
			}
		}(g)
	}
	wg.Wait()
	held := 0
	for _, shard := range c.shards {
		held += len(shard.flows)
	}
	if held != 8 || c.tracked.Load() != 8 {
		t.Fatalf("%d held, %d counted as held, want 8", held, c.tracked.Load())
	}
}
