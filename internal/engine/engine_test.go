// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

func newEngine(t *testing.T, action policy.Action) (*Engine, *ratchet.Store) {
	t.Helper()
	compiled := &policy.Compiled{Mode: action}
	if action == policy.ActionEnforce {
		compiled.Zones = []policy.Zone{{
			Name:     "crown-jewels",
			Action:   policy.ActionEnforce,
			SNI:      []string{"*.gov"},
			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		}}
	}
	store := policy.NewStore(compiled)
	rs, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	events, err := telemetry.NewWriter(telemetry.Options{Capacity: 64})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	return New(Options{Policies: store, Ratchet: rs, Events: events, Counters: &telemetry.Counters{}}), rs
}

// clientHello builds the ClientHello of a client that offers the given key
// exchange groups.
//
// A real client that offers a hybrid group also lists the classical groups
// it supports, and a server is free to choose any of the groups the client
// listed. The key share is what the client sent a key for, which is the
// hybrid group alone.
func clientHello(sni string, groups []uint16) []byte {
	supported := append([]uint16{}, groups...)
	offersPQC := false
	hasX25519 := false
	for _, g := range supported {
		if tlsinspect.IsPQCGroup(g) {
			offersPQC = true
		}
		if g == tlsinspect.GroupX25519 {
			hasX25519 = true
		}
	}
	if offersPQC && !hasX25519 {
		supported = append(supported, tlsinspect.GroupX25519)
	}
	return wire.ClientHello(wire.ClientHelloOptions{
		LegacyVersion: tlsinspect.VersionTLS12,
		CipherSuites:  []uint16{0x1301, 0x1302},
		Groups:        supported,
		KeyShare:      groups,
		Versions:      []uint16{tlsinspect.VersionTLS13},
		SNI:           sni,
	})
}

func TestEnforceBlocksClassicalClientHello(t *testing.T) {
	e, _ := newEngine(t, policy.ActionEnforce)
	p := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("10.0.0.5"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("10.0.0.9"),
		DstPort:   443,
		Payload:   clientHello("secure.gov", []uint16{tlsinspect.GroupX25519}),
	}
	d := e.Decide(p)
	if d.Verdict != VerdictDrop {
		t.Errorf("verdict = %v, want drop", d.Verdict)
	}
	if d.Reason != "PQC_NOT_OFFERED" {
		t.Errorf("reason = %q, want PQC_NOT_OFFERED", d.Reason)
	}
}

func TestEnforceAllowsHybridClientHello(t *testing.T) {
	e, _ := newEngine(t, policy.ActionEnforce)
	p := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("10.0.0.5"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("10.0.0.9"),
		DstPort:   443,
		Payload:   clientHello("secure.gov", []uint16{tlsinspect.GroupX25519MLKEM768}),
	}
	d := e.Decide(p)
	if d.Verdict == VerdictDrop {
		t.Errorf("verdict = %v, want the flow to be allowed", d.Verdict)
	}
}

func TestServerDowngradeIsBlocked(t *testing.T) {
	e, _ := newEngine(t, policy.ActionEnforce)
	ch := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("10.0.0.5"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("10.0.0.9"),
		DstPort:   443,
		// A real client offers the hybrid group in its key share and lists the
		// classical group among the ones it supports.
		Payload: clientHello("secure.gov", []uint16{tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupX25519}),
	}
	if d := e.Decide(ch); d.Verdict == VerdictDrop {
		t.Fatalf("the client hello should be allowed: %v", d.Reason)
	}
	sh := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("10.0.0.9"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("10.0.0.5"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519),
	}
	d := e.Decide(sh)
	if d.Verdict != VerdictDrop {
		t.Errorf("verdict = %v, want drop", d.Verdict)
	}
	if d.Posture != tlsinspect.PosturePQCOfferedServerClassical {
		t.Errorf("posture = %v, want PQC_OFFERED_SERVER_CLASSICAL", d.Posture)
	}
}

func TestRatchetPinsAndBlocksDowngrade(t *testing.T) {
	e, rs := newEngine(t, policy.ActionRatchet)
	ch := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("saas.example.com", []uint16{tlsinspect.GroupX25519MLKEM768}),
	}
	e.Decide(ch)
	sh := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768),
	}
	d := e.Decide(sh)
	if d.Verdict == VerdictDrop {
		t.Errorf("a negotiated hybrid handshake should be allowed: %s", d.Reason)
	}
	if _, pinned := rs.Lookup("saas.example.com", "203.0.113.5"); !pinned {
		t.Fatal("the endpoint should be pinned once it negotiates a post-quantum key exchange")
	}

	// A later classical handshake to the same endpoint is a downgrade.
	ch2 := ch
	ch2.SrcPort = 44445
	ch2.Payload = clientHello("saas.example.com", []uint16{tlsinspect.GroupX25519})
	d = e.Decide(ch2)
	if d.Verdict != VerdictDrop {
		t.Errorf("verdict = %v, want drop", d.Verdict)
	}
	if d.Reason != "PQC_DOWNGRADE_BLOCKED" {
		t.Errorf("reason = %q, want PQC_DOWNGRADE_BLOCKED", d.Reason)
	}
}

func TestRatchetLeavesUnpinnedEndpointsAlone(t *testing.T) {
	e, _ := newEngine(t, policy.ActionRatchet)
	p := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("legacy.example.com", []uint16{tlsinspect.GroupX25519}),
	}
	if d := e.Decide(p); d.Verdict == VerdictDrop {
		t.Error("an endpoint that was never pinned should not be blocked")
	}
}

func TestAuditAllowsEverything(t *testing.T) {
	e, _ := newEngine(t, policy.ActionAudit)
	p := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("legacy.example.com", []uint16{tlsinspect.GroupX25519}),
	}
	d := e.Decide(p)
	if d.Verdict == VerdictDrop {
		t.Error("audit mode should never block")
	}
}

func TestQueueFullShedsThePacket(t *testing.T) {
	e, _ := newEngine(t, policy.ActionAudit)
	e.queue = make(chan Packet, 1)
	e.queue <- Packet{}
	if _, ok := e.Submit(Packet{}); ok {
		t.Error("a full queue should shed the packet")
	}
	if e.counters.FlowsShed.Load() != 1 {
		t.Error("the shed packet should be counted")
	}
}

func TestPanicInAPacketIsContained(t *testing.T) {
	e, _ := newEngine(t, policy.ActionAudit)
	e.Start()
	defer e.Stop()
	// A payload that is not a handshake must not take the daemon down.
	for i := 0; i < 100; i++ {
		e.Submit(Packet{Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02}})
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && e.counters.ParseErrors.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if e.counters.ParseErrors.Load() == 0 {
		t.Error("an unreadable packet should be counted as a parse error")
	}
}
