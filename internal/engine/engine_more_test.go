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

// bareEngine returns an engine with no policy store, no ratchet and no event
// writer, so that the default behaviour of each part can be seen on its own.
func bareEngine(t *testing.T) *Engine {
	t.Helper()
	return New(Options{})
}

// withPolicy returns an engine whose global mode is the given action.
func withPolicy(t *testing.T, action policy.Action) *Engine {
	t.Helper()
	rs, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(&policy.Compiled{Mode: action})
	return New(Options{Policies: store, Ratchet: rs})
}

func TestVerdictNames(t *testing.T) {
	cases := map[Verdict]string{
		VerdictAccept: "accept",
		VerdictMark:   "mark",
		VerdictDrop:   "drop",
		Verdict(99):   "unknown",
	}
	for verdict, want := range cases {
		if got := verdict.String(); got != want {
			t.Errorf("verdict %d name = %q, want %q", verdict, got, want)
		}
	}
}

func TestNewAppliesTheDefaultSettings(t *testing.T) {
	e := New(Options{})
	if e.workers != 4 {
		t.Errorf("workers = %d, want four", e.workers)
	}
	if cap(e.queue) != 4096 {
		t.Errorf("queue capacity = %d, want 4096", cap(e.queue))
	}
	if e.timeout != 2*time.Second {
		t.Errorf("timeout = %v, want two seconds", e.timeout)
	}
	if e.counters == nil {
		t.Error("the engine should always have counters")
	}
}

func TestDecideWithoutAPolicyStoreAudits(t *testing.T) {
	e := bareEngine(t)
	d := e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	if d.Action != policy.ActionAudit {
		t.Errorf("action = %q, want audit", d.Action)
	}
	if d.Zone != "" {
		t.Errorf("zone = %q, want it empty", d.Zone)
	}
}

func TestDecideAcceptsAPacketThatIsNotAHandshake(t *testing.T) {
	e := bareEngine(t)
	d := e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		Payload:   []byte{0xff, 0xfe, 0xfd},
	})
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
	if d.Reason != "not a client hello" {
		t.Errorf("reason = %q, want the packet to be rejected as a client hello", d.Reason)
	}
	if d.Posture != tlsinspect.PostureUnknown {
		t.Errorf("posture = %v, want unknown", d.Posture)
	}
	if e.counters.ParseErrors.Load() != 1 {
		t.Error("the unreadable packet should be counted as a parse error")
	}
}

func TestDecideAcceptsAnInboundPacketThatIsNotAHandshake(t *testing.T) {
	e := bareEngine(t)
	d := e.Decide(Packet{
		Direction: tlsinspect.Inbound,
		Payload:   []byte{0xff, 0xfe, 0xfd},
	})
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
	if d.Reason != "not a server hello" {
		t.Errorf("reason = %q, want the packet to be rejected as a server hello", d.Reason)
	}
}

func TestServerHelloWithoutAClientHelloIsAccepted(t *testing.T) {
	e := bareEngine(t)
	d := e.Decide(Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.9"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768),
	})
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
	if d.Reason != "no client hello seen" {
		t.Errorf("reason = %q, want the flow to be reported as unknown", d.Reason)
	}
}

func TestEnforceBlocksAServerHelloThatNegotiatedClassically(t *testing.T) {
	e := withPolicy(t, policy.ActionEnforce)
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("secure.gov", []uint16{tlsinspect.GroupX25519MLKEM768}),
	}
	if d := e.Decide(client); d.Verdict == VerdictDrop {
		t.Fatalf("the client hello should be allowed: %s", d.Reason)
	}
	server := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519),
	}
	d := e.Decide(server)
	if d.Verdict != VerdictDrop {
		t.Errorf("verdict = %v, want drop", d.Verdict)
	}
	if d.Reason != "PQC_NOT_NEGOTIATED" {
		t.Errorf("reason = %q, want PQC_NOT_NEGOTIATED", d.Reason)
	}
}

func TestAuditAcceptsAServerHelloThatNegotiatedClassically(t *testing.T) {
	e := withPolicy(t, policy.ActionAudit)
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519MLKEM768}),
	}
	e.Decide(client)
	server := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519),
	}
	d := e.Decide(server)
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
}

func TestNegotiatedHybridHandshakeIsMarkedAndPinned(t *testing.T) {
	e := withPolicy(t, policy.ActionRatchet)
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		// A real client lists the classical group among the ones it supports,
		// so the server is free to choose it.
		Payload: clientHello("saas.example.com", []uint16{tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupX25519}),
	}
	e.Decide(client)
	server := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768),
	}
	d := e.Decide(server)
	if d.Verdict != VerdictMark {
		t.Errorf("verdict = %v, want mark", d.Verdict)
	}
	if d.Posture != tlsinspect.PosturePQCNegotiated {
		t.Errorf("posture = %v, want PQC_NEGOTIATED", d.Posture)
	}
	if d.Group != "X25519MLKEM768" {
		t.Errorf("group = %q, want X25519MLKEM768", d.Group)
	}
}

func TestLegacyWeakServerHelloIsDroppedUnderEnforcement(t *testing.T) {
	e := withPolicy(t, policy.ActionEnforce)
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("secure.gov", []uint16{tlsinspect.GroupX25519MLKEM768}),
	}
	e.Decide(client)
	server := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS11, 0x1301, tlsinspect.GroupX25519MLKEM768),
	}
	d := e.Decide(server)
	if d.Posture != tlsinspect.PostureLegacyWeakTLS {
		t.Errorf("posture = %v, want LEGACY_WEAK_TLS", d.Posture)
	}
	if d.Reason != "LEGACY_WEAK_TLS" {
		t.Errorf("reason = %q, want LEGACY_WEAK_TLS", d.Reason)
	}
	if d.Verdict != VerdictDrop {
		t.Errorf("verdict = %v, want drop", d.Verdict)
	}
}

func TestLegacyWeakServerHelloIsAcceptedUnderAudit(t *testing.T) {
	e := withPolicy(t, policy.ActionAudit)
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519MLKEM768}),
	}
	e.Decide(client)
	server := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS11, 0x1301, tlsinspect.GroupX25519MLKEM768),
	}
	d := e.Decide(server)
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
	if d.Posture != tlsinspect.PostureLegacyWeakTLS {
		t.Errorf("posture = %v, want LEGACY_WEAK_TLS", d.Posture)
	}
}

func TestRatchetBlocksADowngradeOnTheServerSide(t *testing.T) {
	e := withPolicy(t, policy.ActionRatchet)
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("saas.example.com", []uint16{tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupX25519}),
	}
	e.Decide(client)
	pinned := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768),
	}
	e.Decide(pinned)

	// The same endpoint now answers a later handshake classically.
	downgrade := pinned
	downgrade.Payload = wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519)
	d := e.Decide(downgrade)
	if d.Verdict != VerdictDrop {
		t.Errorf("verdict = %v, want drop", d.Verdict)
	}
	if d.Reason != "PQC_DOWNGRADE_BLOCKED" {
		t.Errorf("reason = %q, want PQC_DOWNGRADE_BLOCKED", d.Reason)
	}
}

func TestRatchetAcceptsAnUnpinnedServerSideDowngrade(t *testing.T) {
	e := withPolicy(t, policy.ActionRatchet)
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("legacy.example.com", []uint16{tlsinspect.GroupX25519}),
	}
	e.Decide(client)
	server := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.9"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519),
	}
	d := e.Decide(server)
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
}

// TestClientHelloWithAPostQuantumOfferIsAccepted checks that a client
// offering a post-quantum group is let through rather than marked.
//
// The mark asks the operating system to let the rest of the connection past
// the daemon, and the rest of the connection includes the server's answer.
// Marking here would mean the daemon never learns what was negotiated, so
// the endpoint would never be pinned and a downgrade would never be seen.
func TestClientHelloWithAPostQuantumOfferIsAccepted(t *testing.T) {
	e := withPolicy(t, policy.ActionAudit)
	d := e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519MLKEM768}),
	})
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
	if d.Posture != tlsinspect.PosturePQCOffered {
		t.Errorf("posture = %v, want PQC_OFFERED", d.Posture)
	}
	if d.Group != "X25519MLKEM768" {
		t.Errorf("group = %q, want X25519MLKEM768", d.Group)
	}
	if d.SNI != "example.com" {
		t.Errorf("server name = %q, want example.com", d.SNI)
	}
}

func TestClientHelloWithOnlyAClassicalOfferIsAccepted(t *testing.T) {
	e := withPolicy(t, policy.ActionAudit)
	d := e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	if d.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", d.Verdict)
	}
	if d.Posture != tlsinspect.PostureClientClassicalOnly {
		t.Errorf("posture = %v, want CLIENT_CLASSICAL_ONLY", d.Posture)
	}
	if d.Group != "" {
		t.Errorf("group = %q, want it empty", d.Group)
	}
}

func TestFirstPQCGroupPrefersTheKeyShare(t *testing.T) {
	ch := &tlsinspect.ClientHello{
		KeyShareGroups:  []uint16{tlsinspect.GroupX25519, tlsinspect.GroupSecp256r1MLKEM768},
		SupportedGroups: []uint16{tlsinspect.GroupX25519MLKEM768},
	}
	if got := firstPQCGroup(ch); got != tlsinspect.GroupSecp256r1MLKEM768 {
		t.Errorf("group = %04x, want the one from the key share", got)
	}

	ch = &tlsinspect.ClientHello{
		SupportedGroups: []uint16{tlsinspect.GroupX25519, tlsinspect.GroupX25519MLKEM768},
	}
	if got := firstPQCGroup(ch); got != tlsinspect.GroupX25519MLKEM768 {
		t.Errorf("group = %04x, want the one from the supported groups", got)
	}

	ch = &tlsinspect.ClientHello{SupportedGroups: []uint16{tlsinspect.GroupX25519}}
	if got := firstPQCGroup(ch); got != 0 {
		t.Errorf("group = %04x, want none", got)
	}
}

func TestFlowKeyIsTheSameWhicheverEndIsSeen(t *testing.T) {
	e := bareEngine(t)
	client := Packet{
		SrcIP:   netip.MustParseAddr("192.0.2.10"),
		SrcPort: 44444,
		DstIP:   netip.MustParseAddr("203.0.113.5"),
		DstPort: 443,
	}
	server := Packet{
		SrcIP:   netip.MustParseAddr("203.0.113.5"),
		SrcPort: 443,
		DstIP:   netip.MustParseAddr("192.0.2.10"),
		DstPort: 44444,
	}
	if e.flowKey(client) != e.flowKey(server) {
		t.Error("a connection should be named the same from either end")
	}
}

func TestFlowsAreRememberedAndRecalled(t *testing.T) {
	e := bareEngine(t)
	p := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	}
	ch, err := tlsinspect.ParseClientHello(p.Payload)
	if err != nil {
		t.Fatal(err)
	}
	e.rememberFlow(p, &ch, func() bool { return false })
	if e.recallFlow(p) == nil {
		t.Fatal("the flow should be remembered")
	}
	other := p
	other.DstPort = 8443
	if e.recallFlow(other) != nil {
		t.Error("a different connection should not be recalled")
	}
}

func TestItua(t *testing.T) {
	cases := map[uint16]string{
		0:     "0",
		7:     "7",
		10:    "10",
		443:   "443",
		65535: "65535",
	}
	for value, want := range cases {
		if got := itoa(value); got != want {
			t.Errorf("itoa(%d) = %q, want %q", value, got, want)
		}
	}
}

func TestDroppedCounters(t *testing.T) {
	e := bareEngine(t)
	if e.DroppedCounters() != &e.counters.FlowsBlocked {
		t.Error("the helper should point at the blocked flow counter")
	}
}

func TestSubmitTimesOutWhenNoWorkerAnswers(t *testing.T) {
	e := New(Options{Timeout: 50 * time.Millisecond})
	start := time.Now()
	decision, ok := e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		Payload:   []byte{0xff},
	})
	elapsed := time.Since(start)
	if ok {
		t.Error("no worker should have answered")
	}
	if decision.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept: a timeout fails open", decision.Verdict)
	}
	if decision.Reason != "no answer in time" {
		t.Errorf("reason = %q, want no answer in time", decision.Reason)
	}
	if elapsed > 5*time.Second {
		t.Errorf("the call took %v, it should give up promptly", elapsed)
	}
	if e.counters.FlowsShed.Load() != 1 {
		t.Error("the timed out packet should be counted")
	}
}

func TestSubmitReturnsTheDecisionTheWorkerMade(t *testing.T) {
	e := New(Options{Timeout: 2 * time.Second})
	e.Start()
	defer e.Stop()
	decision, ok := e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519MLKEM768}),
	})
	if !ok {
		t.Fatal("the worker should have answered")
	}
	if decision.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept", decision.Verdict)
	}
	if e.counters.FlowsSeen.Load() == 0 {
		t.Error("the flow should have been counted")
	}
	if e.counters.FlowsAllowed.Load() == 0 {
		t.Error("the flow should have been counted as allowed")
	}
}

func TestTheCallersChannelCarriesTheDecision(t *testing.T) {
	e := New(Options{Timeout: 2 * time.Second})
	e.Start()
	defer e.Stop()
	result := make(chan Decision, 1)
	decision, ok := e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		Payload:   []byte{0xff},
		Result:    result,
	})
	if !ok {
		t.Fatal("the worker should have answered")
	}
	if decision.Reason != "not a client hello" {
		t.Errorf("reason = %q, want the packet to be reported as unreadable", decision.Reason)
	}
}

func TestAFullResultChannelDoesNotBlockTheWorker(t *testing.T) {
	e := New(Options{Timeout: 2 * time.Second})
	e.Start()
	defer e.Stop()
	// A channel that nobody is reading must not hold up the worker.
	result := make(chan Decision, 1)
	result <- Decision{Reason: "an earlier answer"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.handleSafely(Packet{
			Direction: tlsinspect.Outbound,
			Payload:   []byte{0xff},
			Result:    result,
		})
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the worker stayed blocked on a full channel")
	}
}

func TestEventsAreEmittedForAPacket(t *testing.T) {
	counters := &telemetry.Counters{}
	events, err := telemetry.NewWriter(telemetry.Options{Capacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	e := New(Options{Events: events, Counters: counters})
	e.Start()
	defer e.Stop()
	e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Process:   "curl",
		Unit:      "example.service",
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519MLKEM768}),
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && counters.FlowsSeen.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if counters.FlowsSeen.Load() == 0 {
		t.Fatal("the packet was never handled")
	}
}

func TestBlockedFlowsAreCounted(t *testing.T) {
	e := withPolicy(t, policy.ActionEnforce)
	e.Start()
	defer e.Stop()
	e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && e.counters.FlowsBlocked.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if e.counters.FlowsBlocked.Load() == 0 {
		t.Error("the blocked flow should have been counted")
	}
}

func TestNegotiatedFlowsAreCounted(t *testing.T) {
	e := withPolicy(t, policy.ActionAudit)
	e.Start()
	defer e.Stop()
	client := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("saas.example.com", []uint16{tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupX25519}),
	}
	server := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768),
	}
	e.Submit(client)
	e.Submit(server)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && e.counters.PQCFlows.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if e.counters.PQCFlows.Load() == 0 {
		t.Error("the negotiated flow should have been counted")
	}
}

func TestAPanicInTheDecisionPathIsContained(t *testing.T) {
	// A policy that cannot be consulted makes the decision path fail; the
	// worker must survive it and let the flow through.
	store := policy.NewStore(nil)
	e := New(Options{Policies: store, Timeout: 200 * time.Millisecond})
	e.Start()
	defer e.Stop()
	started := time.Now()
	decision, ok := e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	if !ok {
		t.Error("the caller should have been answered at once, not left to time out")
	}
	if decision.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept: a failure lets the flow through", decision.Verdict)
	}
	if elapsed := time.Since(started); elapsed >= 200*time.Millisecond {
		t.Errorf("the caller waited %v for the answer, it should have been given one at once", elapsed)
	}
	if e.counters.FlowsAllowed.Load() == 0 {
		t.Error("the flow should have been counted as allowed")
	}
	if e.counters.FlowsShed.Load() > 1 {
		t.Errorf("the flow was counted as shed %d times, want once", e.counters.FlowsShed.Load())
	}
}

func TestOldFlowsAreForgotten(t *testing.T) {
	e := bareEngine(t)
	p := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	}
	ch, err := tlsinspect.ParseClientHello(p.Payload)
	if err != nil {
		t.Fatal(err)
	}
	// Fill the shard with flows that were seen long ago.
	shard := e.shardFor(e.flowKey(p))
	old := time.Now().Add(-time.Hour)
	shard.mu.Lock()
	for i := 0; i < 4096; i++ {
		shard.flows["old-"+itoa(uint16(i))] = &flow{Seen: old}
	}
	shard.mu.Unlock()
	e.rememberFlow(p, &ch, func() bool { return false })
	if len(shard.flows) > 4096 {
		t.Errorf("the shard still holds %d flows, the stale ones should have been forgotten", len(shard.flows))
	}
}

func TestStopEndsTheWorkers(t *testing.T) {
	e := New(Options{})
	e.Start()
	e.Stop()
	// The queue is still open, but nothing is reading it.
	e.Submit(Packet{Payload: []byte{0xff}})
}

// TestAServerAnswerIsJudgedAgainstTheServerAddress checks that a zone that
// names the server's address covers the server's answer, and not only the
// request that went to it.
//
// On the answer the destination address is the local host, so a zone that
// matched on the destination would never have covered the server.
func TestAServerAnswerIsJudgedAgainstTheServerAddress(t *testing.T) {
	rs, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(&policy.Compiled{
		Mode: policy.ActionAudit,
		Zones: []policy.Zone{{
			Name:     "crown-jewels",
			Action:   policy.ActionEnforce,
			Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}},
	})
	e := New(Options{Policies: store, Ratchet: rs})

	// The request goes to the server and offers the hybrid group, so it is
	// let through.
	e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupX25519}),
	})

	// The server answers with a classical key exchange. The answer comes
	// from the address the zone names, so the zone covers it.
	d := e.Decide(Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.9"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519),
	})
	if d.Verdict != VerdictDrop {
		t.Fatalf("the answer verdict = %v, want drop", d.Verdict)
	}
	if d.Zone != "crown-jewels" {
		t.Errorf("zone = %q, want crown-jewels", d.Zone)
	}
}

// TestAServerThatNamesAnUnofferedGroupIsNotPinned checks that a server cannot
// claim a key exchange the client never asked for.
//
// A server that names a group outside the client's list has not done the
// handshake the client asked for, so the answer is not evidence that the
// endpoint can do post-quantum key exchange, and the endpoint is not pinned.
func TestAServerThatNamesAnUnofferedGroupIsNotPinned(t *testing.T) {
	e := withPolicy(t, policy.ActionAudit)

	// The client offers the hybrid group and the classical one.
	e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.5"),
		DstPort:   443,
		Payload:   clientHello("saas.example.com", []uint16{tlsinspect.GroupX25519MLKEM768}),
	})

	// The server answers with a group the client never listed.
	d := e.Decide(Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.5"),
		SrcPort:   443,
		DstIP:     netip.MustParseAddr("192.0.2.10"),
		DstPort:   44444,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupSecp256r1),
	})
	if d.Posture == tlsinspect.PosturePQCNegotiated {
		t.Fatal("a handshake the client could not have accepted was called post-quantum")
	}
	if d.Reason != "SERVER_NAMED_A_GROUP_THE_CLIENT_DID_NOT_OFFER" {
		t.Errorf("reason = %q, want the reason to be named", d.Reason)
	}
	if _, pinned := e.ratchet.Lookup("saas.example.com", "203.0.113.5"); pinned {
		t.Fatal("an endpoint that named an unoffered group was pinned")
	}
}
