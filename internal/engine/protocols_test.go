// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

func protocolEngine(t *testing.T, config string) *Engine {
	t.Helper()
	compiled, err := policy.CompileBytes([]byte(config), "test")
	if err != nil {
		t.Fatal(err)
	}
	pins, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{Policies: policy.NewStore(compiled), Ratchet: pins})
}

func findingPacket(f protoinspect.Finding, fromServer bool) Packet {
	local, remote := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.7")
	p := Packet{Direction: tlsinspect.Outbound, SrcIP: local, SrcPort: 40000, DstIP: remote, DstPort: 22, Protocol: f.Protocol, Finding: &f}
	if fromServer {
		p.Direction = tlsinspect.Inbound
		p.SrcIP, p.DstIP = remote, local
		p.SrcPort, p.DstPort = 22, 40000
	}
	return p
}

var (
	hybridKex    = []string{"mlkem768x25519-sha256", "curve25519-sha256"}
	classicalKex = []string{"curve25519-sha256"}
)

func ssh(client, server []string) protoinspect.Finding {
	return protoinspect.Finding{Protocol: "ssh", ClientKex: client, ServerKex: server}
}

func TestSSHIsNotBlockedUnlessThePolicySaysSo(t *testing.T) {
	e := protocolEngine(t, "mode = \"enforce\"\n[protocols.ssh]")
	for _, f := range []protoinspect.Finding{ssh(classicalKex, nil), ssh(classicalKex, classicalKex), ssh(hybridKex, classicalKex), ssh(nil, classicalKex)} {
		if d := e.Decide(findingPacket(f, f.ServerKex != nil)); d.Verdict == VerdictDrop {
			t.Fatalf("enforce without block = true refused %+v", f)
		}
	}
}

func TestSSHEnforce(t *testing.T) {
	e := protocolEngine(t, "mode = \"enforce\"\n[protocols.ssh]\nblock = true")
	for _, c := range []struct {
		f      protoinspect.Finding
		reason string
	}{
		{ssh(classicalKex, nil), "PQC_NOT_OFFERED"},
		{ssh(hybridKex, nil), ""},
		{ssh(hybridKex, classicalKex), "PQC_NOT_NEGOTIATED"},
		{ssh(nil, classicalKex), "PQC_NOT_NEGOTIATED"},
		{ssh(nil, hybridKex), ""},
		{ssh(hybridKex, hybridKex), ""},
	} {
		d := e.Decide(findingPacket(c.f, c.f.ServerKex != nil))
		if (d.Verdict == VerdictDrop) != (c.reason != "") || d.Reason != c.reason {
			t.Errorf("%+v: verdict %v reason %q, want reason %q", c.f, d.Verdict, d.Reason, c.reason)
		}
	}
}

func TestSSHRatchet(t *testing.T) {
	e := protocolEngine(t, "mode = \"ratchet\"\n[protocols.ssh]\nblock = true")
	downgrade := findingPacket(ssh(classicalKex, classicalKex), true)
	if d := e.Decide(downgrade); d.Verdict == VerdictDrop {
		t.Fatal("a server that was never seen doing better was refused")
	}
	if d := e.Decide(findingPacket(ssh(hybridKex, hybridKex), true)); d.Verdict != VerdictMark || d.Posture != tlsinspect.PosturePQCNegotiated {
		t.Fatalf("a hybrid exchange: %+v", d)
	}
	if d := e.Decide(downgrade); d.Verdict != VerdictDrop || d.Reason != "PQC_DOWNGRADE_BLOCKED" {
		t.Fatalf("the downgrade: %+v", d)
	}
}

func upgrade(offered, upgraded bool) protoinspect.Finding {
	return protoinspect.Finding{Protocol: "smtp", Known: true, Offered: offered, Requested: upgraded, Upgraded: upgraded}
}

func TestSTARTTLSStripped(t *testing.T) {
	e := protocolEngine(t, "mode = \"ratchet\"\n[protocols.smtp]\nblock = true")
	decide := func(f protoinspect.Finding) Decision { return e.Decide(findingPacket(f, f.Upgraded)) }
	if d := decide(upgrade(false, false)); d.Verdict == VerdictDrop || d.Reason != "STARTTLS_NOT_OFFERED" {
		t.Fatalf("a server that never offered it: %+v", d)
	}
	if d := decide(upgrade(true, true)); d.Verdict != VerdictAccept {
		t.Fatalf("an upgrade must stay under inspection for its TLS handshake: %+v", d)
	}
	if d := decide(upgrade(false, false)); d.Verdict != VerdictDrop || d.Reason != "STARTTLS_STRIPPED" {
		t.Fatalf("the offer disappearing: %+v", d)
	}
}

func TestSTARTTLSEnforce(t *testing.T) {
	blocking := protocolEngine(t, "mode = \"enforce\"\n[protocols.smtp]\nblock = true")
	if d := blocking.Decide(findingPacket(upgrade(true, false), false)); d.Verdict != VerdictDrop || d.Reason != "STARTTLS_NOT_USED" {
		t.Fatalf("%+v", d)
	}
	watching := protocolEngine(t, "mode = \"enforce\"\n[protocols.smtp]")
	if d := watching.Decide(findingPacket(upgrade(true, false), false)); d.Verdict == VerdictDrop || d.Posture != tlsinspect.PosturePlaintext {
		t.Fatalf("%+v", d)
	}
}

func TestProtocolLabel(t *testing.T) {
	for _, c := range []struct {
		p    Packet
		want string
	}{
		{Packet{Direction: tlsinspect.Outbound, DstPort: 853}, "dot"},
		{Packet{Direction: tlsinspect.Inbound, SrcPort: 853, Transport: "quic"}, "doq"},
		{Packet{Direction: tlsinspect.Outbound, DstPort: 443}, ""},
		{Packet{Protocol: "imap"}, "imap"},
	} {
		if got := protocolLabel(c.p); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
}

func TestAFindingReadFromACopyIsNeverRecordedAsRefused(t *testing.T) {
	e := protocolEngine(t, "mode = \"enforce\"\n[protocols.ssh]\nblock = true")
	p := findingPacket(ssh(classicalKex, classicalKex), true)
	if d := e.Decide(p); d.Verdict != VerdictDrop {
		t.Fatalf("the same finding, inline, should be refused: %+v", d)
	}
	p.Passive = true
	if d := e.Decide(p); d.Verdict == VerdictDrop {
		t.Fatalf("a passive finding was refused: %+v", d)
	}
}
