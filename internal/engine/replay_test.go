// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

func replayEngine(t *testing.T) *Engine {
	t.Helper()
	pins, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{Ratchet: pins, Policies: policy.NewStore(&policy.Compiled{Mode: policy.ActionEnforce})})
}

func TestDecideRecorded(t *testing.T) {
	client, server := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.7")
	out := Packet{Direction: tlsinspect.Outbound, SrcIP: client, SrcPort: 40000, DstIP: server, DstPort: 443}
	in := Packet{Direction: tlsinspect.Inbound, SrcIP: server, SrcPort: 443, DstIP: client, DstPort: 40000}
	hello := func(groups ...uint16) *telemetry.Replay {
		return &telemetry.Replay{LegacyVersion: 0x0303, Ciphers: []uint16{0x1301}, SupportedVersions: []uint16{0x0304}, Groups: groups, KeyShares: groups, ALPN: []string{"h2"}}
	}
	answer := func(group uint16) *telemetry.Replay {
		return &telemetry.Replay{LegacyVersion: 0x0303, SelectedVersion: 0x0304, Cipher: 0x1301, Group: group, ALPN: []string{"h2"}}
	}

	e := replayEngine(t)
	if d := e.DecideRecorded(out, "a.example", hello(0x001d)); d.Verdict != VerdictDrop || d.SNI != "a.example" {
		t.Errorf("a classical ClientHello under enforce: %+v", d)
	}
	if d := e.DecideRecorded(out, "a.example", hello(0x11ec)); d.Verdict == VerdictDrop {
		t.Errorf("a hybrid ClientHello under enforce: %+v", d)
	}
	if d := e.DecideRecorded(in, "", answer(0x11ec)); d.Posture != tlsinspect.PosturePQCNegotiated {
		t.Errorf("a hybrid ServerHello: %+v", d)
	}
}

func TestDecideRecordedFinding(t *testing.T) {
	p := Packet{Direction: tlsinspect.Outbound, Protocol: "ssh", SrcIP: netip.MustParseAddr("192.0.2.1"), DstIP: netip.MustParseAddr("203.0.113.7"), DstPort: 22}
	d := replayEngine(t).DecideRecordedFinding(p, &telemetry.Replay{ClientKex: []string{"curve25519-sha256"}, ServerKex: []string{"curve25519-sha256"}})
	if d.Replay != nil || d.Posture == tlsinspect.PosturePQCNegotiated {
		t.Fatalf("a classical key exchange was judged as %+v", d)
	}
}
