// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// shippedRules loads the rule set the packages install.
func shippedRules(t *testing.T) *rules.Set {
	t.Helper()
	files, err := filepath.Glob("../../rules/*.toml")
	if err != nil || len(files) == 0 {
		t.Fatalf("the shipped rule files were not found: %v", err)
	}
	var set *rules.Set
	for _, file := range files {
		next, err := rules.Compile(readFile(t, file), file, rules.ScopeProduct)
		if err != nil {
			t.Fatal(err)
		}
		if set == nil {
			set = next
		} else if set, err = rules.Merge(set, next); err != nil {
			t.Fatal(err)
		}
	}
	return set
}

// bareServerHello is a ServerHello with no extensions block at all, which is
// how a server that speaks TLS 1.0 or 1.1 may answer.
func bareServerHello(version, suite uint16) []byte {
	body := binary.BigEndian.AppendUint16(nil, version)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint16(body, suite)
	body = append(body, 0)
	return append([]byte{2, 0, 0, byte(len(body))}, body...)
}

type shippedCase struct {
	name string
	// pinned says the server has negotiated post-quantum before.
	pinned bool
	// client is the groups the ClientHello offers.
	client []uint16
	// server is the ServerHello. When it is nil the ClientHello is what is
	// judged.
	server []byte
	rules  []int
	score  int
}

var (
	classicalOffer = []uint16{tlsinspect.GroupX25519}
	hybridOffer    = []uint16{0x11ec, tlsinspect.GroupX25519}
)

func shippedCases() []shippedCase {
	return []shippedCase{
		{name: "classical client", client: classicalOffer, rules: []int{100120}, score: 10},
		{name: "hybrid client", client: hybridOffer},
		{name: "classical client to a pinned server", pinned: true, client: classicalOffer, rules: []int{100160}, score: 50},
		{name: "hybrid client to a pinned server", pinned: true, client: hybridOffer},
		{name: "hybrid negotiated", client: hybridOffer, server: wire.ServerHello(0x0304, 0x1301, 0x11ec), rules: []int{100100}},
		{name: "hybrid offered, classical agreed", client: hybridOffer, server: wire.ServerHello(0x0304, 0x1301, 0x001d), rules: []int{100110}, score: 20},
		{name: "pinned server answers classically", pinned: true, client: hybridOffer, server: wire.ServerHello(0x0304, 0x1301, 0x001d), rules: []int{100150}, score: 50},
		{name: "pinned server answers hybrid", pinned: true, client: hybridOffer, server: wire.ServerHello(0x0304, 0x1301, 0x11ec), rules: []int{100100}},
		{name: "group that was not offered", client: classicalOffer, server: wire.ServerHello(0x0304, 0x1301, 0x0018), rules: []int{100140}, score: 40},
		{name: "RC4", client: classicalOffer, server: wire.ServerHello(0x0303, 0x0005, 0), rules: []int{100130}, score: 30},
		{name: "3DES", client: classicalOffer, server: wire.ServerHello(0x0303, 0x000a, 0), rules: []int{100130}, score: 30},
		{name: "TLS 1.0", client: classicalOffer, server: wire.ServerHello(0x0301, 0xc013, 0), rules: []int{100130}, score: 30},
		{name: "TLS 1.1", client: classicalOffer, server: wire.ServerHello(0x0302, 0xc013, 0), rules: []int{100130}, score: 30},
		{name: "TLS 1.0, no extensions", client: classicalOffer, server: bareServerHello(0x0301, 0x002f), rules: []int{100130}, score: 30},
		{name: "TLS 1.2, sound cipher", client: classicalOffer, server: wire.ServerHello(0x0303, 0xc02f, 0)},
		{name: "TLS 1.3, classical on both sides", client: classicalOffer, server: wire.ServerHello(0x0304, 0x1301, 0x001d)},
	}
}

// TestTheShippedRules runs real handshake messages through the engine with the
// rule set that is installed on a host, and checks which rules fire.
func TestTheShippedRules(t *testing.T) {
	for _, c := range shippedCases() {
		t.Run(c.name, func(t *testing.T) {
			pins, err := ratchet.NewStore("")
			if err != nil {
				t.Fatal(err)
			}
			e := New(Options{
				Rules:    shippedRules(t),
				Ratchet:  pins,
				Policies: policy.NewStore(&policy.Compiled{Mode: policy.ActionAudit}),
			})
			client, server := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.9")
			if c.pinned {
				pins.Pin("example.com", server.String(), 0x11ec, "X25519MLKEM768")
			}
			d := e.Decide(Packet{
				Direction: tlsinspect.Outbound,
				SrcIP:     client, SrcPort: 51000, DstIP: server, DstPort: 443,
				Payload: clientHello("example.com", c.client),
			})
			if c.server != nil {
				d = e.Decide(Packet{
					Direction: tlsinspect.Inbound,
					SrcIP:     server, SrcPort: 443, DstIP: client, DstPort: 51000,
					Payload: c.server,
				})
			}
			if !slices.Equal(d.Rules, c.rules) || d.Score != c.score {
				t.Errorf("rules %v with score %d, want %v with score %d (posture %v, reason %q)",
					d.Rules, d.Score, c.rules, c.score, d.Posture, d.Reason)
			}
		})
	}
}

// TestEveryShippedRuleHasACase fails when a rule is added without a handshake
// that shows it firing.
func TestEveryShippedRuleHasACase(t *testing.T) {
	covered := map[int]bool{}
	for _, c := range shippedCases() {
		for _, id := range c.rules {
			covered[id] = true
		}
	}
	for _, rule := range shippedRules(t).Rules {
		if !covered[int(rule.Id)] {
			t.Errorf("no handshake in shippedCases fires rule %d (%s)", rule.Id, rule.Description)
		}
	}
}

func TestTheShippedRulesMatchTheirLock(t *testing.T) {
	if err := rules.VerifyHash("../../.rules.lock", shippedRules(t)); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A pin means the server has done post-quantum before. However it answers
// below that, it is a downgrade.
func TestRatchetBlocksEveryKindOfDowngradeFromAPinnedServer(t *testing.T) {
	for name, answer := range map[string][]byte{
		"TLS 1.3, classical":     wire.ServerHello(0x0304, 0x1301, 0x001d),
		"TLS 1.2, sound cipher":  wire.ServerHello(0x0303, 0xc02f, 0),
		"TLS 1.2, 3DES":          wire.ServerHello(0x0303, 0x000a, 0),
		"TLS 1.2, RC4":           wire.ServerHello(0x0303, 0x0005, 0),
		"TLS 1.1":                wire.ServerHello(0x0302, 0xc013, 0),
		"TLS 1.0":                wire.ServerHello(0x0301, 0xc013, 0),
		"TLS 1.0, no extensions": bareServerHello(0x0301, 0x002f),
	} {
		for _, pinned := range []bool{true, false} {
			pins, err := ratchet.NewStore("")
			if err != nil {
				t.Fatal(err)
			}
			e := New(Options{
				Ratchet:  pins,
				Policies: policy.NewStore(&policy.Compiled{Mode: policy.ActionRatchet}),
			})
			client, server := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.9")
			if pinned {
				pins.Pin("example.com", server.String(), 0x11ec, "X25519MLKEM768")
			}
			e.Decide(Packet{
				Direction: tlsinspect.Outbound,
				SrcIP:     client, SrcPort: 51000, DstIP: server, DstPort: 443,
				Payload: clientHello("example.com", hybridOffer),
			})
			d := e.Decide(Packet{
				Direction: tlsinspect.Inbound,
				SrcIP:     server, SrcPort: 443, DstIP: client, DstPort: 51000,
				Payload: answer,
			})
			want := VerdictAccept
			if pinned {
				want = VerdictDrop
			}
			if d.Verdict != want {
				t.Errorf("%s, pinned %v: verdict %v, want %v (posture %v, reason %q)", name, pinned, d.Verdict, want, d.Posture, d.Reason)
			}
		}
	}
}
