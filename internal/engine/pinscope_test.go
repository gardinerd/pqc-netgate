// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

func TestPinScope(t *testing.T) {
	const home, moved = "203.0.113.7", "198.51.100.9"
	cases := []struct {
		name, policy, sni, addr string
		want                    Verdict
	}{
		{"same name, same address", `mode = "ratchet"`, "cdn.example", home, VerdictDrop},
		{"same name, new address", `mode = "ratchet"`, "cdn.example", moved, VerdictDrop},
		{"another name, same address", `mode = "ratchet"`, "other.example", home, VerdictAccept},
		{"address scope, new address", "mode = \"ratchet\"\npin_scope = \"address\"", "cdn.example", moved, VerdictAccept},
		{"address scope, same address", "mode = \"ratchet\"\npin_scope = \"address\"", "cdn.example", home, VerdictDrop},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			compiled, err := policy.CompileBytes([]byte(c.policy), "test")
			if err != nil {
				t.Fatal(err)
			}
			pins, _ := ratchet.NewStore("")
			pins.Pin("cdn.example", home, 0x11ec, "X25519MLKEM768")
			e := New(Options{Policies: policy.NewStore(compiled), Ratchet: pins})
			d := e.Decide(Packet{Direction: tlsinspect.Outbound, SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 40000,
				DstIP: netip.MustParseAddr(c.addr), DstPort: 443, Payload: clientHello(c.sni, []uint16{0x001d})})
			if d.Verdict != c.want {
				t.Fatalf("verdict %v (%s), want %v", d.Verdict, d.Reason, c.want)
			}
		})
	}
}
