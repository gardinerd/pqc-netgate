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

func TestMinimumTLSVersion(t *testing.T) {
	cases := []struct {
		name   string
		policy string
		want   Verdict
	}{
		{"no minimum", `mode = "ratchet"`, VerdictAccept},
		{"below the minimum", "mode = \"ratchet\"\nmin_tls = \"1.3\"", VerdictDrop},
		{"at the minimum", "mode = \"ratchet\"\nmin_tls = \"1.2\"", VerdictAccept},
		{"audit never refuses", "mode = \"audit\"\nmin_tls = \"1.3\"", VerdictAccept},
		{"a zone sets its own", "mode = \"ratchet\"\n[[zones]]\nname = \"z\"\naction = \"ratchet\"\nmin_tls = \"1.3\"\nsni = [\"old.example\"]", VerdictDrop},
		{"another zone's does not apply", "mode = \"ratchet\"\n[[zones]]\nname = \"z\"\naction = \"ratchet\"\nmin_tls = \"1.3\"\nsni = [\"other.example\"]", VerdictAccept},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			compiled, err := policy.CompileBytes([]byte(c.policy), "test")
			if err != nil {
				t.Fatal(err)
			}
			pins, _ := ratchet.NewStore("")
			e := New(Options{Policies: policy.NewStore(compiled), Ratchet: pins})
			client, server := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.7")
			e.Decide(Packet{Direction: tlsinspect.Outbound, SrcIP: client, SrcPort: 40000, DstIP: server, DstPort: 443,
				Payload: clientHello("old.example", []uint16{0x001d})})
			d := e.Decide(Packet{Direction: tlsinspect.Inbound, SrcIP: server, SrcPort: 443, DstIP: client, DstPort: 40000,
				Payload: tls12ServerHello()})
			if d.Verdict != c.want {
				t.Fatalf("verdict %v (%s), want %v", d.Verdict, d.Reason, c.want)
			}
			if c.want == VerdictDrop && d.Reason != "TLS_VERSION_BELOW_MINIMUM" {
				t.Fatalf("reason %q", d.Reason)
			}
		})
	}
}

// tls12ServerHello is a TLS 1.2 answer with a modern cipher suite and no
// extensions.
func tls12ServerHello() []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0xc0, 0x2f, 0x00)
	msg := append([]byte{0x02, 0x00, 0x00, byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, 0x00, byte(len(msg))}, msg...)
}
