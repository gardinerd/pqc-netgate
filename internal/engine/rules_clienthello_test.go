// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// A rule about the client's hello has to be able to see the hello, in either
// phase.
func TestRulesSeeWhatTheClientSent(t *testing.T) {
	cases := []struct {
		match string
		want  bool
	}{
		{`client_groups = { has_group = "X25519" }`, true},
		{`client_groups = { has_group = "SecP384r1" }`, false},
		{`client_groups = { is_post_quantum = true }`, true},
		{`client_key_share = { is_classical = true }`, true},
		{`client_version = { equals = "TLS1.3" }`, true},
		{`client_version = { at_most = "TLS1.2" }`, false},
		{`legacy_version = { equals = "TLS1.2" }`, true},
		{`alpn = { contains = "h2" }`, true},
		{`alpn = { contains = "imap" }`, false},
	}
	hello := wire.ClientHello(wire.ClientHelloOptions{
		LegacyVersion: 0x0303,
		CipherSuites:  []uint16{0x1301},
		Groups:        []uint16{tlsinspect.GroupX25519, 0x11EC},
		KeyShare:      []uint16{tlsinspect.GroupX25519},
		Versions:      []uint16{0x0a0a, 0x0303, 0x0304},
		ALPN:          []string{"h2", "http/1.1"},
		SNI:           "example.com",
	})
	client, server := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.9")
	out := Packet{Direction: tlsinspect.Outbound, SrcIP: client, SrcPort: 51000, DstIP: server, DstPort: 443, Payload: hello}
	in := Packet{Direction: tlsinspect.Inbound, SrcIP: server, SrcPort: 443, DstIP: client, DstPort: 51000,
		Payload: wire.ServerHello(0x0304, 0x1301, 0x11EC)}

	for _, phase := range []string{"client_hello", "server_hello"} {
		for _, tc := range cases {
			t.Run(phase+" "+tc.match, func(t *testing.T) {
				set, err := rules.Compile([]byte(`
[[rules]]
id = 200100
phase = "`+phase+`"
description = "a test rule"
severity = "medium"
score = 5

[rules.match]
`+tc.match+"\n"), "test", rules.ScopeOperator)
				if err != nil {
					t.Fatal(err)
				}
				pins, err := ratchet.NewStore("")
				if err != nil {
					t.Fatal(err)
				}
				e := New(Options{Rules: set, Ratchet: pins})
				d := e.Decide(out)
				if phase == "server_hello" {
					d = e.Decide(in)
				}
				if got := len(d.Rules) == 1; got != tc.want {
					t.Errorf("fired = %v, want %v (decision %+v)", got, tc.want, d)
				}
			})
		}
	}
}
