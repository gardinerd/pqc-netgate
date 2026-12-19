// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

func benchmarkEngine(b *testing.B) (*Engine, Packet, Packet) {
	b.Helper()
	pins, err := ratchet.NewStore("")
	if err != nil {
		b.Fatal(err)
	}
	e := New(Options{Policies: policy.NewStore(&policy.Compiled{Mode: policy.ActionEnforce}), Ratchet: pins})
	client, server := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.7")
	out := Packet{Direction: tlsinspect.Outbound, SrcIP: client, SrcPort: 40000, DstIP: server, DstPort: 443,
		Payload: wire.ClientHello(wire.ClientHelloOptions{
			LegacyVersion: tlsinspect.VersionTLS12,
			CipherSuites:  []uint16{0x1301, 0x1302, 0x1303},
			Groups:        []uint16{tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupX25519},
			KeyShare:      []uint16{tlsinspect.GroupX25519MLKEM768},
			Versions:      []uint16{tlsinspect.VersionTLS13},
			SNI:           "vault.example.gov",
		})}
	in := Packet{Direction: tlsinspect.Inbound, SrcIP: server, SrcPort: 443, DstIP: client, DstPort: 40000,
		Payload: wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768)}
	return e, out, in
}

func BenchmarkDecideClientHello(b *testing.B) {
	e, out, _ := benchmarkEngine(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		e.Decide(out)
	}
}

func BenchmarkDecideServerHello(b *testing.B) {
	e, out, in := benchmarkEngine(b)
	e.Decide(out)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Decide(in)
	}
}

// BenchmarkSubmit measures a decision including the queue and the worker.
func BenchmarkSubmit(b *testing.B) {
	e, out, _ := benchmarkEngine(b)
	e.Start()
	defer e.Stop()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Submit(out)
	}
}

// BenchmarkNewConnections measures a decision when every packet is from a
// connection that has not been seen, so the flow tables grow throughout.
func BenchmarkNewConnections(b *testing.B) {
	e, out, _ := benchmarkEngine(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		out.SrcIP = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		e.handleSafely(out)
	}
}
