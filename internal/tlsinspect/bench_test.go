// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package tlsinspect

import (
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/wire"
)

var benchmarkClientHello = wire.ClientHello(wire.ClientHelloOptions{
	LegacyVersion: VersionTLS12,
	CipherSuites:  []uint16{0x1301, 0x1302, 0x1303},
	Groups:        []uint16{GroupX25519MLKEM768, GroupX25519, GroupSecp256r1},
	KeyShare:      []uint16{GroupX25519MLKEM768, GroupX25519},
	Versions:      []uint16{VersionTLS13, VersionTLS12},
	SNI:           "vault.example.gov",
})

// BenchmarkParseClientHello measures the parser on the hot path.
func BenchmarkParseClientHello(b *testing.B) {
	var ch ClientHello
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ParseClientHelloInto(&ch, benchmarkClientHello); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkParseClientHelloCold measures the parser when the destination is
// new every time, which is what a caller that does not reuse a buffer sees.
func BenchmarkParseClientHelloCold(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseClientHello(benchmarkClientHello); err != nil {
			b.Fatal(err)
		}
	}
}
