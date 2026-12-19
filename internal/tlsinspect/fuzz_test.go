// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package tlsinspect

import (
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// FuzzParseHandshake checks that no input makes the parser panic, and that
// whatever it accepts is classified.
func FuzzParseHandshake(f *testing.F) {
	f.Add(wire.ClientHello(wire.ClientHelloOptions{
		LegacyVersion: VersionTLS12,
		CipherSuites:  []uint16{0x1301, 0x1302},
		Groups:        []uint16{GroupX25519, GroupX25519MLKEM768},
		KeyShare:      []uint16{GroupX25519MLKEM768},
		Versions:      []uint16{VersionTLS13},
		SNI:           "example.gov",
	}))
	f.Add(wire.ServerHello(VersionTLS13, 0x1301, GroupX25519MLKEM768))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00})
	f.Add([]byte{})
	f.Add(wire.Record(wire.ClientHello(wire.ClientHelloOptions{
		LegacyVersion: VersionTLS12,
		CipherSuites:  []uint16{0x1301},
		GREASE:        true,
	})))

	f.Fuzz(func(t *testing.T, data []byte) {
		var ch ClientHello
		if err := ParseClientHelloInto(&ch, data); err == nil {
			posture := Classify(&ch, nil)
			if posture == PostureUnknown {
				t.Fatalf("a parsed client hello was not classified")
			}
			_ = ch.OffersPQC()
			_ = ch.SNI
		}
		var sh ServerHello
		if err := ParseServerHelloInto(&sh, data); err == nil {
			posture := Classify(&ch, &sh)
			if posture == PostureUnknown {
				t.Fatalf("a parsed server hello was not classified")
			}
		}
	})
}
