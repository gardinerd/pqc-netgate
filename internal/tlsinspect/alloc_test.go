// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !race && !asan

package tlsinspect

import (
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// The parsers run for every connection the host makes, on buffers the caller
// reuses. They are not allowed to allocate.
func TestTheParsersDoNotAllocate(t *testing.T) {
	var ch ClientHello
	if n := testing.AllocsPerRun(1000, func() {
		ch.Reset()
		if err := ParseClientHelloInto(&ch, benchmarkClientHello); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("parsing a ClientHello allocates %v times", n)
	}
	answer := wire.ServerHello(VersionTLS13, 0x1301, GroupX25519MLKEM768)
	var sh ServerHello
	if n := testing.AllocsPerRun(1000, func() {
		sh.Reset()
		if err := ParseServerHelloInto(&sh, answer); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("parsing a ServerHello allocates %v times", n)
	}
}
