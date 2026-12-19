// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package sandbox

import (
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

func TestAServerHelloIsParsedInTheChild(t *testing.T) {
	p := startParser(t)
	var sh tlsinspect.ServerHello
	if err := p.ServerHello(wire.ServerHello(0x0304, 0x1301, 0x11ec), &sh); err != nil {
		t.Fatal(err)
	}
	if sh.KeyShareGroup != 0x11ec || sh.CipherSuite != 0x1301 {
		t.Fatalf("got %+v", sh)
	}
}
