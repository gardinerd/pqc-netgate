// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/netip"

	"github.com/gardinerd/pqc-netgate/internal/procinfo"
)

// Attributor says which local program opened a connection.
//
// The operating system knows, and the daemon asks it. The interface is
// here so that a caller can supply its own answer, which is what the tests
// do on the platforms where the operating system's own table cannot be
// written out by hand.
type Attributor interface {
	// Lookup returns the program that owns the local address and port.
	Lookup(addr netip.Addr, port uint16) (procinfo.Info, bool)
}

// UDPAttributor is implemented by an attributor that can also say which
// process owns a UDP socket, which is what a QUIC connection runs over.
type UDPAttributor interface {
	LookupUDP(addr netip.Addr, port uint16) (procinfo.Info, bool)
}

// DenialCounter is implemented by an attributor that can say how many lookups
// failed because the operating system refused to show it another user's
// process.
type DenialCounter interface {
	Denied() uint64
}
