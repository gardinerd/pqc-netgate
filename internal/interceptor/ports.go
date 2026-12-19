// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package interceptor

import (
	"net/netip"
	"slices"
	"sort"
)

// The protocols a port can be inspected for, besides TLS itself.
const (
	ProtocolSSH      = "ssh"
	ProtocolSMTP     = "smtp"
	ProtocolIMAP     = "imap"
	ProtocolPostgres = "postgres"
)

// Ports says which server ports are inspected, and for what.
type Ports struct {
	// TLS are the ports where a connection starts with a TLS handshake, over
	// TCP or over QUIC.
	TLS []uint16
	// Protocols are the TCP ports of the other inspected protocols, by
	// protocol name.
	Protocols map[string][]uint16
	// FailClosed are the address ranges whose connections are refused when
	// the daemon cannot judge them. An interceptor that holds packets in the
	// operating system keeps them from passing while the daemon is not
	// answering. See FailClosedCapable.
	FailClosed []netip.Prefix
	// FailClosedPinned are the address ranges in which only the addresses
	// that have a pin are refused when the daemon cannot judge them. The
	// daemon says which addresses those are with SetPinned. See
	// PinnedCapable.
	FailClosedPinned []netip.Prefix
}

// DefaultPorts is what is inspected when the policy does not say.
func DefaultPorts() Ports {
	return Ports{TLS: []uint16{443, 8443}}
}

// TCP returns every inspected TCP port, in order and without repeats.
func (p Ports) TCP() []uint16 {
	out := slices.Clone(p.TLS)
	for _, ports := range p.Protocols {
		out = append(out, ports...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ProtocolFor returns the protocol inspected on a TCP port, or an empty
// string for plain TLS and for ports that are not inspected.
func (p Ports) ProtocolFor(port uint16) string {
	names := make([]string, 0, len(p.Protocols))
	for name := range p.Protocols {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if slices.Contains(p.Protocols[name], port) {
			return name
		}
	}
	return ""
}

// Equal reports whether two sets of ports inspect the same things.
func (p Ports) Equal(other Ports) bool {
	if !slices.Equal(p.TLS, other.TLS) || len(p.Protocols) != len(other.Protocols) || !slices.Equal(p.FailClosed, other.FailClosed) || !slices.Equal(p.FailClosedPinned, other.FailClosedPinned) {
		return false
	}
	for name, ports := range p.Protocols {
		if !slices.Equal(ports, other.Protocols[name]) {
			return false
		}
	}
	return true
}

// FailClosedCapable is implemented by interceptors that can keep a packet from
// passing while the daemon is not answering, for the ranges in
// Ports.FailClosed. Without it the daemon can refuse such a connection only
// while it is running.
type FailClosedCapable interface {
	FailsClosed() bool
}

// PinnedCapable is implemented by interceptors that can keep a packet from
// passing while the daemon is not answering for individual addresses, which is
// what the ranges in Ports.FailClosedPinned need: the daemon gives the
// addresses that have a pin, and a connection to one of them stops when the
// daemon is gone.
type PinnedCapable interface {
	// FailsClosedPinned says that the addresses given to SetPinned are held.
	FailsClosedPinned() bool
	// SetPinned replaces the addresses that are held. It may be called before
	// the interceptor is attached, and the addresses are held from the moment
	// it is.
	SetPinned(addrs []netip.Addr) error
}

// FailClosedReasoner is implemented by an interceptor that can say why it
// cannot keep a connection closed, so that the warning an operator is given
// is the real reason.
type FailClosedReasoner interface {
	FailClosedReason() string
}

// Configurable is implemented by interceptors whose ports can be set, before
// they are attached and while they are running.
type Configurable interface {
	SetPorts(Ports) error
}
