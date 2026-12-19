// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package interceptor

import (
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
	if !slices.Equal(p.TLS, other.TLS) || len(p.Protocols) != len(other.Protocols) {
		return false
	}
	for name, ports := range p.Protocols {
		if !slices.Equal(ports, other.Protocols[name]) {
			return false
		}
	}
	return true
}

// Configurable is implemented by interceptors whose ports can be set, before
// they are attached and while they are running.
type Configurable interface {
	SetPorts(Ports) error
}
