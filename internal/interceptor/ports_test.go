// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package interceptor

import (
	"slices"
	"testing"
)

func TestPortsTCP(t *testing.T) {
	p := Ports{TLS: []uint16{8443, 443}, Protocols: map[string][]uint16{
		ProtocolSSH:  {22},
		ProtocolSMTP: {587, 25, 443},
	}}
	if got, want := p.TCP(), []uint16{22, 25, 443, 587, 8443}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if !slices.Equal(p.TLS, []uint16{8443, 443}) {
		t.Fatalf("listing the ports reordered the TLS ports: %v", p.TLS)
	}
}

func TestPortsProtocolFor(t *testing.T) {
	p := Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{
		ProtocolSMTP: {25, 2525},
		ProtocolIMAP: {143, 2525},
	}}
	for port, want := range map[uint16]string{25: ProtocolSMTP, 143: ProtocolIMAP, 2525: ProtocolIMAP, 443: "", 9: ""} {
		if got := p.ProtocolFor(port); got != want {
			t.Errorf("port %d: got %q, want %q", port, got, want)
		}
	}
}

func TestPortsEqual(t *testing.T) {
	base := Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{ProtocolSSH: {22}}}
	for _, c := range []struct {
		name  string
		other Ports
		want  bool
	}{
		{"the same", Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{ProtocolSSH: {22}}}, true},
		{"another TLS port", Ports{TLS: []uint16{8443}, Protocols: base.Protocols}, false},
		{"no protocols", Ports{TLS: []uint16{443}}, false},
		{"another protocol", Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{ProtocolIMAP: {22}}}, false},
		{"another protocol port", Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{ProtocolSSH: {2222}}}, false},
	} {
		if got := base.Equal(c.other); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestDefaultPorts(t *testing.T) {
	p := DefaultPorts()
	if !slices.Equal(p.TLS, []uint16{443, 8443}) || len(p.Protocols) != 0 {
		t.Fatalf("%+v", p)
	}
}
