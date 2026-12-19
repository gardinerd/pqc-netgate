// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func ipPacket(v6 bool, proto byte, src, dst uint16, payload []byte) []byte {
	var header []byte
	if v6 {
		header = make([]byte, 40)
		header[0], header[6] = 0x60, proto
	} else {
		header = make([]byte, 20)
		header[0], header[9] = 0x45, proto
		copy(header[12:], []byte{192, 0, 2, 1, 203, 0, 113, 7})
	}
	transport := make([]byte, 20)
	binary.BigEndian.PutUint16(transport, src)
	binary.BigEndian.PutUint16(transport[2:], dst)
	transport[12] = 0x50
	return append(append(header, transport...), payload...)
}

func TestCaptureFilter(t *testing.T) {
	ports := make([]uint16, 0, 64)
	for n := 0; n < 63; n++ {
		ports = append(ports, uint16(9000+n))
	}
	ports = append(ports, 443)
	vm, err := bpf.NewVM(captureFilter(ports))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		packet []byte
		want   bool
	}{
		{"ipv4 to 443", ipPacket(false, 6, 40000, 443, nil), true},
		{"ipv4 from 443", ipPacket(false, 6, 443, 40000, nil), true},
		{"ipv4 udp to 443", ipPacket(false, 17, 40000, 443, nil), true},
		{"ipv4 to 80", ipPacket(false, 6, 40000, 80, nil), false},
		{"ipv4 icmp", ipPacket(false, 1, 443, 443, nil), false},
		{"ipv6 to 9000", ipPacket(true, 6, 40000, 9000, nil), true},
		{"ipv6 from 9062", ipPacket(true, 17, 9062, 40000, nil), true},
		{"ipv6 to 80", ipPacket(true, 6, 40000, 80, nil), false},
		{"not ip", []byte{0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01}, false},
	} {
		n, err := vm.Run(c.packet)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.want {
			t.Errorf("%s: kept = %v, want %v", c.name, n > 0, c.want)
		}
	}
}

func TestMonitorObserve(t *testing.T) {
	m := NewMonitor()
	record := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4}
	p, ok := m.observe(ipPacket(false, 6, 40000, 443, record), unix.PACKET_OUTGOING, time.Now())
	if !ok || p.Direction != interceptor.Outbound || len(p.Payload) != len(record) {
		t.Fatalf("an outgoing record: %+v %v", p, ok)
	}
	p, ok = m.observe(ipPacket(false, 6, 443, 40000, record), unix.PACKET_HOST, time.Now())
	if !ok || p.Direction != interceptor.Inbound {
		t.Fatalf("an incoming record: %+v %v", p, ok)
	}
	if _, ok := m.observe(ipPacket(false, 6, 40000, 443, record), unix.PACKET_HOST, time.Now()); ok {
		t.Fatal("a connection to a server on this host was reported as one it made")
	}
	if err := m.SetPorts(interceptor.Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{"postgres": {5432}}}); err != nil {
		t.Fatal(err)
	}
	startup := []byte{0, 0, 0, 9, 0, 3, 0, 0, 0}
	p, ok = m.observe(ipPacket(false, 6, 40000, 5432, startup), unix.PACKET_OUTGOING, time.Now())
	if !ok || p.Finding == nil || p.Protocol != "postgres" {
		t.Fatalf("a plaintext startup message: %+v %v", p, ok)
	}
}
