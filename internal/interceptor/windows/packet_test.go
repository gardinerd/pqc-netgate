// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// ipv4TCP builds an IPv4 packet that carries a TCP segment.
func ipv4TCP(src, dst netip.Addr, srcPort, dstPort uint16, seq uint32, flags byte, payload []byte) []byte {
	packet := make([]byte, 20+20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = protocolTCP
	copy(packet[12:16], src.AsSlice())
	copy(packet[16:20], dst.AsSlice())
	tcp := packet[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], payload)
	return packet
}

// ipv6TCP builds an IPv6 packet that carries a TCP segment.
func ipv6TCP(src, dst netip.Addr, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	packet := make([]byte, 40+20+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)))
	packet[6] = protocolTCP
	copy(packet[8:24], src.AsSlice())
	copy(packet[24:40], dst.AsSlice())
	tcp := packet[40:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	copy(tcp[20:], payload)
	return packet
}

func TestParsePacketReadsTheFiveTuple(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	p, err := parsePacket(ipv4TCP(src, dst, 51000, 443, 1000, 0x18, []byte("hello")))
	if err != nil {
		t.Fatalf("parsePacket returned %v", err)
	}
	if p.src != src || p.dst != dst {
		t.Errorf("the addresses are %v and %v, want %v and %v", p.src, p.dst, src, dst)
	}
	if p.srcPort != 51000 || p.dstPort != 443 {
		t.Errorf("the ports are %d and %d, want 51000 and 443", p.srcPort, p.dstPort)
	}
	if p.seq != 1000 {
		t.Errorf("the sequence number is %d, want 1000", p.seq)
	}
	if string(p.payload) != "hello" {
		t.Errorf("the payload is %q, want %q", p.payload, "hello")
	}
	if p.syn {
		t.Error("the segment does not open the connection, but it was read as one that does")
	}
}

func TestParsePacketReadsTheSynchronisationFlag(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	p, err := parsePacket(ipv4TCP(src, dst, 51000, 443, 500, 0x02, nil))
	if err != nil {
		t.Fatalf("parsePacket returned %v", err)
	}
	if !p.syn {
		t.Error("the segment opens the connection, but it was not read as one that does")
	}
}

func TestParsePacketReadsIPv6(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1")
	dst := netip.MustParseAddr("2001:db8::2")

	p, err := parsePacket(ipv6TCP(src, dst, 51000, 443, 7, []byte("hello")))
	if err != nil {
		t.Fatalf("parsePacket returned %v", err)
	}
	if p.src != src || p.dst != dst {
		t.Errorf("the addresses are %v and %v, want %v and %v", p.src, p.dst, src, dst)
	}
	if p.srcPort != 51000 || p.dstPort != 443 {
		t.Errorf("the ports are %d and %d, want 51000 and 443", p.srcPort, p.dstPort)
	}
	if string(p.payload) != "hello" {
		t.Errorf("the payload is %q, want %q", p.payload, "hello")
	}
}

func TestParsePacketRefusesWhatItCannotRead(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	cases := []struct {
		name   string
		packet []byte
	}{
		{name: "an empty packet", packet: nil},
		{name: "a packet that is neither IPv4 nor IPv6", packet: []byte{0x55, 0x55, 0x55, 0x55}},
		{name: "an IPv4 packet that is too short", packet: []byte{0x45, 0x00}},
		{name: "an IPv6 packet that is too short", packet: make([]byte, 20)},
		{name: "a TCP segment that is too short", packet: ipv4TCP(src, dst, 1, 2, 3, 0, nil)[:30]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePacket(tc.packet); err == nil {
				t.Fatal("the packet was accepted")
			}
		})
	}
}

func TestParsePacketRefusesAPacketThatIsNotTCP(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	packet := ipv4TCP(src, dst, 1, 2, 3, 0, nil)
	packet[9] = 17 // UDP
	if _, err := parsePacket(packet); err == nil {
		t.Fatal("the packet was accepted although it does not carry TCP")
	}
}

func TestParsePacketRefusesAFragment(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	packet := ipv4TCP(src, dst, 1, 2, 3, 0, nil)
	binary.BigEndian.PutUint16(packet[6:8], 0x0020)
	if _, err := parsePacket(packet); err == nil {
		t.Fatal("the fragment was accepted")
	}
}

func TestParsePacketWalksPastAnIPv6Header(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1")
	dst := netip.MustParseAddr("2001:db8::2")

	// A hop by hop header sits between the IPv6 header and the transport
	// header. The IPv6 header names it, and it names the transport header
	// that follows it. Its length is in eight byte units, and it does not
	// count the first eight bytes of the header itself, so a length of one
	// is eight bytes in all.
	packet := ipv6TCP(src, dst, 51000, 443, 7, []byte("hello"))
	withHeader := make([]byte, 0, len(packet)+8)
	withHeader = append(withHeader, packet[:40]...)
	withHeader[6] = 0 // the next header is the hop by hop header
	hopByHop := []byte{protocolTCP, 0x00, 0, 0, 0, 0, 0, 0}
	withHeader = append(withHeader, hopByHop...)
	withHeader = append(withHeader, packet[40:]...)

	p, err := parsePacket(withHeader)
	if err != nil {
		t.Fatalf("parsePacket returned %v", err)
	}
	if p.srcPort != 51000 || p.dstPort != 443 {
		t.Errorf("the ports are %d and %d, want 51000 and 443", p.srcPort, p.dstPort)
	}
	if string(p.payload) != "hello" {
		t.Errorf("the payload is %q, want %q", p.payload, "hello")
	}
}

func TestParsePacketRefusesAnIPv6Fragment(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1")
	dst := netip.MustParseAddr("2001:db8::2")

	packet := ipv6TCP(src, dst, 1, 2, 3, nil)
	packet[6] = 44 // the next header is a fragment header
	if _, err := parsePacket(packet); err == nil {
		t.Fatal("the fragment was accepted")
	}
}

func TestParsePacketRefusesAnIPv6PacketThatIsTooShort(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1")
	dst := netip.MustParseAddr("2001:db8::2")

	// A header that claims to be longer than the packet.
	packet := ipv6TCP(src, dst, 1, 2, 3, nil)
	packet[6] = 0 // the next header is the hop by hop header
	packet[40] = protocolTCP
	packet[41] = 0xFF
	if _, err := parsePacket(packet); err == nil {
		t.Fatal("the packet was accepted")
	}
	// A packet that ends before the transport header begins.
	short := ipv6TCP(src, dst, 1, 2, 3, nil)[:42]
	if _, err := parsePacket(short); err == nil {
		t.Fatal("the packet was accepted")
	}
	// A packet that carries a protocol other than TCP.
	other := ipv6TCP(src, dst, 1, 2, 3, nil)
	other[6] = 17 // UDP
	if _, err := parsePacket(other); err == nil {
		t.Fatal("the packet was accepted")
	}
}

func TestParsePacketRefusesAWrongHeaderLength(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	packet := ipv4TCP(src, dst, 1, 2, 3, 0, nil)
	packet[0] = 0x4F // a header length of fifteen words, past the packet
	if _, err := parsePacket(packet); err == nil {
		t.Fatal("the packet was accepted")
	}
}
