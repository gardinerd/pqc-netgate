// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package tcpreset

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func segmentOf(src, dst string, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload int) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	t := make([]byte, 32+payload) // a header with twelve bytes of options
	binary.BigEndian.PutUint16(t[0:], srcPort)
	binary.BigEndian.PutUint16(t[2:], dstPort)
	binary.BigEndian.PutUint32(t[4:], seq)
	binary.BigEndian.PutUint32(t[8:], ack)
	t[12] = 8 << 4
	t[13] = flags
	if s.Is4() {
		h := make([]byte, 20)
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(t)))
		h[9] = 6
		copy(h[12:], s.AsSlice())
		copy(h[16:], d.AsSlice())
		return append(h, t...)
	}
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(t)))
	h[6] = 6
	copy(h[8:], s.AsSlice())
	copy(h[24:], d.AsSlice())
	return append(h, t...)
}

// onesComplement adds up 16-bit words. A header whose checksum is right adds
// up to 0xffff.
func onesComplement(parts ...[]byte) uint16 {
	var s uint32
	for _, b := range parts {
		for i := 0; i < len(b); i += 2 {
			s += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

func check(t *testing.T, got []byte, src, dst string, srcPort, dstPort uint16, seq, ack uint32) {
	t.Helper()
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	offset, gotSrc, gotDst := 20, got[12:16], got[16:20]
	if s.Is6() {
		offset, gotSrc, gotDst = 40, got[8:24], got[24:40]
	} else if onesComplement(got[:20]) != 0xffff {
		t.Error("the IP checksum is wrong")
	}
	if len(got) != offset+20 {
		t.Fatalf("the reset is %d bytes, want %d", len(got), offset+20)
	}
	if !bytes.Equal(gotSrc, s.AsSlice()) || !bytes.Equal(gotDst, d.AsSlice()) {
		t.Errorf("the addresses are %v > %v, want %v > %v", gotSrc, gotDst, s, d)
	}
	tcp := got[offset:]
	if onesComplement(gotSrc, gotDst, []byte{0, 6, 0, 20}, tcp) != 0xffff {
		t.Error("the TCP checksum is wrong")
	}
	if p := binary.BigEndian.Uint16(tcp[0:]); p != srcPort {
		t.Errorf("source port = %d, want %d", p, srcPort)
	}
	if p := binary.BigEndian.Uint16(tcp[2:]); p != dstPort {
		t.Errorf("destination port = %d, want %d", p, dstPort)
	}
	if v := binary.BigEndian.Uint32(tcp[4:]); v != seq {
		t.Errorf("sequence number = %d, want %d", v, seq)
	}
	if v := binary.BigEndian.Uint32(tcp[8:]); v != ack {
		t.Errorf("acknowledgement = %d, want %d", v, ack)
	}
	if tcp[13] != 0x14 {
		t.Errorf("flags = %#x, want RST and ACK", tcp[13])
	}
}

func TestToSender(t *testing.T) {
	for _, c := range []struct{ name, client, server string }{
		{"IPv4", "192.0.2.10", "198.51.100.7"},
		{"IPv6", "2001:db8::10", "2001:db8::7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ToSender(segmentOf(c.client, c.server, 51000, 443, 1000, 9000, 0x18, 200))
			if !ok {
				t.Fatal("no reset was built")
			}
			check(t, got, c.server, c.client, 443, 51000, 9000, 1200)
		})
	}
}

func TestToReceiver(t *testing.T) {
	for _, c := range []struct{ name, client, server string }{
		{"IPv4", "192.0.2.10", "198.51.100.7"},
		{"IPv6", "2001:db8::10", "2001:db8::7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ToReceiver(segmentOf(c.server, c.client, 443, 51000, 9000, 1200, 0x18, 90))
			if !ok {
				t.Fatal("no reset was built")
			}
			check(t, got, c.server, c.client, 443, 51000, 9000, 1200)
		})
	}
}

func TestSequenceNumbersWrap(t *testing.T) {
	got, ok := ToSender(segmentOf("192.0.2.10", "198.51.100.7", 51000, 443, 0xffffff00, 9000, 0x18, 512))
	if !ok {
		t.Fatal("no reset was built")
	}
	check(t, got, "198.51.100.7", "192.0.2.10", 443, 51000, 9000, 256)
}

func TestWhatIsNotAnswered(t *testing.T) {
	good := segmentOf("192.0.2.10", "198.51.100.7", 51000, 443, 1, 1, 0x18, 10)
	udp := append([]byte(nil), good...)
	udp[9] = 17
	fragment := append([]byte(nil), good...)
	fragment[7] = 1
	for name, p := range map[string][]byte{
		"nothing":            nil,
		"a truncated packet": good[:30],
		"not IP":             make([]byte, 60),
		"UDP":                udp,
		"a later fragment":   fragment,
		"a reset":            segmentOf("192.0.2.10", "198.51.100.7", 51000, 443, 1, 1, 0x14, 0),
		"a SYN":              segmentOf("192.0.2.10", "198.51.100.7", 51000, 443, 1, 0, 0x02, 0),
	} {
		if _, ok := ToSender(p); ok {
			t.Errorf("%s was answered", name)
		}
		if _, ok := ToReceiver(p); ok {
			t.Errorf("%s was replaced", name)
		}
	}
}
