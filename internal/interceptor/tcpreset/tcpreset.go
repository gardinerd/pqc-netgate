// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Package tcpreset builds the TCP resets that end a refused connection, so
// that the local program fails at once instead of waiting out its timeout.
package tcpreset

import "encoding/binary"

const (
	protocolTCP = 6
	flagRST     = 0x04
	flagACK     = 0x10
	tcpHeader   = 20
)

// segment is what a reset needs to know about the segment it answers.
type segment struct {
	src, dst         []byte
	srcPort, dstPort uint16
	seq, ack         uint32
	payload          int
}

// ToSender returns a reset addressed to the host that sent the given IP
// packet, as if the other end had refused it. It reports false when the
// packet is not a TCP segment that a reset can answer.
func ToSender(packet []byte) ([]byte, bool) {
	s, ok := parse(packet)
	if !ok {
		return nil, false
	}
	return build(s.dst, s.src, s.dstPort, s.srcPort, s.ack, s.seq+uint32(s.payload)), true
}

// ToReceiver returns a reset that takes the place of the given IP packet: it
// travels the same way, and carries the sequence number the receiver is
// waiting for. It reports false when the packet is not a TCP segment that a
// reset can replace.
func ToReceiver(packet []byte) ([]byte, bool) {
	s, ok := parse(packet)
	if !ok {
		return nil, false
	}
	return build(s.src, s.dst, s.srcPort, s.dstPort, s.seq, s.ack), true
}

func parse(p []byte) (segment, bool) {
	var s segment
	if len(p) < 20 {
		return s, false
	}
	var offset, end int
	switch p[0] >> 4 {
	case 4:
		offset = int(p[0]&0x0f) * 4
		end = int(binary.BigEndian.Uint16(p[2:4]))
		fragment := binary.BigEndian.Uint16(p[6:8]) & 0x1fff
		if offset < 20 || p[9] != protocolTCP || fragment != 0 {
			return s, false
		}
		s.src, s.dst = p[12:16], p[16:20]
	case 6:
		if len(p) < 40 {
			return s, false
		}
		offset = 40
		end = 40 + int(binary.BigEndian.Uint16(p[4:6]))
		next := p[6]
		for next == 0 || next == 43 || next == 60 {
			if len(p) < offset+8 {
				return s, false
			}
			next = p[offset]
			offset += (int(p[offset+1]) + 1) * 8
		}
		if next != protocolTCP {
			return s, false
		}
		s.src, s.dst = p[8:24], p[24:40]
	default:
		return s, false
	}
	if end > len(p) || end < offset+tcpHeader {
		return s, false
	}
	t := p[offset:end]
	header := int(t[12]>>4) * 4
	if header < tcpHeader || header > len(t) || t[13]&flagRST != 0 || t[13]&flagACK == 0 {
		return s, false
	}
	s.srcPort = binary.BigEndian.Uint16(t[0:2])
	s.dstPort = binary.BigEndian.Uint16(t[2:4])
	s.seq = binary.BigEndian.Uint32(t[4:8])
	s.ack = binary.BigEndian.Uint32(t[8:12])
	s.payload = len(t) - header
	return s, true
}

func build(src, dst []byte, srcPort, dstPort uint16, seq, ack uint32) []byte {
	var out []byte
	var offset int
	if len(src) == 4 {
		offset = 20
		out = make([]byte, offset+tcpHeader)
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[6] = 0x40 // don't fragment
		out[8] = 64
		out[9] = protocolTCP
		copy(out[12:16], src)
		copy(out[16:20], dst)
		binary.BigEndian.PutUint16(out[10:12], checksum(0, out[:20]))
	} else {
		offset = 40
		out = make([]byte, offset+tcpHeader)
		out[0] = 0x60
		binary.BigEndian.PutUint16(out[4:6], tcpHeader)
		out[6] = protocolTCP
		out[7] = 64
		copy(out[8:24], src)
		copy(out[24:40], dst)
	}
	t := out[offset:]
	binary.BigEndian.PutUint16(t[0:2], srcPort)
	binary.BigEndian.PutUint16(t[2:4], dstPort)
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = (tcpHeader / 4) << 4
	t[13] = flagRST | flagACK
	pseudo := sum(sum(protocolTCP+tcpHeader, src), dst)
	binary.BigEndian.PutUint16(t[16:18], checksum(pseudo, t))
	return out
}

func sum(initial uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		initial += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		initial += uint32(b[len(b)-1]) << 8
	}
	return initial
}

func checksum(initial uint32, b []byte) uint16 {
	s := sum(initial, b)
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
