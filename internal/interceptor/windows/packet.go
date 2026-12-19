// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// The IP protocol number that carries TCP.
const protocolTCP = 6

// ErrNotTCP says the packet does not carry TCP.
var ErrNotTCP = errors.New("the packet does not carry TCP")

// packet is one diverted packet, read down to the five-tuple and the bytes
// the TCP segment carries.
type packet struct {
	src     netip.Addr
	dst     netip.Addr
	srcPort uint16
	dstPort uint16
	// payload is the bytes the TCP segment carries, which is where the
	// handshake lives.
	payload []byte
	// seq is the sequence number of the first payload byte, which is what
	// tells the reassembler where the bytes belong in the stream.
	seq uint32
	// syn says the segment opens the connection, which carries the sequence
	// number the stream starts from.
	syn bool
}

// parsePacket reads the addresses, the ports and the payload out of a
// diverted packet.
func parsePacket(raw []byte) (packet, error) {
	if len(raw) == 0 {
		return packet{}, errors.New("the packet is empty")
	}
	switch raw[0] >> 4 {
	case 4:
		return parseIPv4(raw)
	case 6:
		return parseIPv6(raw)
	default:
		return packet{}, fmt.Errorf("the packet is neither IPv4 nor IPv6")
	}
}

// parseIPv4 reads an IPv4 packet.
func parseIPv4(raw []byte) (packet, error) {
	if len(raw) < 20 {
		return packet{}, errors.New("the IPv4 packet is too short")
	}
	headerLength := int(raw[0]&0x0F) * 4
	if headerLength < 20 || headerLength > len(raw) {
		return packet{}, errors.New("the IPv4 header length is wrong")
	}
	// A fragment carries only part of the original packet, so the ports and
	// the payload are not where they would be.
	if fragmentOffset := binary.BigEndian.Uint16(raw[6:8]) & 0x1FFF; fragmentOffset != 0 {
		return packet{}, errors.New("the packet is a fragment")
	}
	if raw[9] != protocolTCP {
		return packet{}, ErrNotTCP
	}
	var src, dst [4]byte
	copy(src[:], raw[12:16])
	copy(dst[:], raw[16:20])
	return parseTCP(raw[headerLength:], netip.AddrFrom4(src), netip.AddrFrom4(dst))
}

// parseIPv6 reads an IPv6 packet.
func parseIPv6(raw []byte) (packet, error) {
	if len(raw) < 40 {
		return packet{}, errors.New("the IPv6 packet is too short")
	}
	var src, dst [16]byte
	copy(src[:], raw[8:24])
	copy(dst[:], raw[24:40])
	// The IPv6 header names the header that follows it. That header may be
	// the transport header, or it may be another extension header, which
	// names the one after it in turn.
	next := raw[6]
	offset := 40
	for {
		switch next {
		case protocolTCP:
			return parseTCP(raw[offset:], netip.AddrFrom16(src), netip.AddrFrom16(dst))
		case 0, 43, 60: // hop by hop, routing, destination options
			if offset+2 > len(raw) {
				return packet{}, errors.New("the IPv6 packet is too short")
			}
			// The length of the header is in eight byte units, and it does
			// not count the first eight bytes of the header itself. The
			// first byte of the header names the one that follows it.
			next = raw[offset]
			offset += (int(raw[offset+1]) + 1) * 8
			if offset > len(raw) {
				return packet{}, errors.New("the IPv6 packet is too short")
			}
		case 44: // fragment
			return packet{}, errors.New("the packet is a fragment")
		default:
			return packet{}, fmt.Errorf("the IPv6 packet carries the protocol %d, which is not TCP", next)
		}
	}
}

// parseTCP reads the ports, the sequence number and the payload out of a TCP
// segment.
func parseTCP(raw []byte, src, dst netip.Addr) (packet, error) {
	if len(raw) < 20 {
		return packet{}, errors.New("the TCP segment is too short")
	}
	headerLength := int(raw[12]>>4) * 4
	if headerLength < 20 || headerLength > len(raw) {
		return packet{}, errors.New("the TCP header length is wrong")
	}
	return packet{
		src:     src,
		dst:     dst,
		srcPort: binary.BigEndian.Uint16(raw[0:2]),
		dstPort: binary.BigEndian.Uint16(raw[2:4]),
		seq:     binary.BigEndian.Uint32(raw[4:8]),
		syn:     raw[13]&0x02 != 0,
		payload: raw[headerLength:],
	}, nil
}
