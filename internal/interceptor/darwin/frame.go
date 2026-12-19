// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Package darwin reads the handshakes a macOS host makes from the packet
// capture devices, /dev/bpf. It reads copies, so it is not in the path of any
// connection: it reports and records, and it cannot hold or refuse one.
//
// Everything that reads bytes is written without reference to the operating
// system and is tested on every platform. Only the code that opens the
// devices is specific to macOS.
package darwin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// The link types a capture device reports, by their libpcap numbers.
const (
	// linkNull is the loopback and tunnel interfaces: a four byte header
	// that holds the address family.
	linkNull = 0
	// linkEthernet is an Ethernet or Wi-Fi interface.
	linkEthernet = 1
	// linkRaw is an interface that hands over bare IP packets.
	linkRaw = 12
)

// linkHeaderLength is the length of the header the capture puts in front of
// the IP packet on a link type, and false for a type that is not read.
func linkHeaderLength(link int) (int, bool) {
	switch link {
	case linkNull:
		return 4, true
	case linkEthernet:
		return 14, true
	case linkRaw:
		return 0, true
	}
	return 0, false
}

// ErrNotIP says the frame does not carry IPv4 or IPv6.
var ErrNotIP = errors.New("the frame does not carry an IP packet")

// ipPacket takes the link header off a captured frame.
func ipPacket(link int, frame []byte) ([]byte, error) {
	header, ok := linkHeaderLength(link)
	if !ok {
		return nil, fmt.Errorf("the link type %d is not read", link)
	}
	if link == linkEthernet {
		if len(frame) < 14 {
			return nil, errors.New("the frame is too short")
		}
		switch binary.BigEndian.Uint16(frame[12:14]) {
		case 0x0800, 0x86dd:
		case 0x8100: // an 802.1Q tag adds four bytes
			if len(frame) < 18 {
				return nil, errors.New("the frame is too short")
			}
			switch binary.BigEndian.Uint16(frame[16:18]) {
			case 0x0800, 0x86dd:
				header = 18
			default:
				return nil, ErrNotIP
			}
		default:
			return nil, ErrNotIP
		}
	}
	if len(frame) <= header {
		return nil, errors.New("the frame is too short")
	}
	return frame[header:], nil
}

// The IP protocol numbers of the two transports that carry a handshake.
const (
	protocolTCP = 6
	protocolUDP = 17
)

// packet is one captured IP packet, read down to the five-tuple and the bytes
// its transport carries.
type packet struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	udp              bool
	// payload is what the TCP segment or the UDP datagram carries.
	payload []byte
	// seq is the sequence number of the first payload byte of a TCP segment.
	seq uint32
}

// parsePacket reads an IP packet.
func parsePacket(raw []byte) (packet, error) {
	if len(raw) == 0 {
		return packet{}, errors.New("the packet is empty")
	}
	switch raw[0] >> 4 {
	case 4:
		return parseIPv4(raw)
	case 6:
		return parseIPv6(raw)
	}
	return packet{}, ErrNotIP
}

func parseIPv4(raw []byte) (packet, error) {
	if len(raw) < 20 {
		return packet{}, errors.New("the IPv4 packet is too short")
	}
	header := int(raw[0]&0x0f) * 4
	if header < 20 || header > len(raw) {
		return packet{}, errors.New("the IPv4 header length is wrong")
	}
	// A fragment does not carry the ports where a whole packet does.
	if binary.BigEndian.Uint16(raw[6:8])&0x1fff != 0 {
		return packet{}, errors.New("the packet is a fragment")
	}
	// The capture may hold more than the packet, as it does when a frame is
	// padded to the minimum length.
	if total := int(binary.BigEndian.Uint16(raw[2:4])); total >= header && total < len(raw) {
		raw = raw[:total]
	}
	var src, dst [4]byte
	copy(src[:], raw[12:16])
	copy(dst[:], raw[16:20])
	return parseTransport(raw[9], raw[header:], netip.AddrFrom4(src), netip.AddrFrom4(dst))
}

func parseIPv6(raw []byte) (packet, error) {
	if len(raw) < 40 {
		return packet{}, errors.New("the IPv6 packet is too short")
	}
	var src, dst [16]byte
	copy(src[:], raw[8:24])
	copy(dst[:], raw[24:40])
	if length := int(binary.BigEndian.Uint16(raw[4:6])); 40+length < len(raw) {
		raw = raw[:40+length]
	}
	next, offset := raw[6], 40
	for {
		switch next {
		case protocolTCP, protocolUDP:
			if offset > len(raw) {
				return packet{}, errors.New("the IPv6 packet is too short")
			}
			return parseTransport(next, raw[offset:], netip.AddrFrom16(src), netip.AddrFrom16(dst))
		case 0, 43, 60: // hop by hop, routing, destination options
			if offset+2 > len(raw) {
				return packet{}, errors.New("the IPv6 packet is too short")
			}
			next = raw[offset]
			offset += (int(raw[offset+1]) + 1) * 8
			if offset > len(raw) {
				return packet{}, errors.New("the IPv6 packet is too short")
			}
		case 44:
			return packet{}, errors.New("the packet is a fragment")
		default:
			return packet{}, fmt.Errorf("the IPv6 packet carries the protocol %d", next)
		}
	}
}

func parseTransport(protocol byte, raw []byte, src, dst netip.Addr) (packet, error) {
	switch protocol {
	case protocolTCP:
		if len(raw) < 20 {
			return packet{}, errors.New("the TCP segment is too short")
		}
		header := int(raw[12]>>4) * 4
		if header < 20 || header > len(raw) {
			return packet{}, errors.New("the TCP header length is wrong")
		}
		return packet{
			src: src, dst: dst,
			srcPort: binary.BigEndian.Uint16(raw[0:2]),
			dstPort: binary.BigEndian.Uint16(raw[2:4]),
			seq:     binary.BigEndian.Uint32(raw[4:8]),
			payload: raw[header:],
		}, nil
	case protocolUDP:
		if len(raw) < 8 {
			return packet{}, errors.New("the UDP datagram is too short")
		}
		payload := raw[8:]
		if length := int(binary.BigEndian.Uint16(raw[4:6])); length >= 8 && length-8 < len(payload) {
			payload = payload[:length-8]
		}
		return packet{
			src: src, dst: dst, udp: true,
			srcPort: binary.BigEndian.Uint16(raw[0:2]),
			dstPort: binary.BigEndian.Uint16(raw[2:4]),
			payload: payload,
		}, nil
	}
	return packet{}, fmt.Errorf("the packet carries the protocol %d", protocol)
}
