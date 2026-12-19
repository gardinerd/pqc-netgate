// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// buildAttribute lays out one netlink attribute the way the kernel does: a
// length, a type, the payload and the padding that keeps the next attribute
// on a four byte boundary.
func buildAttribute(typ uint16, data []byte) []byte {
	length := 4 + len(data)
	out := make([]byte, (length+3)/4*4)
	binary.NativeEndian.PutUint16(out[0:2], uint16(length))
	binary.NativeEndian.PutUint16(out[2:4], typ)
	copy(out[4:], data)
	return out
}

// attributeBytes returns the header and the payload of one attribute, the
// form in which it appears in a message.
func attributeBytes(typ uint16, data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.NativeEndian.PutUint16(out[0:2], uint16(4+len(data)))
	binary.NativeEndian.PutUint16(out[2:4], typ)
	copy(out[4:], data)
	return out
}

// ipv4Payload builds an IPv4 packet that carries a TCP header.
func ipv4Payload(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	b := make([]byte, 24)
	b[0] = 0x45
	b[9] = unix.IPPROTO_TCP
	copy(b[12:16], src.AsSlice())
	copy(b[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(b[20:22], srcPort)
	binary.BigEndian.PutUint16(b[22:24], dstPort)
	return b
}

// ipv4Segment builds an IPv4 packet that carries a whole TCP segment, with a
// TLS handshake record as its data.
func ipv4Segment(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	b := make([]byte, 45)
	b[0] = 0x45
	b[9] = unix.IPPROTO_TCP
	copy(b[12:16], src.AsSlice())
	copy(b[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(b[20:22], srcPort)
	binary.BigEndian.PutUint16(b[22:24], dstPort)
	b[32] = 0x50 // a TCP header of five words
	copy(b[40:], []byte{0x16, 0x03, 0x01, 0x00, 0x00})
	return b
}

// ipv6Payload builds an IPv6 packet whose next header is TCP. The two ports
// are the first four bytes of the TCP header.
func ipv6Payload(src, dst netip.Addr) []byte {
	b := make([]byte, 44)
	b[0] = 0x60
	b[6] = unix.IPPROTO_TCP
	src16 := src.As16()
	dst16 := dst.As16()
	copy(b[8:24], src16[:])
	copy(b[24:40], dst16[:])
	b[40], b[41] = 0x06, 0x50 // source port 1616
	b[42], b[43] = 0x01, 0xbb // destination port 443
	return b
}

// ipv6PayloadWithExtension builds an IPv6 packet with a routing header
// before the TCP header. The routing header is eight bytes, its length
// field is zero, and it names TCP as what follows.
func ipv6PayloadWithExtension(src, dst netip.Addr) []byte {
	b := make([]byte, 52)
	b[0] = 0x60
	b[6] = 0x2b
	src16 := src.As16()
	dst16 := dst.As16()
	copy(b[8:24], src16[:])
	copy(b[24:40], dst16[:])
	b[40] = unix.IPPROTO_TCP
	b[41] = 0x00
	b[48], b[49] = 0x06, 0x50 // source port 1616
	b[50], b[51] = 0x01, 0xbb // destination port 443
	return b
}

// packetHeader builds the packet header the kernel puts in front of every
// queued packet.
func packetHeader(id uint32, hwProto uint16, hook uint8) []byte {
	// The kernel's packet header is packed: seven bytes, with no padding.
	out := make([]byte, 7)
	binary.BigEndian.PutUint32(out[0:4], id)
	binary.BigEndian.PutUint16(out[4:6], hwProto)
	out[6] = hook
	return out
}

// buildPacketMessage builds the message the kernel sends for one queued
// packet: the generic netfilter header followed by the packet attributes.
func buildPacketMessage(family uint16, id uint32, hwProto uint16, hook uint8, payload []byte) []byte {
	out := nfgenmsg(family, 4200)
	out = append(out, buildAttribute(attrPacketHdr, packetHeader(id, hwProto, hook))...)
	out = append(out, buildAttribute(attrPayload, payload)...)
	return out
}

// TestNetlinkAttributeEncode checks the layout of one attribute: its length
// covers the header and the payload, its type comes second and the payload
// follows it.
func TestNetlinkAttributeEncode(t *testing.T) {
	cases := []struct {
		name   string
		typ    uint16
		data   []byte
		length uint16
	}{
		{name: "empty", typ: attrCfgCmd, data: nil, length: 4},
		{name: "one byte", typ: attrPacketHdr, data: []byte{0xff}, length: 5},
		{name: "two bytes", typ: attrCfgFlags, data: []byte{0x00, 0x03}, length: 6},
		{name: "four bytes", typ: attrCfgQueueLen, data: []byte{0x00, 0x00, 0x10, 0x00}, length: 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := netlinkAttribute{typ: tc.typ, data: tc.data}.encode()
			if len(out) < 4+len(tc.data) {
				t.Fatalf("the attribute is %d bytes, want at least %d", len(out), 4+len(tc.data))
			}
			if len(out)%4 != 0 {
				t.Fatalf("the attribute is %d bytes, want a multiple of four", len(out))
			}
			if got := binary.NativeEndian.Uint16(out[0:2]); got != tc.length {
				t.Fatalf("the length field is %d, want %d", got, tc.length)
			}
			if got := binary.NativeEndian.Uint16(out[2:4]); got != tc.typ {
				t.Fatalf("the type field is %d, want %d", got, tc.typ)
			}
			for i, b := range tc.data {
				if out[4+i] != b {
					t.Fatalf("the payload is %v, want %v", out[4:4+len(tc.data)], tc.data)
				}
			}
			for i := 4 + len(tc.data); i < len(out); i++ {
				if out[i] != 0 {
					t.Fatalf("the padding byte at %d is %d, want 0", i, out[i])
				}
			}
		})
	}
}

// TestParseAttributes checks that a stream of attributes is taken apart into
// the type and the payload of each of them.
func TestParseAttributes(t *testing.T) {
	buf := buildAttribute(attrCfgCmd, []byte{0x01, 0x00, 0x00, 0x02})
	buf = append(buf, buildAttribute(attrCfgQueueLen, []byte{0x00, 0x00, 0x10, 0x00})...)
	buf = append(buf, buildAttribute(attrCfgFlags, []byte{0x00, 0x00, 0x00, 0x03})...)

	attrs, err := parseAttributes(buf)
	if err != nil {
		t.Fatalf("parseAttributes returned %v", err)
	}
	if len(attrs) != 3 {
		t.Fatalf("the message has %d attributes, want 3", len(attrs))
	}
	want := map[uint16][]byte{
		attrCfgCmd:      {0x01, 0x00, 0x00, 0x02},
		attrCfgQueueLen: {0x00, 0x00, 0x10, 0x00},
		attrCfgFlags:    {0x00, 0x00, 0x00, 0x03},
	}
	for typ, payload := range want {
		got, ok := attrs[typ]
		if !ok {
			t.Fatalf("the attribute %d is missing", typ)
		}
		if len(got) != len(payload) {
			t.Fatalf("the attribute %d has %d bytes, want %d", typ, len(got), len(payload))
		}
		for i := range payload {
			if got[i] != payload[i] {
				t.Fatalf("the attribute %d is %v, want %v", typ, got, payload)
			}
		}
	}
}

// TestParseAttributesRejectsMalformed checks that a stream whose attributes
// do not add up is refused instead of read past its end.
func TestParseAttributesRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		buf  []byte
	}{
		{
			name: "a length that is shorter than the header",
			buf: func() []byte {
				out := make([]byte, 4)
				binary.NativeEndian.PutUint16(out[0:2], 2)
				binary.NativeEndian.PutUint16(out[2:4], attrCfgCmd)
				return out
			}(),
		},
		{
			name: "a length that reaches past the end of the buffer",
			buf: func() []byte {
				out := make([]byte, 8)
				binary.NativeEndian.PutUint16(out[0:2], 16)
				binary.NativeEndian.PutUint16(out[2:4], attrCfgCmd)
				return out
			}(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseAttributes(tc.buf); err == nil {
				t.Fatal("the malformed stream was accepted")
			}
		})
	}
}

// TestNfgenmsg checks the generic netfilter header: the family comes first
// and the rest of the header is empty.
func TestNfgenmsg(t *testing.T) {
	got := nfgenmsg(unix.AF_INET, 4200)
	if len(got) != 4 {
		t.Fatalf("the header is %d bytes, want 4", len(got))
	}
	if got[0] != byte(unix.AF_INET) {
		t.Fatalf("the family byte is %d, want %d", got[0], byte(unix.AF_INET))
	}
	if got[1] != 0 {
		t.Fatalf("the version byte is %d, want 0", got[1])
	}
	// The queue number is in network byte order: 4200 is 0x1068.
	if got[2] != 0x10 || got[3] != 0x68 {
		t.Fatalf("the queue number bytes are % x, want 10 68", got[2:])
	}
}

// TestBigEndian32 checks that a number is written in network order.
func TestBigEndian32(t *testing.T) {
	cases := []struct {
		value uint32
		want  []byte
	}{
		{value: 0, want: []byte{0x00, 0x00, 0x00, 0x00}},
		{value: 1, want: []byte{0x00, 0x00, 0x00, 0x01}},
		{value: 4096, want: []byte{0x00, 0x00, 0x10, 0x00}},
		{value: 0xffffffff, want: []byte{0xff, 0xff, 0xff, 0xff}},
	}
	for _, tc := range cases {
		got := bigEndian32(tc.value)
		if len(got) != 4 {
			t.Fatalf("bigEndian32(%d) has %d bytes, want 4", tc.value, len(got))
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("bigEndian32(%d) = %v, want %v", tc.value, got, tc.want)
			}
		}
	}
}

// TestParsePacket checks that a queued packet is read out of the message the
// kernel sends, in both address families and in both directions.
func TestParsePacket(t *testing.T) {
	cases := []struct {
		name    string
		message []byte
		wantErr bool
		check   func(t *testing.T, p *packet)
	}{
		{
			name: "an incoming IPv4 packet",
			message: buildPacketMessage(unix.AF_INET, 42, unix.ETH_P_IP, hookPreRouting,
				ipv4Payload(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7"), 51000, 443)),
			check: func(t *testing.T, p *packet) {
				if p.id != 42 {
					t.Fatalf("the packet id is %d, want 42", p.id)
				}
				if p.hwProto != unix.ETH_P_IP {
					t.Fatalf("the hardware protocol is %d, want %d", p.hwProto, unix.ETH_P_IP)
				}
				if p.direction != interceptor.Inbound {
					t.Fatalf("the direction is %v, want inbound", p.direction)
				}
				if p.src != netip.MustParseAddr("192.0.2.10") || p.dst != netip.MustParseAddr("198.51.100.7") {
					t.Fatalf("the addresses are %v and %v", p.src, p.dst)
				}
				if p.srcPort != 51000 || p.dstPort != 443 {
					t.Fatalf("the ports are %d and %d, want 51000 and 443", p.srcPort, p.dstPort)
				}
			},
		},
		{
			name: "an outgoing IPv4 packet",
			message: buildPacketMessage(unix.AF_INET, 7, unix.ETH_P_IP, hookLocalOut,
				ipv4Payload(netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.10"), 443, 51000)),
			check: func(t *testing.T, p *packet) {
				if p.direction != interceptor.Outbound {
					t.Fatalf("the direction is %v, want outbound", p.direction)
				}
				if p.hook != hookLocalOut {
					t.Fatalf("the hook is %d, want %d", p.hook, hookLocalOut)
				}
			},
		},
		{
			name: "an IPv6 packet",
			message: buildPacketMessage(unix.AF_INET, 9, unix.ETH_P_IP, hookPreRouting,
				ipv6Payload(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"))),
			check: func(t *testing.T, p *packet) {
				if p.src != netip.MustParseAddr("2001:db8::1") || p.dst != netip.MustParseAddr("2001:db8::2") {
					t.Fatalf("the addresses are %v and %v", p.src, p.dst)
				}
			},
		},
		{
			name: "a message without a packet header",
			message: func() []byte {
				out := nfgenmsg(unix.AF_INET, 4200)
				return append(out, buildAttribute(attrPayload,
					ipv4Payload(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7"), 51000, 443))...)
			}(),
			check: func(t *testing.T, p *packet) {
				if p.id != 0 {
					t.Fatalf("the packet id is %d, want 0", p.id)
				}
				if p.direction != interceptor.Inbound {
					t.Fatalf("the direction is %v, want inbound", p.direction)
				}
			},
		},
		{
			name:    "a message that is too short",
			message: []byte{0x02, 0x00},
			wantErr: true,
		},
		{
			name: "a message whose attributes are malformed",
			message: func() []byte {
				out := nfgenmsg(unix.AF_INET, 4200)
				broken := make([]byte, 8)
				binary.NativeEndian.PutUint16(broken[0:2], 64)
				return append(out, broken...)
			}(),
			wantErr: true,
		},
		{
			name: "a message whose payload is not an IP packet",
			message: buildPacketMessage(unix.AF_INET, 3, unix.ETH_P_IP, hookPreRouting,
				append([]byte{0x55}, make([]byte, 30)...)),
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parsePacket(tc.message)
			if tc.wantErr {
				if err == nil {
					t.Fatal("the message was accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("parsePacket returned %v", err)
			}
			tc.check(t, p)
		})
	}
}

// TestParseAddresses checks the address and port extraction on its own.
func TestParseAddresses(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
		wantErr bool
		src     netip.Addr
		dst     netip.Addr
		srcPort uint16
		dstPort uint16
	}{
		{
			name:    "an IPv4 packet",
			payload: ipv4Payload(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7"), 51000, 443),
			src:     netip.MustParseAddr("192.0.2.10"),
			dst:     netip.MustParseAddr("198.51.100.7"),
			srcPort: 51000,
			dstPort: 443,
		},
		{
			name:    "an IPv6 packet",
			payload: ipv6Payload(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")),
			src:     netip.MustParseAddr("2001:db8::1"),
			dst:     netip.MustParseAddr("2001:db8::2"),
			srcPort: 0x0650,
			dstPort: 0x01bb,
		},
		{
			name:    "an IPv6 packet with a header before the transport header",
			payload: ipv6PayloadWithExtension(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")),
			src:     netip.MustParseAddr("2001:db8::1"),
			dst:     netip.MustParseAddr("2001:db8::2"),
			srcPort: 0x0650,
			dstPort: 0x01bb,
		},
		{
			name:    "a payload that is too short",
			payload: make([]byte, 19),
			wantErr: true,
		},
		{
			name: "an IPv4 packet that is neither TCP nor UDP",
			payload: func() []byte {
				b := ipv4Payload(netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7"), 1, 2)
				b[9] = unix.IPPROTO_ICMP
				return b
			}(),
			wantErr: true,
		},
		{
			name:    "a payload that is not an IP packet",
			payload: append([]byte{0x55}, make([]byte, 30)...),
			wantErr: true,
		},
		{
			name: "an IPv6 payload without a transport header",
			payload: func() []byte {
				b := make([]byte, 43)
				b[0] = 0x60
				b[40] = unix.IPPROTO_TCP
				return b
			}(),
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &packet{payload: tc.payload}
			err := p.parseAddresses()
			if tc.wantErr {
				if err == nil {
					t.Fatal("the payload was accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("parseAddresses returned %v", err)
			}
			if p.src != tc.src {
				t.Fatalf("the source address is %v, want %v", p.src, tc.src)
			}
			if p.dst != tc.dst {
				t.Fatalf("the destination address is %v, want %v", p.dst, tc.dst)
			}
			if p.srcPort != tc.srcPort {
				t.Fatalf("the source port is %d, want %d", p.srcPort, tc.srcPort)
			}
			if p.dstPort != tc.dstPort {
				t.Fatalf("the destination port is %d, want %d", p.dstPort, tc.dstPort)
			}
		})
	}
}

// acknowledgement builds the reply the kernel sends for a request that asks
// for an acknowledgement.
func acknowledgement(req netlink.Message) netlink.Message {
	return netlink.Message{
		Header: netlink.Header{
			Type:     netlink.Error,
			Sequence: req.Header.Sequence,
			PID:      req.Header.PID,
		},
		Data: []byte{0x00, 0x00, 0x00, 0x00},
	}
}

// TestQueueConfigure checks the message the daemon sends to bind its queue:
// it names the family, the command, the queue length and the flags.
func TestQueueConfigure(t *testing.T) {
	var got netlink.Message
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		got = req[0]
		return []netlink.Message{acknowledgement(req[0])}, nil
	})
	q := &queue{family: familyAny, number: 4200, conn: conn}

	if err := q.configure(cfgCmdBind, 4096, cfgFlagFailOpen|cfgFlagConntrack); err != nil {
		t.Fatalf("configure returned %v", err)
	}
	// The kernel's numbers, from linux/netfilter/nfnetlink_queue.h: the
	// queue subsystem is 3 and a config message is type 2.
	if got.Header.Type != netlink.HeaderType(0x0302) {
		t.Fatalf("the message type is %#x, want 0x0302", uint16(got.Header.Type))
	}
	if got.Header.Flags&netlink.Request == 0 || got.Header.Flags&netlink.Acknowledge == 0 {
		t.Fatalf("the message flags are %v, want a request that asks for an acknowledgement", got.Header.Flags)
	}
	if got.Data[2] != 0x10 || got.Data[3] != 0x68 {
		t.Fatalf("the queue number bytes are % x, want 10 68", got.Data[2:4])
	}

	// The command is bind, and the family inside it is not used.
	wantCmd := attributeBytes(1, []byte{0x01, 0x00, 0x00, 0x00})
	// The copy mode is "packet" with a range of 65535, as a packed struct.
	wantParams := attributeBytes(2, []byte{0x00, 0x00, 0xff, 0xff, 0x02})
	wantLen := attributeBytes(3, bigEndian32(4096))
	// The mask and the flags are separate attributes: 4 and 5.
	wantMask := attributeBytes(4, bigEndian32(3))
	wantFlags := attributeBytes(5, bigEndian32(3))

	attrs := got.Data[4:]
	want := [][]byte{wantCmd, wantParams, wantLen, wantMask, wantFlags}
	last := -1
	for n, w := range want {
		off := bytes.Index(attrs, w)
		if off < 0 {
			t.Fatalf("the message does not carry attribute %d: %v", n, attrs)
		}
		if off < last {
			t.Fatalf("the attributes are out of order at %d", n)
		}
		last = off
	}
}

// TestQueueVerdict checks the decision the daemon sends back for a packet.
func TestQueueVerdict(t *testing.T) {
	// The kernel's verdicts: NF_DROP is 0 and NF_ACCEPT is 1. A mark is an
	// accept that carries the mark the done chains look for.
	cases := []struct {
		name    string
		verdict interceptor.Verdict
		want    uint32
	}{
		{name: "accept", verdict: interceptor.VerdictAccept, want: 1},
		{name: "drop", verdict: interceptor.VerdictDrop, want: 0},
		{name: "mark", verdict: interceptor.VerdictMark, want: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got netlink.Message
			conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
				got = req[0]
				return nil, nil
			})
			q := &queue{family: unix.AF_INET, number: 4200, conn: conn}
			p := &packet{id: 42, hwProto: unix.ETH_P_IP, hook: hookLocalOut}

			if err := q.verdict(p, tc.verdict); err != nil {
				t.Fatalf("verdict returned %v", err)
			}
			// The queue subsystem is 3 and a verdict message is type 1.
			if got.Header.Type != netlink.HeaderType(0x0301) {
				t.Fatalf("the message type is %#x, want 0x0301", uint16(got.Header.Type))
			}
			if got.Header.Flags&netlink.Request == 0 {
				t.Fatalf("the message flags are %v, want a request", got.Header.Flags)
			}
			if got.Data[2] != 0x10 || got.Data[3] != 0x68 {
				t.Fatalf("the queue number bytes are % x, want 10 68", got.Data[2:4])
			}

			// The verdict header is attribute 2: the verdict, then the
			// packet id the verdict is for.
			hdr := make([]byte, 8)
			binary.BigEndian.PutUint32(hdr[0:4], tc.want)
			binary.BigEndian.PutUint32(hdr[4:8], 42)
			want := attributeBytes(2, hdr)
			if tc.verdict == interceptor.VerdictMark {
				want = append(want, attributeBytes(3, bigEndian32(doneMark))...)
			}
			if !bytes.Equal(got.Data[4:], want) {
				t.Fatalf("the verdict attributes are % x, want % x", got.Data[4:], want)
			}
		})
	}
}

// TestQueueVerdictOnClosedQueue checks that a decision cannot be sent after
// the queue was unbound.
func TestQueueVerdictOnClosedQueue(t *testing.T) {
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		return nil, nil
	})
	q := &queue{family: unix.AF_INET, number: 4200, conn: conn, closed: true}
	if err := q.verdict(&packet{}, interceptor.VerdictAccept); err == nil {
		t.Fatal("the decision was accepted on a closed queue")
	}
}

// TestQueueClose checks that closing does not wait for the kernel to answer
// anything, because the reader is blocked on the same socket, and that closing
// twice is harmless.
func TestQueueClose(t *testing.T) {
	var got []netlink.Message
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		got = append(got, req...)
		return []netlink.Message{acknowledgement(req[0])}, nil
	})
	q := &queue{family: familyAny, number: 4200, conn: conn}

	if err := q.close(); err != nil {
		t.Fatalf("close returned %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("closing sent %d messages, want none", len(got))
	}
	if err := q.close(); err != nil {
		t.Fatalf("closing a closed queue returned %v", err)
	}
}

// TestInterceptorNew checks the defaults the daemon falls back to, and that
// the values it is given are kept.
func TestInterceptorNew(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		i := New(Options{})
		if i.opts.QueueNumber != 4200 {
			t.Fatalf("the queue number is %d, want 4200", i.opts.QueueNumber)
		}
		if len(i.opts.Ports) != 2 || i.opts.Ports[0] != 443 || i.opts.Ports[1] != 8443 {
			t.Fatalf("the ports are %v, want 443 and 8443", i.opts.Ports)
		}
		if i.opts.QueueLength != 4096 {
			t.Fatalf("the queue length is %d, want 4096", i.opts.QueueLength)
		}
		if i.out == nil || cap(i.out) != 1024 {
			t.Fatalf("the packet channel has capacity %d, want 1024", cap(i.out))
		}
		if i.drift == nil || cap(i.drift) != 1 {
			t.Fatalf("the drift channel has capacity %d, want 1", cap(i.drift))
		}
	})

	t.Run("given values", func(t *testing.T) {
		i := New(Options{QueueNumber: 4242, Ports: []uint16{9443}, QueueLength: 128})
		if i.opts.QueueNumber != 4242 {
			t.Fatalf("the queue number is %d, want 4242", i.opts.QueueNumber)
		}
		if len(i.opts.Ports) != 1 || i.opts.Ports[0] != 9443 {
			t.Fatalf("the ports are %v, want 9443", i.opts.Ports)
		}
		if i.opts.QueueLength != 128 {
			t.Fatalf("the queue length is %d, want 128", i.opts.QueueLength)
		}
	})
}

// TestInterceptorDescribe checks the lines the doctor command prints, so
// that an operator can see what is installed.
func TestInterceptorDescribe(t *testing.T) {
	i := New(Options{QueueNumber: 4200, Ports: []uint16{443}})
	lines := i.Describe()
	if len(lines) != 2 {
		t.Fatalf("the description has %d lines, want 2", len(lines))
	}
	if !strings.Contains(lines[0], TableName) {
		t.Fatalf("the first line is %q, want it to name the table %q", lines[0], TableName)
	}
	if !strings.Contains(lines[0], "4200") {
		t.Fatalf("the first line is %q, want it to name the queue number", lines[0])
	}
	if !strings.Contains(lines[0], "443") {
		t.Fatalf("the first line is %q, want it to name the ports", lines[0])
	}
	if !strings.Contains(lines[1], "fail open") {
		t.Fatalf("the second line is %q, want it to mention that the queue fails open", lines[1])
	}
}

// TestInterceptorPackets checks that a packet the kernel hands over reaches
// the caller with its direction, its addresses and its payload, and that a
// failure of the queue is reported as drift.
func TestInterceptorPackets(t *testing.T) {
	message := buildPacketMessage(unix.AF_INET, 42, unix.ETH_P_IP, hookLocalOut,
		ipv4Segment(netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.10"), 443, 51000))

	var calls int
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		calls++
		if calls == 1 {
			return []netlink.Message{{Header: netlink.Header{Type: queueMessageType(msgPacket)}, Data: message}}, nil
		}
		return nil, errors.New("the queue went away")
	})
	q := &queue{family: unix.AF_INET, number: 4200, conn: conn}

	i := New(Options{})
	i.queue = q

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := i.Packets(ctx)

	select {
	case p, ok := <-ch:
		if !ok {
			t.Fatal("the channel was closed before a packet arrived")
		}
		if p.Direction != interceptor.Outbound {
			t.Fatalf("the direction is %v, want outbound", p.Direction)
		}
		if p.SrcIP != netip.MustParseAddr("198.51.100.7") {
			t.Fatalf("the source address is %v", p.SrcIP)
		}
		if p.DstIP != netip.MustParseAddr("192.0.2.10") {
			t.Fatalf("the destination address is %v", p.DstIP)
		}
		if p.SrcPort != 443 || p.DstPort != 51000 {
			t.Fatalf("the ports are %d and %d, want 443 and 51000", p.SrcPort, p.DstPort)
		}
		if len(p.Payload) == 0 {
			t.Fatal("the payload is missing")
		}
		if _, ok := p.Handle.(*packet); !ok {
			t.Fatalf("the handle is %T, want the packet that answers the verdict", p.Handle)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no packet arrived")
	}

	select {
	case err := <-i.Drift():
		if err == nil {
			t.Fatal("the drift channel reported no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the failure of the queue was not reported as drift")
	}
}

// TestInterceptorPacketsIgnoresOtherMessages checks that a message that does
// not carry a packet does not reach the caller.
func TestInterceptorPacketsIgnoresOtherMessages(t *testing.T) {
	var calls int
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		calls++
		if calls == 1 {
			return []netlink.Message{{Header: netlink.Header{Type: queueMessageType(msgConfig)}}}, nil
		}
		return nil, errors.New("the queue went away")
	})
	q := &queue{family: unix.AF_INET, number: 4200, conn: conn}

	i := New(Options{})
	i.queue = q

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := i.Packets(ctx)

	select {
	case p, ok := <-ch:
		if ok {
			t.Fatalf("the caller received %+v, want nothing", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the channel was not closed")
	}
}

// TestInterceptorPacketsDoesNotBlockOnDrift checks that a failure of the
// queue does not stop the daemon when nobody is listening for it.
func TestInterceptorPacketsDoesNotBlockOnDrift(t *testing.T) {
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		return nil, errors.New("the queue went away")
	})
	q := &queue{family: unix.AF_INET, number: 4200, conn: conn}

	i := New(Options{})
	i.queue = q

	// The channel that reports the drift holds one report; fill it so that
	// the daemon has nowhere to put the next one.
	i.drift <- errors.New("an earlier failure")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := i.Packets(ctx)

	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("the caller received a packet, want none")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon did not give up on the queue")
	}
}

// TestInterceptorPacketsSkipsMalformedPackets checks that a packet the
// daemon cannot read is skipped instead of ending the stream.
func TestInterceptorPacketsSkipsMalformedPackets(t *testing.T) {
	good := buildPacketMessage(unix.AF_INET, 42, unix.ETH_P_IP, hookLocalOut,
		ipv4Segment(netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.10"), 443, 51000))

	var calls int
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		calls++
		switch calls {
		case 1:
			// A packet whose payload is too short to hold an address.
			return []netlink.Message{{
				Header: netlink.Header{Type: queueMessageType(msgPacket)},
				Data:   buildPacketMessage(unix.AF_INET, 1, unix.ETH_P_IP, hookLocalOut, make([]byte, 8)),
			}}, nil
		case 2:
			return []netlink.Message{{
				Header: netlink.Header{Type: queueMessageType(msgPacket)},
				Data:   good,
			}}, nil
		default:
			return nil, errors.New("the queue went away")
		}
	})
	q := &queue{family: unix.AF_INET, number: 4200, conn: conn}

	i := New(Options{})
	i.queue = q

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := i.Packets(ctx)

	select {
	case p, ok := <-ch:
		if !ok {
			t.Fatal("the channel was closed before a packet arrived")
		}
		if p.SrcPort != 443 || p.DstPort != 51000 {
			t.Fatalf("the ports are %d and %d, want 443 and 51000", p.SrcPort, p.DstPort)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no packet arrived")
	}
}

// TestInterceptorVerdict checks that a decision needs an attached
// interceptor and a packet that carries a handle.
func TestInterceptorVerdict(t *testing.T) {
	ctx := context.Background()

	i := New(Options{})
	if err := i.Verdict(ctx, interceptor.Packet{}, interceptor.VerdictAccept); err == nil {
		t.Fatal("the decision was accepted while the interceptor was not attached")
	}

	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		return nil, nil
	})
	i.queue = &queue{family: unix.AF_INET, number: 4200, conn: conn}

	if err := i.Verdict(ctx, interceptor.Packet{}, interceptor.VerdictAccept); err == nil {
		t.Fatal("the decision was accepted for a packet without a handle")
	}
	if err := i.Verdict(ctx, interceptor.Packet{Handle: (*packet)(nil)}, interceptor.VerdictAccept); err == nil {
		t.Fatal("the decision was accepted for a packet with an empty handle")
	}
	if err := i.Verdict(ctx, interceptor.Packet{Handle: &packet{id: 1}}, interceptor.VerdictAccept); err != nil {
		t.Fatalf("the decision was refused: %v", err)
	}
}

// TestInterceptorPacketsStopsWhenTheContextIsCancelled checks that the
// packet loop stops once the caller gives up on it.
func TestInterceptorPacketsStopsWhenTheContextIsCancelled(t *testing.T) {
	message := buildPacketMessage(unix.AF_INET, 42, unix.ETH_P_IP, hookLocalOut,
		ipv4Segment(netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.10"), 443, 51000))

	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		return []netlink.Message{{Header: netlink.Header{Type: queueMessageType(msgPacket)}, Data: message}}, nil
	})
	q := &queue{family: unix.AF_INET, number: 4200, conn: conn}

	i := New(Options{})
	i.queue = q

	// Fill the packet channel so that the loop cannot hand a packet over.
	for n := 0; n < cap(i.out); n++ {
		i.out <- interceptor.Packet{}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ch := i.Packets(ctx)

	// The channel holds the packets that were put in it; it is closed once
	// the loop gives up.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("the packet loop did not stop when the context was cancelled")
		}
	}
}

// TestParseAttributesUnpaddedTail checks the shape the kernel really sends:
// the last attribute of a message is not padded to a multiple of four.
func TestParseAttributesUnpaddedTail(t *testing.T) {
	buf := buildAttribute(attrPacketHdr, []byte{1, 2, 3, 4, 5, 6, 7})
	buf = append(buf, attributeBytes(attrPayload, []byte{9, 8, 7})...)
	got, err := parseAttributes(buf)
	if err != nil {
		t.Fatalf("parseAttributes returned %v", err)
	}
	if !bytes.Equal(got[attrPayload], []byte{9, 8, 7}) {
		t.Fatalf("the payload is %v, want [9 8 7]", got[attrPayload])
	}
	if len(got[attrPacketHdr]) != 7 {
		t.Fatalf("the packet header is %d bytes, want 7", len(got[attrPacketHdr]))
	}
}

// TestInterceptorPacketsLetsOtherSegmentsThrough checks that a segment that
// is not a TLS handshake record is accepted at once and never handed to the
// daemon: an acknowledgement, a segment of application data.
func TestInterceptorPacketsLetsOtherSegmentsThrough(t *testing.T) {
	src, dst := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("192.0.2.10")
	ack := ipv4Payload(src, dst, 51000, 443)
	data := ipv4Segment(src, dst, 51000, 443)
	data[40] = 0x17 // application data, not a handshake

	var verdicts int
	var calls int
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		calls++
		switch calls {
		case 1:
			return []netlink.Message{
				{Header: netlink.Header{Type: queueMessageType(msgPacket)}, Data: buildPacketMessage(unix.AF_INET, 1, unix.ETH_P_IP, hookLocalOut, ack)},
				{Header: netlink.Header{Type: queueMessageType(msgPacket)}, Data: buildPacketMessage(unix.AF_INET, 2, unix.ETH_P_IP, hookLocalOut, data)},
			}, nil
		}
		if req[0].Header.Type == queueMessageType(msgVerdict) {
			verdicts++
		}
		return nil, errors.New("the queue went away")
	})
	i := New(Options{})
	i.queue = &queue{family: unix.AF_INET, number: 4200, conn: conn}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := i.Packets(ctx)
	select {
	case p, ok := <-ch:
		if ok {
			t.Fatalf("a segment that is not a handshake was handed to the daemon: %v", p)
		}
	case <-ctx.Done():
		t.Fatal("the packet loop did not finish")
	}
}

func TestParseAddressesReadsUDP(t *testing.T) {
	v4 := make([]byte, 20+8+3)
	v4[0], v4[9] = 0x45, 17
	copy(v4[12:], []byte{192, 0, 2, 10, 198, 51, 100, 7})
	binary.BigEndian.PutUint16(v4[20:], 51000)
	binary.BigEndian.PutUint16(v4[22:], 443)
	copy(v4[28:], []byte{0xc0, 1, 2})

	v6 := make([]byte, 40+8+3)
	v6[0], v6[6] = 0x60, 17
	copy(v6[8:], netip.MustParseAddr("2001:db8::10").AsSlice())
	copy(v6[24:], netip.MustParseAddr("2001:db8::7").AsSlice())
	binary.BigEndian.PutUint16(v6[40:], 51000)
	binary.BigEndian.PutUint16(v6[42:], 443)
	copy(v6[48:], []byte{0xc0, 1, 2})

	for name, data := range map[string][]byte{"IPv4": v4, "IPv6": v6} {
		p := &packet{payload: data}
		if err := p.parseAddresses(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !p.udp || p.srcPort != 51000 || p.dstPort != 443 || !bytes.Equal(p.udpPayload, []byte{0xc0, 1, 2}) {
			t.Fatalf("%s: got %+v", name, p)
		}
	}
}
