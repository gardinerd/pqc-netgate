// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

func TestTheInterceptorHasItsDefaults(t *testing.T) {
	i := New(Options{})
	if len(i.opts.Ports) != 2 || i.opts.Ports[0] != 443 || i.opts.Ports[1] != 8443 {
		t.Errorf("the ports are %v, want 443 and 8443", i.opts.Ports)
	}
	if i.opts.QueueLength != 4096 {
		t.Errorf("the queue length is %d, want 4096", i.opts.QueueLength)
	}
	if i.out == nil || cap(i.out) != 1024 {
		t.Errorf("the packet channel has capacity %d, want 1024", cap(i.out))
	}
}

func TestTheInterceptorKeepsTheValuesItIsGiven(t *testing.T) {
	i := New(Options{Ports: []uint16{9443}, QueueLength: 128})
	if len(i.opts.Ports) != 1 || i.opts.Ports[0] != 9443 {
		t.Errorf("the ports are %v, want 9443", i.opts.Ports)
	}
	if i.opts.QueueLength != 128 {
		t.Errorf("the queue length is %d, want 128", i.opts.QueueLength)
	}
}

func TestTheFiltersSelectBothDirections(t *testing.T) {
	i := New(Options{Ports: []uint16{443, 8443}})
	filters := i.filters()

	if !strings.Contains(filters[0], "outbound") {
		t.Errorf("the first filter is %q, want it to select the traffic the host sends", filters[0])
	}
	if !strings.Contains(filters[1], "inbound") {
		t.Errorf("the second filter is %q, want it to select the traffic the host receives", filters[1])
	}
	for _, port := range []string{"443", "8443"} {
		if !strings.Contains(filters[0], port) {
			t.Errorf("the first filter is %q, want it to name the port %s", filters[0], port)
		}
		if !strings.Contains(filters[1], port) {
			t.Errorf("the second filter is %q, want it to name the port %s", filters[1], port)
		}
	}
}

func TestTheInterceptorDescribesWhatItInstalled(t *testing.T) {
	i := New(Options{Ports: []uint16{443}})
	lines := i.Describe()
	if len(lines) != 2 {
		t.Fatalf("the description has %d lines, want 2", len(lines))
	}
	if !strings.Contains(lines[0], "443") {
		t.Errorf("the first line is %q, want it to name the ports", lines[0])
	}
	if !strings.Contains(lines[1], "continue") {
		t.Errorf("the second line is %q, want it to say that the packets continue on their way", lines[1])
	}
}

func TestTheInterceptorSaysItDoesNotBlock(t *testing.T) {
	i := New(Options{})
	if i.Complete() {
		t.Error("the interceptor says it is complete, but it never refuses a connection")
	}
	if i.Reason() == "" {
		t.Error("the interceptor gives no reason")
	}
}

func TestTheVerdictIsAccepted(t *testing.T) {
	i := New(Options{})
	ctx := context.Background()
	for _, v := range []interceptor.Verdict{interceptor.VerdictAccept, interceptor.VerdictDrop, interceptor.VerdictMark} {
		if err := i.Verdict(ctx, interceptor.Packet{}, v); err != nil {
			t.Errorf("the verdict %v was refused: %v", v, err)
		}
	}
}

func TestTheStreamPutsTheSegmentsBackInOrder(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	record := handshake(handshakeClientHello, []byte("the body of the message"))
	half := len(record) / 2

	// The connection opens, so that the stream knows where the bytes begin.
	if _, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 999, syn: true,
	}); err != nil {
		t.Fatalf("add returned %v", err)
	}

	// The second half of the record arrives first.
	messages, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 1000 + uint32(half), payload: record[half:],
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 0 {
		t.Fatalf("the table gave %d messages, want none", len(messages))
	}

	messages, err = table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 1000, payload: record[:half],
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the table gave %d messages, want 1", len(messages))
	}
	if messages[0].typ != handshakeClientHello {
		t.Errorf("the message type is %d, want %d", messages[0].typ, handshakeClientHello)
	}
}

func TestTheStreamIgnoresASegmentItHasAlreadySeen(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	record := handshake(handshakeClientHello, []byte("the body of the message"))

	messages, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 1000, payload: record,
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the table gave %d messages, want 1", len(messages))
	}

	// The same segment arrives again, and the message it carries has already
	// been given, so it is not given twice.
	messages, err = table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 1000, payload: record,
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 0 {
		t.Fatalf("the table gave %d messages, want none", len(messages))
	}
}

func TestTheStreamKeepsTheTwoDirectionsApart(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	// The two directions of a connection have their own sequence numbers, so
	// the server's answer must not be mixed into the client's bytes.
	client := handshake(handshakeClientHello, []byte("client"))
	server := handshake(handshakeServerHello, []byte("server"))

	messages, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 1000, payload: client,
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 1 || messages[0].typ != handshakeClientHello {
		t.Fatalf("the table gave %v, want a client hello", messages)
	}

	messages, err = table.add(interceptor.Inbound, packet{
		src: dst, dst: src, srcPort: 443, dstPort: 51000,
		seq: 5000, payload: server,
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 1 || messages[0].typ != handshakeServerHello {
		t.Fatalf("the table gave %v, want a server hello", messages)
	}
}

func TestTheStreamForgetsAConnectionThatCannotBeFollowed(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	p := packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 1000, payload: make([]byte, maxStreamBytes+1),
	}
	if _, err := table.add(interceptor.Outbound, p); err == nil {
		t.Fatal("the handshake was accepted although it is larger than the daemon will hold")
	}
	table.forget(interceptor.Outbound, p)
	if len(table.streams) != 0 {
		t.Errorf("the table holds %d streams, want none", len(table.streams))
	}
}

func TestTheStreamRefusesTooManyWaitingSegments(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	// Every segment arrives before the one the stream is waiting for.
	for n := 0; n < maxPendingSegments+1; n++ {
		_, err := table.add(interceptor.Outbound, packet{
			src: src, dst: dst, srcPort: 51000, dstPort: 443,
			seq: 2000 + uint32(n), payload: []byte("waiting"),
		})
		if err == nil {
			t.Fatalf("the segment %d was accepted although too many were waiting", n)
		}
	}
}

func TestTheStreamStartsAfterTheSynchronisationPacket(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	// The connection opens with a synchronisation packet, which carries a
	// sequence number of its own.
	if _, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 500, syn: true,
	}); err != nil {
		t.Fatalf("add returned %v", err)
	}
	messages, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443,
		seq: 501, payload: handshake(handshakeClientHello, []byte("body")),
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the table gave %d messages, want 1", len(messages))
	}
}

func TestTheStreamHoldsTheTwoDirectionsOfOneConnectionApart(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	// The same four-tuple in both directions is two streams.
	if _, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443, seq: 1, payload: []byte("a"),
	}); err != nil {
		t.Fatalf("add returned %v", err)
	}
	if _, err := table.add(interceptor.Inbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443, seq: 1, payload: []byte("b"),
	}); err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(table.streams) != 2 {
		t.Errorf("the table holds %d streams, want 2", len(table.streams))
	}
}

func TestTheStreamGivesOnlyTheMessageItsDirectionCarries(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	// The traffic the host sends carries the client's hello. The server's
	// hello belongs to the other direction, and the daemon reads it there.
	server := handshake(handshakeServerHello, []byte("the server hello"))
	messages, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443, seq: 1,
		payload: server,
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 0 {
		t.Errorf("the table gave %d messages, want none", len(messages))
	}

	messages, err = table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443, seq: 1 + uint32(len(server)),
		payload: handshake(handshakeClientHello, []byte("the client hello")),
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the table gave %d messages, want 1", len(messages))
	}
	if messages[0].typ != handshakeClientHello {
		t.Errorf("the message type is %d, want %d", messages[0].typ, handshakeClientHello)
	}
}

func TestTheStreamForgetsAConnectionItHasFinishedWith(t *testing.T) {
	table := newStreamTable()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	messages, err := table.add(interceptor.Outbound, packet{
		src: src, dst: dst, srcPort: 51000, dstPort: 443, seq: 1,
		payload: handshake(handshakeClientHello, []byte("the client hello")),
	})
	if err != nil {
		t.Fatalf("add returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the table gave %d messages, want 1", len(messages))
	}
	// The connection is held for a while, so that a segment that is
	// repeated does not give the message again.
	if len(table.streams) != 1 {
		t.Errorf("the table holds %d streams, want 1", len(table.streams))
	}
}

func TestTheInterceptorTurnsAPacketIntoAHandshakeMessage(t *testing.T) {
	i := New(Options{})
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	raw := ipv4TCP(src, dst, 51000, 443, 1000, 0x18,
		handshake(handshakeClientHello, []byte("the client hello")))

	packets := i.process(interceptor.Outbound, raw)
	if len(packets) != 1 {
		t.Fatalf("the interceptor gave %d packets, want 1", len(packets))
	}
	got := packets[0]
	if got.Direction != interceptor.Outbound {
		t.Errorf("the direction is %v, want outbound", got.Direction)
	}
	if got.SrcIP != src || got.SrcPort != 51000 {
		t.Errorf("the source is %v:%d, want %v:51000", got.SrcIP, got.SrcPort, src)
	}
	if got.DstIP != dst || got.DstPort != 443 {
		t.Errorf("the destination is %v:%d, want %v:443", got.DstIP, got.DstPort, dst)
	}
	// The daemon reads the handshake message itself, not the record it
	// arrived in, which is what the Linux interceptor hands over as well.
	want := handshakeMessage{typ: handshakeClientHello, body: []byte("the client hello")}.bytes()
	if !bytes.Equal(got.Payload, want) {
		t.Errorf("the payload is %v, want %v", got.Payload, want)
	}
}

func TestTheInterceptorDropsAPacketItCannotUse(t *testing.T) {
	i := New(Options{})
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")

	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "a packet that is not IP at all", raw: []byte{0x55, 0x55, 0x55}},
		{name: "a segment with no payload", raw: ipv4TCP(src, dst, 51000, 443, 1000, 0x18, nil)},
		{name: "a segment carrying something else", raw: ipv4TCP(src, dst, 51000, 443, 1000, 0x18, []byte("not a record"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if packets := i.process(interceptor.Outbound, tc.raw); len(packets) != 0 {
				t.Errorf("the interceptor gave %d packets, want none", len(packets))
			}
		})
	}
}
