// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

// segment builds the packet of one TCP segment of a connection.
func segment(seq uint32, data []byte) *packet {
	return &packet{
		src:        netip.MustParseAddr("192.0.2.1"),
		dst:        netip.MustParseAddr("192.0.2.2"),
		srcPort:    50000,
		dstPort:    443,
		seq:        seq,
		tcpPayload: data,
	}
}

// record builds a handshake record with a body of the given size.
func record(size int) []byte {
	out := []byte{0x16, 0x03, 0x01, byte(size >> 8), byte(size)}
	return append(out, bytes.Repeat([]byte{0xab}, size)...)
}

func TestReassemblerWholeInOneSegment(t *testing.T) {
	r := newReassembler()
	got, data, _ := r.add(segment(1, record(100)), time.Now())
	if got != outcomeWhole || len(data) != 105 {
		t.Fatalf("got outcome %v with %d bytes, want a whole record of 105", got, len(data))
	}
}

func TestReassemblerJoinsSegments(t *testing.T) {
	r := newReassembler()
	whole := record(3000)
	now := time.Now()
	first := segment(1000, whole[:1400])
	second := segment(2400, whole[1400:2800])
	third := segment(3800, whole[2800:])

	if got, _, _ := r.add(first, now); got != outcomeHeld {
		t.Fatalf("the first segment gave %v, want held", got)
	}
	if got, _, _ := r.add(second, now); got != outcomeHeld {
		t.Fatalf("the second segment gave %v, want held", got)
	}
	got, data, _ := r.add(third, now)
	if got != outcomeWhole {
		t.Fatalf("the last segment gave %v, want whole", got)
	}
	if !bytes.Equal(data, whole) {
		t.Fatalf("the joined record is %d bytes and differs from the original of %d", len(data), len(whole))
	}
	if len(third.peers) != 2 || third.peers[0] != first || third.peers[1] != second {
		t.Fatalf("the held segments are %v, want the first two in order", third.peers)
	}
}

func TestReassemblerReleasesOnAGap(t *testing.T) {
	r := newReassembler()
	whole := record(3000)
	first := segment(1000, whole[:1400])
	gap := segment(9999, whole[1400:2800])
	r.add(first, time.Now())
	got, _, release := r.add(gap, time.Now())
	if got != outcomeRelease || len(release) != 2 {
		t.Fatalf("got %v with %d packets, want a release of both", got, len(release))
	}
	if len(r.flows) != 0 {
		t.Fatal("the connection is still held after a release")
	}
}

func TestReassemblerIgnoresOtherTraffic(t *testing.T) {
	r := newReassembler()
	for _, data := range [][]byte{nil, {0x17, 3, 3, 0, 1, 0}, {0x16}} {
		if got, _, _ := r.add(segment(1, data), time.Now()); got != outcomeIgnore {
			t.Fatalf("%v gave %v, want ignore", data, got)
		}
	}
}

func TestReassemblerAcknowledgementDoesNotDisturbAHeldHello(t *testing.T) {
	r := newReassembler()
	whole := record(3000)
	r.add(segment(1000, whole[:1400]), time.Now())
	if got, _, _ := r.add(segment(2400, nil), time.Now()); got != outcomeIgnore {
		t.Fatalf("an acknowledgement gave %v, want ignore", got)
	}
	if len(r.flows) != 1 {
		t.Fatal("the held hello was lost")
	}
}

func TestReassemblerExpires(t *testing.T) {
	r := newReassembler()
	start := time.Now()
	first := segment(1000, record(3000)[:1400])
	r.add(first, start)
	if got := r.expire(start.Add(helloHold / 2)); len(got) != 0 {
		t.Fatalf("a young hello was released: %v", got)
	}
	got := r.expire(start.Add(helloHold))
	if len(got) != 1 || len(got[0]) != 1 || got[0][0] != first {
		t.Fatalf("expiry gave %v, want one hello with the held segment", got)
	}
}

func TestReassemblerBoundsTheHeldConnections(t *testing.T) {
	r := newReassembler()
	whole := record(3000)
	for n := 0; n < maxHelloFlows+5; n++ {
		p := segment(1000, whole[:1400])
		p.srcPort = uint16(10000 + n)
		r.add(p, time.Now())
	}
	if len(r.flows) != maxHelloFlows {
		t.Fatalf("%d connections are held, want %d", len(r.flows), maxHelloFlows)
	}
}

// TestVerdictAppliesToHeldSegments checks that a refused hello is refused
// whole: the verdict goes to every segment that was held for it.
func TestVerdictAppliesToHeldSegments(t *testing.T) {
	var sent []netlink.Message
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		sent = append(sent, req...)
		return nil, nil
	})
	i := New(Options{})
	i.queue = &queue{number: 4200, conn: conn}

	earlier := &packet{id: 1}
	last := &packet{id: 2, peers: []*packet{earlier}}
	err := i.Verdict(context.Background(), interceptor.Packet{Handle: last}, interceptor.VerdictDrop)
	if err != nil {
		t.Fatalf("Verdict returned %v", err)
	}
	if len(sent) != 2 {
		t.Fatalf("%d verdicts were sent, want 2", len(sent))
	}
	for n, id := range []uint32{1, 2} {
		attrs := sent[n].Data[4:]
		if got := binary.BigEndian.Uint32(attrs[8:12]); got != id {
			t.Fatalf("verdict %d is for packet %d, want %d", n, got, id)
		}
		if got := binary.BigEndian.Uint32(attrs[4:8]); got != 0 {
			t.Fatalf("verdict %d is %d, want drop (0)", n, got)
		}
	}
}
