// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
)

// refusal runs a drop verdict for the given hello and returns the attributes
// of each verdict message, in order.
func refusal(t *testing.T, resets bool, hello *packet) []map[uint16][]byte {
	t.Helper()
	var sent []netlink.Message
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		sent = append(sent, req...)
		return nil, nil
	})
	i := New(Options{})
	i.queue = &queue{number: 4200, conn: conn}
	i.resets.Store(resets)
	if err := i.Verdict(context.Background(), interceptor.Packet{Handle: hello}, interceptor.VerdictDrop); err != nil {
		t.Fatalf("Verdict returned %v", err)
	}
	var out []map[uint16][]byte
	for _, m := range sent {
		attrs, err := parseAttributes(m.Data[4:])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, attrs)
	}
	return out
}

func decisionOf(attrs map[uint16][]byte) uint32 {
	return binary.BigEndian.Uint32(attrs[2][0:4])
}

func TestARefusedHelloGoingOutIsMarkedForAReset(t *testing.T) {
	got := refusal(t, true, &packet{
		id: 2, direction: interceptor.Outbound,
		peers: []*packet{{id: 1, direction: interceptor.Outbound}},
	})
	if len(got) != 2 {
		t.Fatalf("%d verdicts were sent, want 2", len(got))
	}
	if decisionOf(got[0]) != 0 {
		t.Error("the earlier segment was not dropped")
	}
	// NF_ACCEPT with NFQA_MARK: the packet goes on to the reset chain.
	if decisionOf(got[1]) != 1 {
		t.Error("the last segment was not handed on to the reset chain")
	}
	if mark := got[1][3]; len(mark) != 4 || binary.BigEndian.Uint32(mark) != rejectMark {
		t.Errorf("the mark is %x, want %x", mark, uint32(rejectMark))
	}
}

func TestWithoutTheResetChainARefusedHelloIsDropped(t *testing.T) {
	got := refusal(t, false, &packet{id: 2, direction: interceptor.Outbound})
	if len(got) != 1 || decisionOf(got[0]) != 0 {
		t.Fatalf("the verdicts were %v, want one drop", got)
	}
}

func TestARefusedHelloComingInBecomesAReset(t *testing.T) {
	segment := func(seq uint32) []byte {
		b := make([]byte, 60)
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:], 60)
		b[9] = 6
		copy(b[12:], []byte{198, 51, 100, 7, 192, 0, 2, 10})
		binary.BigEndian.PutUint16(b[20:], 443)
		binary.BigEndian.PutUint16(b[22:], 51000)
		binary.BigEndian.PutUint32(b[24:], seq)
		binary.BigEndian.PutUint32(b[28:], 1200)
		b[32] = 0x50
		b[33] = 0x18
		return b
	}
	got := refusal(t, false, &packet{
		id: 2, direction: interceptor.Inbound, payload: segment(9020),
		peers: []*packet{{id: 1, direction: interceptor.Inbound, payload: segment(9000)}},
	})
	if len(got) != 2 {
		t.Fatalf("%d verdicts were sent, want 2", len(got))
	}
	reset := got[0][10]
	if decisionOf(got[0]) != 1 || len(reset) != 40 {
		t.Fatalf("the first segment was not replaced: %v", got[0])
	}
	if reset[33] != 0x14 {
		t.Errorf("the replacement has flags %#x, want RST and ACK", reset[33])
	}
	// The receiver is waiting for the first byte of the first segment.
	if seq := binary.BigEndian.Uint32(reset[24:28]); seq != 9000 {
		t.Errorf("the reset has sequence number %d, want 9000", seq)
	}
	if decisionOf(got[1]) != 0 {
		t.Error("the later segment was not dropped")
	}
}

func TestARefusedHelloComingInThatCannotBeReadIsDropped(t *testing.T) {
	got := refusal(t, true, &packet{id: 2, direction: interceptor.Inbound, payload: []byte{1, 2}})
	if len(got) != 1 || decisionOf(got[0]) != 0 {
		t.Fatalf("the verdicts were %v, want one drop", got)
	}
}
