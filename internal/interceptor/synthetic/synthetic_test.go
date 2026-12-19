// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package synthetic

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

func testPacket(dst string) interceptor.Packet {
	return interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     netip.MustParseAddr("10.0.0.1"),
		SrcPort:   51000,
		DstIP:     netip.MustParseAddr(dst),
		DstPort:   443,
		Payload:   []byte("hello"),
	}
}

// TestQueuedPacketsAreDelivered checks that the packets the interceptor was
// built with are handed to the daemon.
func TestQueuedPacketsAreDelivered(t *testing.T) {
	first := testPacket("10.0.0.2")
	second := testPacket("10.0.0.3")
	i := New(first, second)

	ctx := context.Background()
	packets := i.Packets(ctx)

	for _, want := range []interceptor.Packet{first, second} {
		select {
		case got := <-packets:
			if got.DstIP != want.DstIP {
				t.Fatalf("packet to %s, want %s", got.DstIP, want.DstIP)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the queued packet was not delivered")
		}
	}
}

// TestPacketsAreDeliveredOnlyOnce checks that asking for the packets a second
// time does not replay them, because the daemon would judge a flow twice.
func TestPacketsAreDeliveredOnlyOnce(t *testing.T) {
	i := New(testPacket("10.0.0.2"))
	ctx := context.Background()

	first := i.Packets(ctx)
	select {
	case <-first:
	case <-time.After(2 * time.Second):
		t.Fatal("the queued packet was not delivered")
	}

	second := i.Packets(ctx)
	select {
	case p := <-second:
		t.Fatalf("a packet was replayed: %+v", p)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestPushDeliversAPacket checks that a packet pushed after the daemon
// started arrives as well.
func TestPushDeliversAPacket(t *testing.T) {
	i := New()
	ctx := context.Background()
	packets := i.Packets(ctx)

	want := testPacket("10.0.0.9")
	i.Push(want)

	select {
	case got := <-packets:
		if got.DstIP != want.DstIP {
			t.Fatalf("packet to %s, want %s", got.DstIP, want.DstIP)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the pushed packet was not delivered")
	}
}

// TestVerdictsAreRecorded checks that the decisions the daemon made are kept,
// and that the caller cannot change them afterwards.
func TestVerdictsAreRecorded(t *testing.T) {
	i := New()
	ctx := context.Background()
	p := testPacket("10.0.0.4")

	if err := i.Verdict(ctx, p, interceptor.VerdictDrop); err != nil {
		t.Fatalf("Verdict() error = %v", err)
	}
	verdicts := i.Verdicts()
	if len(verdicts) != 1 {
		t.Fatalf("recorded %d verdicts, want 1", len(verdicts))
	}
	if verdicts[0].Verdict != interceptor.VerdictDrop {
		t.Fatalf("verdict = %v, want %v", verdicts[0].Verdict, interceptor.VerdictDrop)
	}
	if verdicts[0].Packet.DstIP != p.DstIP {
		t.Fatalf("verdict packet = %s, want %s", verdicts[0].Packet.DstIP, p.DstIP)
	}

	verdicts[0].Verdict = interceptor.VerdictAccept
	if i.Verdicts()[0].Verdict != interceptor.VerdictDrop {
		t.Fatal("the recorded verdict must not be changed by the caller")
	}
}

// TestAttachAndDetach checks that the interceptor reports itself as installed
// and removed again.
func TestAttachAndDetach(t *testing.T) {
	i := New()
	ctx := context.Background()

	if err := i.Attach(ctx); err != nil {
		t.Fatalf("Attach() error = %v", err)
	}
	if !i.attached {
		t.Fatal("the interceptor must be attached after Attach()")
	}
	if err := i.Detach(ctx); err != nil {
		t.Fatalf("Detach() error = %v", err)
	}
	if i.attached {
		t.Fatal("the interceptor must be detached after Detach()")
	}
}

// TestDescribe checks that the doctor command is told what is installed.
func TestDescribe(t *testing.T) {
	i := New()
	got := i.Describe()
	if len(got) != 1 {
		t.Fatalf("Describe() returned %d lines, want 1", len(got))
	}
	if got[0] == "" {
		t.Fatal("Describe() must say what is installed")
	}
}
