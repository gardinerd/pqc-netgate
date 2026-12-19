// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build fault

package engine

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// TestStressManyNewConnections opens far more connections than the flow
// tables are swept at. A table that is scanned on every insert takes minutes
// to get through this.
func TestStressManyNewConnections(t *testing.T) {
	e, counters := hookedEngine(t, 1, 16, time.Second, func() {})
	const connections = 150000
	p := classicalPacket(40000)
	began := time.Now()
	for n := 0; n < connections; n++ {
		p.SrcIP = netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
		e.handleSafely(p)
		if n%5000 == 0 && time.Since(began) > 45*time.Second {
			t.Fatalf("only %d of %d connections were judged in 45s", n, connections)
		}
	}
	if got := counters.FlowsSeen.Load(); got != connections {
		t.Fatalf("%d connections were counted, want %d", got, connections)
	}
	t.Logf("%d connections in %v", connections, time.Since(began))
}

// TestStressConcurrentTrafficAndPolicyChanges submits both directions from
// many goroutines while the policy is swapped under them and pins are being
// learned. Every packet gets a decision or is let through.
func TestStressConcurrentTrafficAndPolicyChanges(t *testing.T) {
	pins, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	policies := policy.NewStore(&policy.Compiled{Mode: policy.ActionEnforce})
	counters := &telemetry.Counters{}
	events, err := telemetry.NewWriter(telemetry.Options{Capacity: 64, Dropped: &counters.EventsDropped})
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	e := New(Options{Policies: policies, Ratchet: pins, Events: events, Counters: counters, Workers: 4, QueueCapacity: 256})
	e.Start()
	defer e.Stop()

	hello := classicalPacket(1).Payload
	answer := wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768)

	done := make(chan struct{})
	var swapper sync.WaitGroup
	swapper.Add(1)
	go func() {
		defer swapper.Done()
		for n := 0; ; n++ {
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
			mode := policy.ActionEnforce
			if n%2 == 1 {
				mode = policy.ActionAudit
			}
			policies.Set(&policy.Compiled{Mode: mode})
		}
	}()

	const senders, each = 16, 2500
	var answered, letThrough atomic.Uint64
	var wg sync.WaitGroup
	for s := 0; s < senders; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			client := netip.AddrFrom4([4]byte{10, 1, 0, byte(s)})
			server := netip.MustParseAddr("203.0.113.7")
			for n := 0; n < each; n++ {
				p := Packet{Direction: tlsinspect.Outbound, SrcIP: client, SrcPort: uint16(10000 + n/2), DstIP: server, DstPort: 443, Payload: hello}
				if n%2 == 1 {
					p = Packet{Direction: tlsinspect.Inbound, SrcIP: server, SrcPort: 443, DstIP: client, DstPort: uint16(10000 + n/2), Payload: answer}
				}
				d, ok := e.Submit(p)
				switch {
				case ok:
					answered.Add(1)
				case d.Verdict == VerdictAccept:
					letThrough.Add(1)
				default:
					t.Errorf("a packet with no answer was refused: %+v", d)
					return
				}
			}
		}(s)
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(90 * time.Second):
		t.Fatal("the senders did not finish: something is deadlocked")
	}
	close(done)
	swapper.Wait()
	if got := answered.Load() + letThrough.Load(); got != senders*each {
		t.Fatalf("%d packets are accounted for, want %d", got, senders*each)
	}
	if answered.Load() == 0 {
		t.Fatal("no packet got a decision at all")
	}
	t.Logf("%d decided, %d let through under load", answered.Load(), letThrough.Load())
}
