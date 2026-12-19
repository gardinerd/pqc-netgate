// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build fault

package engine

import (
	"net/netip"
	"os"
	"runtime"
	"strings"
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

// faultEngine returns an engine that is ready to be mistreated.
func faultEngine(t *testing.T, workers int, capacity int) (*Engine, *telemetry.Counters) {
	t.Helper()
	store := policy.NewStore(&policy.Compiled{Mode: policy.ActionEnforce})
	rs, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	counters := &telemetry.Counters{}
	events, err := telemetry.NewWriter(telemetry.Options{Capacity: 16, Dropped: &counters.EventsDropped})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	return New(Options{
		Policies:      store,
		Ratchet:       rs,
		Events:        events,
		Counters:      counters,
		Workers:       workers,
		QueueCapacity: capacity,
		Timeout:       200 * time.Millisecond,
	}), counters
}

// hookParser runs a function in the middle of the decision path, which is
// how these tests make a worker panic or hang on demand.
type hookParser struct{ before func() }

func (h hookParser) ClientHello(message []byte, out *tlsinspect.ClientHello) error {
	h.before()
	return tlsinspect.ParseClientHelloInto(out, message)
}

func (h hookParser) ServerHello(message []byte, out *tlsinspect.ServerHello) error {
	h.before()
	return tlsinspect.ParseServerHelloInto(out, message)
}

func classicalPacket(port uint16) Packet {
	return Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("10.0.0.1"),
		SrcPort:   port,
		DstIP:     netip.MustParseAddr("10.0.0.2"),
		DstPort:   443,
		Payload: wire.ClientHello(wire.ClientHelloOptions{
			LegacyVersion: tlsinspect.VersionTLS12,
			CipherSuites:  []uint16{0x1301},
			Groups:        []uint16{tlsinspect.GroupX25519},
			KeyShare:      []uint16{tlsinspect.GroupX25519},
			Versions:      []uint16{tlsinspect.VersionTLS13},
			SNI:           "example.com",
		}),
	}
}

func hookedEngine(t *testing.T, workers, capacity int, timeout time.Duration, before func()) (*Engine, *telemetry.Counters) {
	t.Helper()
	pins, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	counters := &telemetry.Counters{}
	return New(Options{
		Parser:        hookParser{before},
		Policies:      policy.NewStore(&policy.Compiled{Mode: policy.ActionEnforce}),
		Ratchet:       pins,
		Counters:      counters,
		Workers:       workers,
		QueueCapacity: capacity,
		Timeout:       timeout,
	}), counters
}

// TestFaultPanicInAWorkerIsContained makes the decision path panic. The packet
// is let through, the caller is answered, and the same worker goes on to
// refuse the next one.
func TestFaultPanicInAWorkerIsContained(t *testing.T) {
	var explode atomic.Bool
	e, counters := hookedEngine(t, 1, 16, 5*time.Second, func() {
		if explode.Load() {
			panic("injected")
		}
	})
	e.Start()
	defer e.Stop()

	explode.Store(true)
	for i := 0; i < 50; i++ {
		d, answered := e.Submit(classicalPacket(uint16(1000 + i)))
		if !answered || d.Verdict != VerdictAccept || !strings.Contains(d.Reason, "the decision path failed") {
			t.Fatalf("packet %d: answered %v, decision %+v", i, answered, d)
		}
	}
	if got := counters.FlowsShed.Load(); got != 50 {
		t.Errorf("%d flows were counted as shed, want 50", got)
	}

	explode.Store(false)
	d, answered := e.Submit(classicalPacket(9999))
	if !answered || d.Verdict != VerdictDrop {
		t.Fatalf("after the panics: answered %v, decision %+v", answered, d)
	}
}

// TestFaultAHungDecisionFailsOpen holds the only worker inside a decision. The
// caller gets its packet back when the timeout passes.
func TestFaultAHungDecisionFailsOpen(t *testing.T) {
	release := make(chan struct{})
	e, counters := hookedEngine(t, 1, 16, 100*time.Millisecond, func() { <-release })
	e.Start()
	defer e.Stop()
	defer close(release)

	d, answered := e.Submit(classicalPacket(1000))
	if answered || d.Verdict != VerdictAccept || d.Reason != "no answer in time" {
		t.Fatalf("answered %v, decision %+v", answered, d)
	}
	if counters.FlowsShed.Load() != 1 {
		t.Errorf("%d flows were counted as shed, want 1", counters.FlowsShed.Load())
	}
}

// TestFaultQueueSaturationFailsOpen holds the only worker and fills the queue
// behind it. The next packet is let through at once, without waiting for the
// timeout.
func TestFaultQueueSaturationFailsOpen(t *testing.T) {
	const capacity = 4
	entered, release := make(chan struct{}, capacity+1), make(chan struct{})
	e, counters := hookedEngine(t, 1, capacity, time.Minute, func() {
		entered <- struct{}{}
		<-release
	})
	e.Start()
	defer e.Stop()

	var wg sync.WaitGroup
	submit := func(port int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.Submit(classicalPacket(uint16(port)))
		}()
	}
	submit(2000)
	<-entered
	for i := 1; i <= capacity; i++ {
		submit(2000 + i)
	}
	for deadline := time.Now().Add(10 * time.Second); len(e.queue) < capacity; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the queue holds %d packets, want %d", len(e.queue), capacity)
		}
	}

	began := time.Now()
	d, answered := e.Submit(classicalPacket(3000))
	if answered || d.Verdict != VerdictAccept || d.Reason != "the queue was full" {
		t.Errorf("answered %v, decision %+v", answered, d)
	}
	if waited := time.Since(began); waited > 5*time.Second {
		t.Errorf("the caller waited %v for a queue that was already full", waited)
	}
	if counters.FlowsShed.Load() != 1 {
		t.Errorf("%d flows were counted as shed, want 1", counters.FlowsShed.Load())
	}
	close(release)
	wg.Wait()
}

// TestFaultInvalidPolicyReloadKeepsTheLastKnownGood checks that a broken
// configuration never reaches the packet path.
func TestFaultInvalidPolicyReloadKeepsTheLastKnownGood(t *testing.T) {
	store := policy.NewStore(&policy.Compiled{Mode: policy.ActionEnforce})
	bad := t.TempDir() + "/bad.toml"
	if err := writeFile(bad, "mode = \"nonsense\"\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reload(bad); err == nil {
		t.Fatal("a broken configuration was accepted")
	}
	if store.Load().Mode != policy.ActionEnforce {
		t.Error("the running policy was replaced by a broken one")
	}
}

// TestFaultStalledDiskDropsEvents blocks the writer inside a write and keeps
// emitting. Emitting must not wait for it, and what does not fit is dropped
// and counted.
func TestFaultStalledDiskDropsEvents(t *testing.T) {
	counters := &telemetry.Counters{}
	w, err := telemetry.NewWriter(telemetry.Options{Capacity: 4, Dropped: &counters.EventsDropped})
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.SetOutput(telemetry.Output{Forward: func(telemetry.Event) {
		once.Do(func() { close(entered) })
		<-release
	}})
	w.Emit(telemetry.Event{})
	<-entered

	emitted := make(chan struct{})
	go func() {
		defer close(emitted)
		for i := 0; i < 10000; i++ {
			w.Emit(telemetry.Event{Posture: "PQC_NEGOTIATED"})
		}
	}()
	select {
	case <-emitted:
	case <-time.After(30 * time.Second):
		t.Fatal("emitting waited for the stalled writer")
	}
	if got := counters.EventsDropped.Load(); got != 10000-4 {
		t.Errorf("%d events were dropped, want %d", got, 10000-4)
	}
	close(release)
	w.Close()
}

// TestFaultMemoryStaysBounded checks that a flood of flows does not make the
// daemon grow without limit.
func TestFaultMemoryStaysBounded(t *testing.T) {
	e, _ := faultEngine(t, 2, 64)
	e.Start()
	defer e.Stop()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < 20000; i++ {
		e.Submit(Packet{
			Direction: tlsinspect.Outbound,
			SrcIP:     netip.MustParseAddr("10.0.0.1"),
			SrcPort:   uint16(3000 + i%2000),
			DstIP:     netip.MustParseAddr("10.0.0.2"),
			DstPort:   443,
			Payload: wire.ClientHello(wire.ClientHelloOptions{
				LegacyVersion: tlsinspect.VersionTLS12,
				CipherSuites:  []uint16{0x1301},
				Groups:        []uint16{tlsinspect.GroupX25519},
				KeyShare:      []uint16{tlsinspect.GroupX25519},
				Versions:      []uint16{tlsinspect.VersionTLS13},
				SNI:           "example.com",
			}),
		})
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	// The heap may be smaller after the flood than before it, because the
	// collector ran. The growth is therefore signed.
	growth := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if growth > 32*1024*1024 {
		t.Errorf("the daemon grew by %d bytes under a flood", growth)
	}
}

func writeFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o600)
}
