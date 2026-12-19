// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// panicEngine returns an engine whose decision path cannot be consulted,
// together with the file its events are written to.
//
// A policy store that holds nothing makes the decision fail, which is what
// the engine has to survive.
func panicEngine(t *testing.T) (*Engine, *telemetry.Counters, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	counters := &telemetry.Counters{}
	events, err := telemetry.NewWriter(telemetry.Options{
		Path:     path,
		Capacity: 64,
		Dropped:  &counters.EventsDropped,
		Written:  &counters.EventsWritten,
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	t.Cleanup(func() { events.Close() })

	rs, err := ratchet.NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	e := New(Options{
		Policies: policy.NewStore(nil),
		Ratchet:  rs,
		Events:   events,
		Counters: counters,
		Timeout:  200 * time.Millisecond,
	})
	return e, counters, path
}

// waitForCount waits until a counter reaches the wanted value.
func waitForCount(t *testing.T, what string, count func() uint64, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if count() >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// readEventFile reads the events written to a file.
func readEventFile(t *testing.T, path string) []telemetry.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the event file: %v", err)
	}
	var events []telemetry.Event
	for _, line := range splitEventLines(string(data)) {
		if line == "" {
			continue
		}
		var e telemetry.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("the line %q is not a valid event: %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

// splitEventLines splits a file into its lines.
func splitEventLines(body string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			lines = append(lines, body[start:i])
			start = i + 1
		}
	}
	lines = append(lines, body[start:])
	return lines
}

// TestAFailureInTheDecisionPathIsRecorded checks that a flow whose decision
// cannot be made is let through, counted as allowed and as shed, and left a
// trail of why it happened.
func TestAFailureInTheDecisionPathIsRecorded(t *testing.T) {
	e, counters, path := panicEngine(t)
	e.Start()
	defer e.Stop()

	decision, ok := e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	if decision.Verdict != VerdictAccept {
		t.Errorf("verdict = %v, want accept: a failure lets the flow through", decision.Verdict)
	}
	if ok {
		t.Log("the decision was answered despite the failure")
	}

	waitForCount(t, "the flow to be counted as allowed", counters.FlowsAllowed.Load, 1)
	waitForCount(t, "the flow to be counted as shed", counters.FlowsShed.Load, 1)
	waitForCount(t, "the event to be written", counters.EventsWritten.Load, 1)

	if got := counters.FlowsAllowed.Load(); got != 1 {
		t.Errorf("the engine counted %d allowed flows, want 1", got)
	}
	// The flow is shed as well as allowed: a flow the engine could not
	// decide is a flow that did not go through the decision path.
	if got := counters.FlowsShed.Load(); got < 1 {
		t.Errorf("the engine counted %d shed flows, want at least 1", got)
	}

	// The event file is only complete once the writer has been closed.
	if err := e.events.Close(); err != nil {
		t.Fatalf("closing the event writer: %v", err)
	}
	events := readEventFile(t, path)
	if len(events) != 1 {
		t.Fatalf("the event file holds %d events, want 1", len(events))
	}
	event := events[0]
	if event.Verdict != VerdictAccept.String() {
		t.Errorf("the event verdict is %q, want %q", event.Verdict, VerdictAccept.String())
	}
	if event.Reason != "the decision path failed and the packet was let through" {
		t.Errorf("the event reason is %q, want it to say that the decision path failed", event.Reason)
	}
}

// TestTheEngineKeepsWorkingAfterAFailure checks that one flow whose
// decision failed does not stop the flows that come after it.
func TestTheEngineKeepsWorkingAfterAFailure(t *testing.T) {
	e, counters, _ := panicEngine(t)
	e.Start()
	defer e.Stop()

	e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   44444,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	waitForCount(t, "the flow to be counted", counters.FlowsAllowed.Load, 1)

	// The second flow is handled by the same worker, which is still alive.
	e.Submit(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.11"),
		SrcPort:   44445,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	waitForCount(t, "the second flow to be counted", counters.FlowsAllowed.Load, 2)
}
