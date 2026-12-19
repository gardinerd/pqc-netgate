// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// waitFor polls a condition until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// newIdleWriter returns a writer whose queue nobody drains, so that the
// overflow handling can be observed without a race against the background
// writer.
func newIdleWriter(capacity int) *Writer {
	return &Writer{
		queue:   make(chan Event, capacity),
		dropped: &atomic.Uint64{},
		written: &atomic.Uint64{},
		closed:  make(chan struct{}),
	}
}

func TestNewWriterInMemory(t *testing.T) {
	w, err := NewWriter(Options{Capacity: 8})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	if w.file != nil {
		t.Errorf("an in-memory writer opened a file")
	}
	if w.buf != nil {
		t.Errorf("an in-memory writer created a buffer")
	}
	if w.dropped == nil || w.written == nil {
		t.Errorf("the counters were not created")
	}

	w.Emit(Event{Direction: "in", Posture: "allow"})
	waitFor(t, "the event to be counted", func() bool { return w.Written() == 1 })
}

func TestNewWriterToFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events", "stream.jsonl")

	w, err := NewWriter(Options{Path: path, Capacity: 8})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if w.file == nil || w.buf == nil {
		t.Fatalf("a file writer did not open its file")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Errorf("the event file was not created: %v", err)
	}
}

func TestNewWriterReportsPathErrors(t *testing.T) {
	t.Run("the parent directory cannot be created", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "blocker")
		if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
			t.Fatalf("writing the blocking file: %v", err)
		}

		w, err := NewWriter(Options{Path: filepath.Join(blocker, "sub", "stream.jsonl")})
		if err == nil {
			w.Close()
			t.Fatalf("NewWriter succeeded, want an error")
		}
		if w != nil {
			t.Errorf("NewWriter returned a writer along with the error")
		}
	})

	t.Run("the path is a directory", func(t *testing.T) {
		dir := t.TempDir()

		w, err := NewWriter(Options{Path: dir})
		if err == nil {
			w.Close()
			t.Fatalf("NewWriter succeeded, want an error")
		}
		if w != nil {
			t.Errorf("NewWriter returned a writer along with the error")
		}
	})
}

func TestEmitFillsInTheEventTime(t *testing.T) {
	w, err := NewWriter(Options{Capacity: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	var seen Event
	w.Observer = func(e Event) { seen = e }

	before := time.Now().UTC()
	w.Emit(Event{Direction: "in"})

	if seen.Time.IsZero() {
		t.Fatalf("the event time was left empty")
	}
	if seen.Time.Location() != time.UTC {
		t.Errorf("the event time is in %v, want UTC", seen.Time.Location())
	}
	if seen.Time.Before(before) || seen.Time.After(time.Now().UTC()) {
		t.Errorf("the event time %v is outside the call", seen.Time)
	}
}

func TestEmitKeepsAnEventTimeThatIsAlreadySet(t *testing.T) {
	w, err := NewWriter(Options{Capacity: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	stamp := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

	var seen Event
	w.Observer = func(e Event) { seen = e }
	w.Emit(Event{Time: stamp})

	if !seen.Time.Equal(stamp) {
		t.Errorf("the event time = %v, want %v", seen.Time, stamp)
	}
}

func TestObserverSeesEveryEvent(t *testing.T) {
	w, err := NewWriter(Options{Capacity: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	var mu sync.Mutex
	var seen []Event
	w.Observer = func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, e)
	}

	w.Emit(Event{Direction: "in", SNI: "one.test"})
	w.Emit(Event{Direction: "out", SNI: "two.test"})

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("the observer saw %d events, want 2", len(seen))
	}
	if seen[0].SNI != "one.test" || seen[1].SNI != "two.test" {
		t.Errorf("the observer saw %v", seen)
	}
	for i, e := range seen {
		if e.Time.IsZero() {
			t.Errorf("event %d has no time", i)
		}
	}
}

func TestCloseFlushesTheEventFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stream.jsonl")

	w, err := NewWriter(Options{Path: path, Capacity: 16})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	stamp := time.Date(2026, time.February, 3, 4, 5, 6, 0, time.UTC)
	events := []Event{
		{Time: stamp, Direction: "in", SrcIP: "10.0.0.1", SrcPort: 44322, DstIP: "10.0.0.2", DstPort: 443, SNI: "one.test", Posture: "allow", Group: "x25519", Action: "pass", Zone: "eu", Verdict: "allowed", Reason: "ok", PID: 42, Process: "curl", Unit: "netgate.service"},
		{Time: stamp, Direction: "out", SrcIP: "10.0.0.2", SrcPort: 443, DstIP: "10.0.0.3", DstPort: 8443, SNI: "two.test", Posture: "block", Group: "mlkem768", Action: "reset", Zone: "us", Verdict: "blocked", Reason: "policy", PID: 43, Process: "wget", Unit: "netgate.service"},
	}
	for _, e := range events {
		w.Emit(e)
	}
	waitFor(t, "the events to be written", func() bool { return w.Written() == uint64(len(events)) })

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the event file: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != len(events) {
		t.Fatalf("the file holds %d lines, want %d", len(lines), len(events))
	}
	for i, line := range lines {
		var got Event
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("line %d is not valid JSON: %v", i, err)
		}
		if got.Direction != events[i].Direction {
			t.Errorf("line %d direction = %q, want %q", i, got.Direction, events[i].Direction)
		}
		if got.SNI != events[i].SNI {
			t.Errorf("line %d sni = %q, want %q", i, got.SNI, events[i].SNI)
		}
		if got.Group != events[i].Group {
			t.Errorf("line %d group = %q, want %q", i, got.Group, events[i].Group)
		}
		if got.Verdict != events[i].Verdict {
			t.Errorf("line %d verdict = %q, want %q", i, got.Verdict, events[i].Verdict)
		}
		if got.PID != events[i].PID {
			t.Errorf("line %d pid = %d, want %d", i, got.PID, events[i].PID)
		}
		if got.Process != events[i].Process {
			t.Errorf("line %d process = %q, want %q", i, got.Process, events[i].Process)
		}
		if got.Unit != events[i].Unit {
			t.Errorf("line %d unit = %q, want %q", i, got.Unit, events[i].Unit)
		}
		if !got.Time.Equal(events[i].Time) {
			t.Errorf("line %d time = %v, want %v", i, got.Time, events[i].Time)
		}
	}
}

func TestCloseIsSafeToCallTwice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stream.jsonl")

	w, err := NewWriter(Options{Path: path, Capacity: 4})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	w.Emit(Event{Direction: "in"})

	if err := w.Close(); err != nil {
		t.Fatalf("the first Close returned %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("the second Close returned %v", err)
	}
}

func TestEmitDropsTheOldestEventWhenTheQueueIsFull(t *testing.T) {
	w := newIdleWriter(2)

	first := Event{Direction: "first"}
	second := Event{Direction: "second"}
	third := Event{Direction: "third"}

	w.Emit(first)
	w.Emit(second)
	if got := w.Dropped(); got != 0 {
		t.Fatalf("Dropped = %d, want 0 while the queue has room", got)
	}

	w.Emit(third)

	if got := w.Dropped(); got != 1 {
		t.Errorf("Dropped = %d, want 1 after the queue overflowed", got)
	}
	if got := w.Written(); got != 0 {
		t.Errorf("Written = %d, want 0 because nothing drained the queue", got)
	}

	if len(w.queue) != 2 {
		t.Fatalf("the queue holds %d events, want 2", len(w.queue))
	}
	if got := (<-w.queue).Direction; got != "second" {
		t.Errorf("the oldest event was kept (%q), want the second event", got)
	}
	if got := (<-w.queue).Direction; got != "third" {
		t.Errorf("the newest event was not queued (%q), want the third event", got)
	}
}

func TestEmitCountsEventsThatCannotBeQueued(t *testing.T) {
	// A queue that accepts nothing leaves no room for an event, so every
	// emit is counted as dropped.
	w := newIdleWriter(0)

	w.Emit(Event{Direction: "in"})
	w.Emit(Event{Direction: "out"})

	if got := w.Dropped(); got != 2 {
		t.Errorf("Dropped = %d, want 2 for two events that could not be queued", got)
	}
	if got := w.Written(); got != 0 {
		t.Errorf("Written = %d, want 0", got)
	}
}

func TestWriterReportsTheCountersItWasGiven(t *testing.T) {
	var counters Counters

	w, err := NewWriter(Options{Capacity: 4, Dropped: &counters.EventsDropped, Written: &counters.EventsWritten})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	w.Emit(Event{Direction: "in"})
	waitFor(t, "the event to be counted", func() bool { return w.Written() == 1 })

	if got := counters.EventsWritten.Load(); got != 1 {
		t.Errorf("the shared written counter = %d, want 1", got)
	}
	if got := counters.EventsDropped.Load(); got != 0 {
		t.Errorf("the shared dropped counter = %d, want 0", got)
	}
	if got := w.Dropped(); got != counters.EventsDropped.Load() {
		t.Errorf("Dropped = %d, want %d", got, counters.EventsDropped.Load())
	}
	if got := w.Written(); got != counters.EventsWritten.Load() {
		t.Errorf("Written = %d, want %d", got, counters.EventsWritten.Load())
	}
}

func TestCountersSnapshot(t *testing.T) {
	var c Counters

	if got := c.Snapshot(); got != (Snapshot{}) {
		t.Errorf("the snapshot of fresh counters = %+v, want the zero value", got)
	}

	c.FlowsSeen.Store(11)
	c.FlowsAllowed.Store(7)
	c.FlowsBlocked.Store(3)
	c.FlowsShed.Store(1)
	c.PQCFlows.Store(5)
	c.EventsDropped.Store(2)
	c.EventsWritten.Store(9)
	c.ParseErrors.Store(4)
	c.PolicyReloads.Store(6)

	got := c.Snapshot()
	want := Snapshot{
		FlowsSeen:     11,
		FlowsAllowed:  7,
		FlowsBlocked:  3,
		FlowsShed:     1,
		PQCFlows:      5,
		EventsDropped: 2,
		EventsWritten: 9,
		ParseErrors:   4,
		PolicyReloads: 6,
	}
	if got != want {
		t.Errorf("the snapshot = %+v, want %+v", got, want)
	}
}

func TestConcurrentEmit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stream.jsonl")

	var counters Counters
	w, err := NewWriter(Options{Path: path, Capacity: 4, Dropped: &counters.EventsDropped, Written: &counters.EventsWritten})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	var observed atomic.Uint64
	w.Observer = func(Event) { observed.Add(1) }

	const goroutines = 8
	const perGoroutine = 50
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				w.Emit(Event{Direction: "in", SNI: "concurrent.test", Posture: "allow", Verdict: "allowed"})
			}
		}(g)
	}
	wg.Wait()

	waitFor(t, "every event to be observed", func() bool { return observed.Load() == goroutines*perGoroutine })

	total := uint64(goroutines * perGoroutine)
	waitFor(t, "the written and dropped counters to add up", func() bool {
		return w.Written()+w.Dropped() == total
	})
	if got := w.Written() + w.Dropped(); got != total {
		t.Errorf("written + dropped = %d, want %d", got, total)
	}
	if got := observed.Load(); got != total {
		t.Errorf("the observer saw %d events, want %d", got, total)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the event file: %v", err)
	}
	lines := 0
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("a line is not valid JSON: %v", err)
		}
		lines++
	}
	if uint64(lines) != w.Written() {
		t.Errorf("the file holds %d lines, want %d", lines, w.Written())
	}
}
