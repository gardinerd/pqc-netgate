// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
)

// rotationEvent builds an event whose written size does not change, so that
// the number of events that fit in a file is known in advance.
func rotationEvent(sni string) Event {
	return Event{
		Time:      time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC),
		Direction: DirectionOutbound,
		SrcIP:     "10.0.0.1",
		SrcPort:   1234,
		DstIP:     "10.0.0.2",
		DstPort:   443,
		SNI:       sni,
		Posture:   "PQC_NEGOTIATED",
		Verdict:   "accept",
		Reason:    "ok",
	}
}

// eventSize returns the number of bytes an event takes in the event file.
func eventSize(t *testing.T, e Event) int {
	t.Helper()
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshalling the event: %v", err)
	}
	return len(data)
}

// readEvents reads the events in a file written by the event writer.
func readEvents(t *testing.T, path string) []Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var events []Event
	for _, line := range splitLines(string(data)) {
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("the line %q is not a valid event: %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

// splitLines splits a file into its lines.
func splitLines(body string) []string {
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

// TestTheEventFileIsRotatedWhenItGrowsTooBig checks that the event file is
// moved aside once it reaches the size limit, that the events before the
// rotation are kept in the file with a 1 on the end of its name, and that
// the events after the rotation go into the new file.
func TestTheEventFileIsRotatedWhenItGrowsTooBig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")

	kept := []string{"aaa.test", "bbb.test"}
	after := []string{"ccc.test"}

	size := eventSize(t, rotationEvent(kept[0]))
	for _, sni := range append(append([]string{}, kept...), after...) {
		if got := eventSize(t, rotationEvent(sni)); got != size {
			t.Fatalf("the event for %q takes %d bytes, want the same %d as the others", sni, got, size)
		}
	}

	w, err := NewWriter(Options{
		Path:     path,
		Capacity: 16,
		// The second event fills the file, so the rotation happens after it.
		MaxBytes: int64(2 * size),
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	for _, sni := range kept {
		w.Emit(rotationEvent(sni))
	}
	waitFor(t, "the first events to be written", func() bool { return w.Written() == uint64(len(kept)) })
	waitFor(t, "the file to be rotated", func() bool {
		_, err := os.Stat(path + ".1")
		return err == nil
	})

	for _, sni := range after {
		w.Emit(rotationEvent(sni))
	}
	waitFor(t, "the later events to be written", func() bool { return w.Written() == uint64(len(kept)+len(after)) })

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	previous := readEvents(t, path+".1")
	if len(previous) != len(kept) {
		t.Fatalf("the file kept from before the rotation holds %d events, want %d", len(previous), len(kept))
	}
	for i, sni := range kept {
		if previous[i].SNI != sni {
			t.Errorf("the kept event %d is for %q, want %q", i, previous[i].SNI, sni)
		}
	}

	current := readEvents(t, path)
	if len(current) != len(after) {
		t.Fatalf("the new file holds %d events, want %d", len(current), len(after))
	}
	for i, sni := range after {
		if current[i].SNI != sni {
			t.Errorf("the new event %d is for %q, want %q", i, current[i].SNI, sni)
		}
	}

	if got := w.Written(); got != uint64(len(kept)+len(after)) {
		t.Errorf("the writer counted %d written events, want %d", got, len(kept)+len(after))
	}
	if got := w.Failed(); got != 0 {
		t.Errorf("the writer counted %d failed events, want none", got)
	}
	if got := w.Dropped(); got != 0 {
		t.Errorf("the writer counted %d dropped events, want none", got)
	}
}

// TestTheRotatedFilesKeepTheirMode checks that the event file and the file
// kept from before a rotation are readable by their owner only.
func TestTheRotatedFilesKeepTheirMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")

	size := eventSize(t, rotationEvent("aaa.test"))
	w, err := NewWriter(Options{Path: path, Capacity: 16, MaxBytes: int64(2 * size)})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	for _, sni := range []string{"aaa.test", "bbb.test"} {
		w.Emit(rotationEvent(sni))
	}
	waitFor(t, "the events to be written", func() bool { return w.Written() == 2 })
	waitFor(t, "the file to be rotated", func() bool {
		_, err := os.Stat(path + ".1")
		return err == nil
	})
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	for _, name := range []string{path, path + ".1"} {
		if _, err := os.Stat(name); err != nil {
			t.Fatalf("the file %s is missing: %v", name, err)
		}
		private, err := filepriv.IsPrivate(name)
		if err != nil {
			t.Fatalf("the permissions of %s could not be read: %v", name, err)
		}
		if !private {
			t.Errorf("the file %s is readable by others", name)
		}
	}
}

// TestCloseFlushesTheEventsAfterARotation checks that the events written
// after a rotation are on disk once the writer is closed.
func TestCloseFlushesTheEventsAfterARotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")

	size := eventSize(t, rotationEvent("aaa.test"))
	w, err := NewWriter(Options{Path: path, Capacity: 16, MaxBytes: int64(2 * size)})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	for _, sni := range []string{"aaa.test", "bbb.test"} {
		w.Emit(rotationEvent(sni))
	}
	waitFor(t, "the events to be written", func() bool { return w.Written() == 2 })
	waitFor(t, "the file to be rotated", func() bool {
		_, err := os.Stat(path + ".1")
		return err == nil
	})
	w.Emit(rotationEvent("ccc.test"))
	waitFor(t, "the second event to be written", func() bool { return w.Written() == 3 })

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	events := readEvents(t, path)
	if len(events) != 1 {
		t.Fatalf("the new file holds %d events, want 1", len(events))
	}
	if events[0].SNI != "ccc.test" {
		t.Errorf("the event in the new file is for %q, want ccc.test", events[0].SNI)
	}
}

// TestAFailedRotationIsCounted checks that a rotation that cannot be done
// is counted, so that an operator can see that the event file is not being
// kept the way it should be.
func TestAFailedRotationIsCounted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	// A directory where the kept file should go cannot be replaced by a
	// file, so the rotation cannot be done.
	if err := os.MkdirAll(filepath.Join(path+".1", "child"), 0o700); err != nil {
		t.Fatal(err)
	}

	size := eventSize(t, rotationEvent("aaa.test"))
	w, err := NewWriter(Options{Path: path, Capacity: 16, MaxBytes: int64(size)})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	w.Emit(rotationEvent("aaa.test"))
	waitFor(t, "the rotation to be attempted", func() bool { return w.Failed() >= 1 })
	if got := w.Failed(); got != 1 {
		t.Errorf("the writer counted %d failures, want 1", got)
	}
}
