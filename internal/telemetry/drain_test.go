// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"bytes"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestCloseWritesWhatIsStillQueued(t *testing.T) {
	for run := 0; run < 50; run++ {
		path := filepath.Join(t.TempDir(), "events.jsonl")
		w, err := NewWriter(Options{Path: path, Capacity: 512})
		if err != nil {
			t.Fatal(err)
		}
		const events = 500
		for i := 0; i < events; i++ {
			w.Emit(Event{Verdict: "accept"})
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.Count(data, []byte("\n")); got != events {
			t.Fatalf("run %d: the file holds %d events after Close, want %d", run, got, events)
		}
	}
}

func TestAnEventAfterCloseIsCountedAsDropped(t *testing.T) {
	var dropped atomic.Uint64
	w, err := NewWriter(Options{Path: filepath.Join(t.TempDir(), "events.jsonl"), Capacity: 8, Dropped: &dropped})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w.Emit(Event{Verdict: "accept"})
	if got := dropped.Load(); got != 1 {
		t.Fatalf("dropped = %d, want 1", got)
	}
}
