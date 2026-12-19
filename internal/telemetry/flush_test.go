// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A daemon that is killed never closes its writer, so an event has to reach
// the file on its own.
func TestAnEventReachesTheFileWhileTheWriterIsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := NewWriter(Options{Path: path, Capacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	for _, name := range []string{"first.example", "second.example"} {
		w.Emit(Event{SNI: name})
		deadline := time.Now().Add(5 * time.Second)
		for {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), name) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the event for %s was emitted five seconds ago and is not in the file", name)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}
