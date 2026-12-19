// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestOutputSelectsWhatIsWrittenAndForwarded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := NewWriter(Options{Path: path, Capacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	var observed, forwarded []string
	w.Observer = func(e Event) { observed = append(observed, e.SNI) }
	w.SetOutput(Output{
		Select: func(e Event) (Event, bool) {
			if e.SNI == "quiet.example" {
				return e, false
			}
			e.Process = ""
			return e, true
		},
		Forward: func(e Event) { forwarded = append(forwarded, e.SNI) },
	})
	w.Emit(Event{SNI: "kept.example", Process: "/usr/bin/secret"})
	w.Emit(Event{SNI: "quiet.example"})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(observed, []string{"kept.example", "quiet.example"}) {
		t.Errorf("the observer saw %v, want every event", observed)
	}
	if !reflect.DeepEqual(forwarded, []string{"kept.example"}) {
		t.Errorf("forwarded %v, want only what was selected", forwarded)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "kept.example") || strings.Contains(got, "secret") {
		t.Errorf("the log holds:\n%s", got)
	}
}

func TestRotationKeepsOnlyAsManyFilesAsAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := NewWriter(Options{Path: path, Capacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	// Stop the background writer, so that each write below happens in order
	// and on this goroutine.
	close(w.closed)
	<-w.done
	defer func() { w.file.Close() }()

	w.SetOutput(Output{MaxBytes: 1, Keep: 3})
	for _, name := range []string{"one", "two", "three", "four", "five"} {
		w.write(Event{SNI: name})
	}
	for suffix, want := range map[string]string{".1": "five", ".2": "four", ".3": "three"} {
		data, err := os.ReadFile(path + suffix)
		if err != nil || !strings.Contains(string(data), `"sni":"`+want+`"`) {
			t.Errorf("events.jsonl%s holds %q (%v), want the event %q", suffix, data, err, want)
		}
	}
	if _, err := os.Stat(path + ".4"); !os.IsNotExist(err) {
		t.Errorf("a fourth rotated file was kept (%v)", err)
	}
}

func TestOutputDefaults(t *testing.T) {
	w, err := NewWriter(Options{Capacity: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.SetOutput(Output{})
	if o := w.output.Load(); o.MaxBytes != defaultMaxBytes || o.Keep != 1 {
		t.Fatalf("got %+v", o)
	}
}
