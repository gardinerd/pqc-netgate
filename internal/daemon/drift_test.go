// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

// driftingInterceptor is an interceptor that can report that its rules were
// changed underneath the daemon, and that can put them back.
type driftingInterceptor struct {
	packets chan interceptor.Packet
	drift   chan error

	mu       sync.Mutex
	restores int
	failure  error
}

// newDriftingInterceptor returns an interceptor that reports drift when the
// test asks it to.
func newDriftingInterceptor() *driftingInterceptor {
	return &driftingInterceptor{
		packets: make(chan interceptor.Packet),
		drift:   make(chan error, 1),
	}
}

// Attach marks the interceptor as installed.
func (i *driftingInterceptor) Attach(context.Context) error { return nil }

// Detach marks the interceptor as removed.
func (i *driftingInterceptor) Detach(context.Context) error { return nil }

// Packets yields the packets the operating system hands over.
func (i *driftingInterceptor) Packets(context.Context) <-chan interceptor.Packet {
	return i.packets
}

// Verdict applies a decision to a packet.
func (i *driftingInterceptor) Verdict(context.Context, interceptor.Packet, interceptor.Verdict) error {
	return nil
}

// Describe explains what is installed.
func (i *driftingInterceptor) Describe() []string { return []string{"drifting"} }

// Drift reports that the rules were changed underneath the daemon.
func (i *driftingInterceptor) Drift() <-chan error { return i.drift }

// Restore puts the rules back, and remembers that it was asked to.
func (i *driftingInterceptor) Restore() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.restores++
	return i.failure
}

// restoreCount returns how many times the rules were put back.
func (i *driftingInterceptor) restoreCount() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.restores
}

// readEventLog reads the events the daemon wrote to its event file.
func readEventLog(t *testing.T, path string) []telemetry.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the event file: %v", err)
	}
	var events []telemetry.Event
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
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

// TestTheDaemonPutsItsRulesBackAfterDrift checks that when something else
// changes the firewall rules, the daemon puts them back and writes down that
// it did.
func TestTheDaemonPutsItsRulesBackAfterDrift(t *testing.T) {
	dir := t.TempDir()
	syn := newDriftingInterceptor()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: syn,
	})
	if err != nil {
		t.Fatalf("the daemon could not be built: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	// The drift is reported the way the operating system would report it.
	syn.drift <- errors.New("the rules were changed")

	waitFor(t, 5*time.Second, func() bool {
		return syn.restoreCount() == 1
	}, "the daemon did not put its rules back")

	waitFor(t, 5*time.Second, func() bool {
		for _, e := range d.Events() {
			if e.Verdict == "restore" {
				return true
			}
		}
		return false
	}, "the daemon did not record the restore")

	var restored *telemetry.Event
	for i, e := range d.Events() {
		if e.Verdict == "restore" {
			restored = &d.Events()[i]
			break
		}
	}
	if restored == nil {
		t.Fatal("no restore event was recorded")
	}
	if restored.Reason != "the firewall rules were changed underneath the daemon" {
		t.Errorf("the event reason is %q, want it to say that the rules were changed", restored.Reason)
	}

	// The event has to reach the event file before the daemon stops, or the
	// file is closed before the event is written.
	waitFor(t, 5*time.Second, func() bool {
		return d.counters.EventsWritten.Load() >= 1
	}, "the event was not written to the event file")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the daemon returned an error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon did not stop when its context was cancelled")
	}

	// The event is on disk once the daemon has closed its event file.
	events := readEventLog(t, filepath.Join(dir, "state", "events.jsonl"))
	found := false
	for _, e := range events {
		if e.Verdict == "restore" {
			found = true
		}
	}
	if !found {
		t.Error("the event file does not hold the restore")
	}
}

// TestAFailedRestoreIsRecorded checks that a daemon that cannot put its rules
// back says so.
func TestAFailedRestoreIsRecorded(t *testing.T) {
	dir := t.TempDir()
	syn := newDriftingInterceptor()
	syn.failure = errors.New("the operating system said no")
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: syn,
	})
	if err != nil {
		t.Fatalf("the daemon could not be built: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	syn.drift <- errors.New("the rules were changed")

	waitFor(t, 5*time.Second, func() bool {
		for _, e := range d.Events() {
			if e.Verdict == "restore-failed" {
				return true
			}
		}
		return false
	}, "the daemon did not record the failed restore")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the daemon returned an error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon did not stop when its context was cancelled")
	}
}
