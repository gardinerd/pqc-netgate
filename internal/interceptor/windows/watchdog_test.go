// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// watching runs watch against a pipe and a clock the test controls.
func watching(t *testing.T) (*io.PipeWriter, chan time.Time, chan bool) {
	t.Helper()
	r, w := io.Pipe()
	tick := make(chan time.Time)
	result := make(chan bool, 1)
	go func() { result <- watch(r, tick) }()
	t.Cleanup(func() { w.Close() })
	return w, tick, result
}

func heartbeat(t *testing.T, w io.Writer) {
	t.Helper()
	if _, err := w.Write([]byte{'.'}); err != nil {
		t.Fatal(err)
	}
	// The beat is handed from the reader to the loop.
	time.Sleep(20 * time.Millisecond)
}

func TestASilentDaemonIsNoticed(t *testing.T) {
	w, tick, result := watching(t)
	heartbeat(t, w)
	for n := 0; n < maxMissed; n++ {
		tick <- time.Time{}
	}
	select {
	case hung := <-result:
		if !hung {
			t.Fatal("a silent daemon was taken for one that exited")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a silent daemon was not noticed")
	}
}

func TestABeatStartsTheCountAgain(t *testing.T) {
	w, tick, result := watching(t)
	for round := 0; round < 3; round++ {
		heartbeat(t, w)
		for n := 0; n < maxMissed-1; n++ {
			tick <- time.Time{}
		}
	}
	select {
	case <-result:
		t.Fatal("a daemon that kept beating was given up on")
	default:
	}
}

func TestADaemonThatIsStillStartingIsLeftAlone(t *testing.T) {
	_, tick, result := watching(t)
	for n := 0; n < maxMissed*3; n++ {
		tick <- time.Time{}
	}
	select {
	case <-result:
		t.Fatal("a daemon was given up on before its first heartbeat")
	default:
	}
}

func TestADaemonThatExitsIsNotHung(t *testing.T) {
	w, _, result := watching(t)
	heartbeat(t, w)
	w.Close()
	select {
	case hung := <-result:
		if hung {
			t.Fatal("a daemon that exited was taken for one that hung")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the watchdog did not notice the daemon leave")
	}
}

type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, errors.New("broken") }

func TestBeatReportsALostWatchdog(t *testing.T) {
	if beat(brokenPipe{}, nil, nil, func() bool { return true }) {
		t.Fatal("losing the watchdog was reported as a normal stop")
	}
}

func TestAnUnhealthyDaemonDoesNotBeat(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	stop := make(chan struct{})
	close(stop)
	// A write to this pipe would block, because nobody reads it.
	done := make(chan bool, 1)
	go func() { done <- beat(w, nil, stop, func() bool { return false }) }()
	select {
	case stopped := <-done:
		if !stopped {
			t.Fatal("want a normal stop")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an unhealthy daemon wrote a heartbeat")
	}
}

// TestHelperProcess is not a test. It is the process that the test below
// kills.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("PQC_NETGATE_HELPER") != "1" {
		t.Skip("run by TestAHungProcessIsKilled")
	}
	time.Sleep(time.Minute)
}

func TestAHungProcessIsKilled(t *testing.T) {
	child := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	child.Env = append(os.Environ(), "PQC_NETGATE_HELPER=1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		_ = child.Wait()
		close(exited)
	}()
	defer func() { _ = child.Process.Kill() }()

	// One heartbeat, and then nothing, with the pipe left open.
	r, w := io.Pipe()
	defer w.Close()
	go func() { _, _ = w.Write([]byte{'.'}) }()
	finished := make(chan error, 1)
	go func() { finished <- RunWatchdog(child.Process.Pid, r) }()

	select {
	case <-exited:
	case <-time.After(15 * time.Second):
		t.Fatal("the watchdog did not kill a process that stopped responding")
	}
	if err := <-finished; err != nil {
		t.Fatalf("RunWatchdog returned %v", err)
	}
}
