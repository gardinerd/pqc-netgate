// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"fmt"
	"io"
	"os"
	"time"
)

// A daemon that dies releases the driver, and its traffic flows again. A
// daemon that hangs keeps the driver, and the hellos it was going to judge go
// nowhere. So the daemon runs a second, very small process beside it and
// tells it twice a second that it is well. When the daemon stops saying so,
// the watchdog kills it, which turns a hang into the case that fails open.

const (
	// beatEvery is how often the daemon says it is well, and how often the
	// watchdog looks.
	beatEvery = 500 * time.Millisecond

	// maxMissed is how many looks in a row may find nothing before the
	// daemon counts as hung. Looks are counted, rather than time measured,
	// so that a machine waking from sleep is not mistaken for a hang.
	maxMissed = 6
)

// RunWatchdog watches the daemon with the given process id until it exits or
// hangs. The daemon's heartbeat arrives on r. A daemon that hangs is killed.
func RunWatchdog(pid int, r io.Reader) error {
	daemon, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("cannot find the daemon: %w", err)
	}
	defer func() { _ = daemon.Release() }()
	ticker := time.NewTicker(beatEvery)
	defer ticker.Stop()
	if !watch(r, ticker.C) {
		return nil
	}
	fmt.Fprintln(os.Stderr, "pqc-netgate: the daemon stopped responding and is being stopped, so that traffic keeps flowing")
	return daemon.Kill()
}

// watch reads heartbeats until the daemon closes its end or falls silent. It
// reports whether the daemon fell silent. Nothing is counted before the first
// heartbeat, so a daemon that is still starting is left alone.
func watch(r io.Reader, tick <-chan time.Time) bool {
	beats := make(chan struct{})
	gone := make(chan struct{})
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		defer close(gone)
		buf := make([]byte, 64)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				select {
				case beats <- struct{}{}:
				case <-quit:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	started, missed := false, 0
	for {
		select {
		case <-beats:
			started, missed = true, 0
		case <-gone:
			return false
		case <-tick:
			if !started {
				continue
			}
			missed++
			if missed >= maxMissed {
				return true
			}
		}
	}
}

// beat writes a heartbeat on every tick on which the daemon is healthy, until
// stop is closed or the watchdog can no longer be written to. It reports
// whether it was stopped, as opposed to losing the watchdog.
func beat(w io.Writer, tick <-chan time.Time, stop <-chan struct{}, healthy func() bool) bool {
	for {
		if healthy() {
			if _, err := w.Write([]byte{'.'}); err != nil {
				return false
			}
		}
		select {
		case <-stop:
			return true
		case <-tick:
		}
	}
}
