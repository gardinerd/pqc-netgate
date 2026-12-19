// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"
)

// stopDaemon asks a daemon that is running in this process to stop.
//
// The daemon is stopped by cancelling the context it runs under, which is
// what a signal does on the platforms that have one. Cancelling it directly
// keeps the test the same on every platform.
//
// The seam has to be in place before the daemon starts, because that is when
// the daemon takes its context. The returned function stops the daemon.
func stopDaemon(t *testing.T) func() {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	original := daemonStop
	daemonStop = func() (context.Context, context.CancelFunc) {
		return ctx, func() {}
	}
	t.Cleanup(func() { daemonStop = original })
	return cancel
}
