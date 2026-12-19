// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os/signal"
	"syscall"
)

// daemonStop gives the daemon a context and the function that releases it.
//
// The daemon stops when the context is cancelled, which happens when the
// operating system delivers an interrupt. The tests replace this so that they
// can stop the daemon without one, because the platforms do not deliver an
// interrupt in the same way and a signal to the test process itself is not
// something every platform allows.
var daemonStop = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

// runWithSignal runs the daemon until it is interrupted or asked to stop.
//
// A daemon in a terminal is stopped with a signal, and the daemon uses the
// same clean shutdown in either case, so that its state is written and its
// files are closed.
func runWithSignal(run func(context.Context) error) error {
	ctx, stop := daemonStop()
	defer stop()
	return run(ctx)
}
