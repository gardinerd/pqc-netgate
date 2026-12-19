// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package main

import "context"

// runAsService runs the daemon until it is asked to stop.
//
// These platforms have no service control manager, so the daemon is stopped
// with a signal.
func runAsService(run func(context.Context) error) error {
	return runWithSignal(run)
}
