// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package control

// createPrivate runs a function.
//
// The umask is a Linux notion, and on the other platforms the socket's mode
// is set as soon as it exists.
func createPrivate(fn func() error) error {
	return fn()
}
