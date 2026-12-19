// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package control

import "sync"

// umaskMu keeps two goroutines from changing the process umask at once.
var umaskMu sync.Mutex

// createPrivate runs a function with a umask that makes anything it creates
// readable only by its owner.
//
// The control socket is created by the kernel when it is bound, and it is
// created before its mode can be set. With the umask in place it is never
// readable by anybody else, not even for the moment between the two.
func createPrivate(fn func() error) error {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	old := umask(0o177)
	defer umask(old)
	return fn()
}
