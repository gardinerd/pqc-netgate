// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package control

import "syscall"

// umask sets the process umask and returns the one it replaced.
func umask(mask int) int {
	return syscall.Umask(mask)
}
