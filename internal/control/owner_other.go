// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package control

// socketOwner returns the user id that owns the socket.
//
// The owner of a socket is read from the file system on Linux only. On the
// other platforms the socket's own permissions are what protect the control
// plane.
func socketOwner(path string) (uint32, bool) {
	return 0, false
}
