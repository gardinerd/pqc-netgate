// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package control

import "net"

// peerUID returns the user id of the process at the other end of the
// connection.
//
// The kernel reports the credentials of a connecting process on Linux only.
// On the other platforms the answer is that it could not be had, and the
// socket's own permissions are what protects the control plane.
func peerUID(conn net.Conn) (uint32, bool) {
	return 0, false
}
