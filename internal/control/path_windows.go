// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package control

import (
	"golang.org/x/sys/windows"
)

// shortPath returns the short name the system keeps for the path.
//
// The system keeps a short name for a path whose names are long, and the
// short name is what a socket path needs. A path the system has no short
// name for is returned unchanged, and a path the system will not shorten is
// returned as the empty string, because there is nothing to be gained by
// pretending it is shorter than it is.
func shortPath(path string) string {
	wide, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	buffer := make([]uint16, 1024)
	length, err := windows.GetShortPathName(wide, &buffer[0], uint32(len(buffer)))
	if err != nil || length == 0 {
		return ""
	}
	return windows.UTF16ToString(buffer[:length])
}
