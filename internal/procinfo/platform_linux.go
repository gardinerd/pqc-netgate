// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package procinfo

// Available says whether the process attribution works on this platform.
//
// The attribution reads the host's socket table and the file system under
// /proc, which is what Linux has.
const Available = true

// UnavailableReason says why the attribution does not work, when it does not.
const UnavailableReason = ""

// platformState is the part of an attributor that only Linux needs: the
// directory the process information is read from.
type platformState struct {
	root string
}

// newPlatformState returns the state an attributor starts with, pointing at
// the usual procfs mount.
func newPlatformState() platformState {
	return platformState{root: "/proc"}
}
