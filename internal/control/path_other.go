// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package control

// shortPath returns the path unchanged.
//
// The short name a system keeps for a path is a Windows thing. The paths the
// product uses on the other platforms are short enough without it, and a
// path that is not short enough is refused rather than moved.
func shortPath(path string) string {
	return path
}
