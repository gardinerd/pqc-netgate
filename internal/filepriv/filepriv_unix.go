// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package filepriv

import "os"

// privateInfo reports whether the file is private to its owner.
//
// On this platform a file carries a mode that says who may read it, and the
// bits that say anybody else may are the low nine.
func privateInfo(path string, info os.FileInfo) (bool, error) {
	return info.Mode().Perm()&0o077 == 0, nil
}

// Restrict makes the file private to its owner.
//
// The mode is set on the file itself, so that the protection survives the
// file being moved and does not depend on the directory it happens to sit
// in.
func Restrict(path string) error {
	return os.Chmod(path, 0o600)
}
