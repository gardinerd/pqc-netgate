// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Package filepriv keeps a file private to the account that owns it.
//
// The product keeps a few files that must not be read by anybody else: the
// signing key that signs a rule set, and the event log that says what the
// daemon saw. Each platform says who may read a file in its own way, and
// this package gives the product one way to ask.
//
// The question is asked of an existing file. The file may have been written
// by another program, or by an earlier version of this one, so the answer
// comes from the file system rather than from what the caller believes.
package filepriv

import "os"

// private reports whether the file at the given path may be read by anybody
// but its owner.
//
// The two platforms answer this differently and neither of them can be
// reached from the other, so the answer is given by a file that carries the
// name of the platform.
func private(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return privateInfo(path, info)
}

// IsPrivate reports whether the file at the given path may be read by
// anybody but its owner.
//
// A file that does not exist is not private, because there is nothing to
// read. The error says which file the question was about.
func IsPrivate(path string) (bool, error) {
	return private(path)
}
