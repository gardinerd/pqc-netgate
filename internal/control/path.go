// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"path/filepath"
)

// maxSocketPathLength is the longest socket path the platform accepts.
//
// A Unix domain socket path is a fixed length field in the address the
// kernel builds. A path longer than this is refused by the system with an
// error that says nothing about the length.
const maxSocketPathLength = 100

// EffectivePath returns the path a socket at the given path is really at.
//
// The path an operator names is usually short enough. When it is not, the
// directory that holds the socket is shortened to the name the file system
// keeps for it, which drops the long names that made the path too long.
//
// The daemon and the command line both call this with the same path, so
// they arrive at the same socket. A path that stays too long after the
// shortening is refused rather than moved somewhere the operator did not
// ask for.
func EffectivePath(path string) string {
	if len(path) <= maxSocketPathLength {
		return path
	}
	dir := filepath.Dir(path)
	name := filepath.Base(path)
	short := shortPath(dir)
	if short == "" {
		return path
	}
	return filepath.Join(short, name)
}
