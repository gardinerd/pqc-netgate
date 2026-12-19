// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package windows

import "testing"

func TestOpenLibraryNeedsTheDLLBesideTheProgram(t *testing.T) {
	// The test binary is built in a temporary directory, which has no
	// WinDivert.dll in it.
	if _, err := openLibrary(); err == nil {
		t.Fatal("a library that is not there was opened")
	}
}
