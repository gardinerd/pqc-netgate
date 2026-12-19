// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"path/filepath"
	"testing"
)

func TestReadPathIsBesideTheControlSocket(t *testing.T) {
	dir := t.TempDir()
	if got, want := ReadPath(filepath.Join(dir, "control.sock")), filepath.Join(dir, ReadSocketName); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
