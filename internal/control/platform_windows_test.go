// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package control

import (
	"os"
	"path/filepath"
	"testing"
)

func TestShortPath(t *testing.T) {
	dir := t.TempDir()
	short := shortPath(dir)
	if short == "" {
		t.Fatal("a directory that exists has no path")
	}
	a, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(short)
	if err != nil || !os.SameFile(a, b) {
		t.Fatalf("%q does not name %q: %v", short, dir, err)
	}
	if got := shortPath(filepath.Join(dir, "missing")); got != "" {
		t.Fatalf("a path that does not exist was shortened to %q", got)
	}
}

func TestGrantGroup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "socket")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := grantGroup(path, "no-such-group-pqc-netgate-test"); err == nil {
		t.Fatal("access was granted to a group that does not exist")
	}
	// Everyone is a name Windows resolves on an English installation.
	if err := grantGroup(path, "Everyone"); err != nil {
		t.Skip(err)
	}
}

// The users group has the same identifier on every installation, which is why
// the packaged policy names it that way.
func TestGrantGroupBySecurityIdentifier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "socket")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := grantGroup(path, "S-1-5-32-545"); err != nil {
		t.Fatal(err)
	}
	if err := grantGroup(path, "S-1-5-32-not-an-identifier"); err == nil {
		t.Fatal("access was granted to an identifier that is not one")
	}
}
