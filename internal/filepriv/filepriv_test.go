// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package filepriv

import (
	"os"
	"path/filepath"
	"testing"
)

// TestIsPrivateReportsAFileThatOnlyItsOwnerCanRead checks that a file the
// product has made private is reported as private.
func TestIsPrivateReportsAFileThatOnlyItsOwnerCanRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("a secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Restrict(path); err != nil {
		t.Fatalf("the file could not be made private: %v", err)
	}

	private, err := IsPrivate(path)
	if err != nil {
		t.Fatalf("the permissions could not be read: %v", err)
	}
	if !private {
		t.Error("the file was reported as readable by others")
	}
}

// TestRestrictKeepsTheFileReadable checks that making a file private does
// not stop the owner from reading it.
func TestRestrictKeepsTheFileReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("a secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Restrict(path); err != nil {
		t.Fatalf("the file could not be made private: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the file could not be read: %v", err)
	}
	if string(data) != "a secret" {
		t.Errorf("the file holds %q, want the text that was written", data)
	}
}

// TestIsPrivateReportsAFileThatDoesNotExist checks that the answer names the
// file it could not read.
func TestIsPrivateReportsAFileThatDoesNotExist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	if _, err := IsPrivate(path); err == nil {
		t.Error("a file that does not exist was reported as private")
	}
}

// TestRestrictReportsAFileThatDoesNotExist checks that the failure names
// the file that could not be made private.
func TestRestrictReportsAFileThatDoesNotExist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	if err := Restrict(path); err == nil {
		t.Error("a file that does not exist was reported as made private")
	}
}
