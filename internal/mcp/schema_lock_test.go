// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"os"
	"strings"
	"testing"
)

// TestSchemaLockDigestIsStable checks that the digest of the tool table does
// not move on its own.
func TestSchemaLockDigestIsStable(t *testing.T) {
	s := testServer()
	first := SchemaLockDigest(s.Surface())
	second := SchemaLockDigest(s.Surface())
	if first != second {
		t.Errorf("the digest moved: %s and %s", first, second)
	}
	if len(first) != 64 {
		t.Errorf("the digest is %d characters long, want 64", len(first))
	}
	if strings.ToLower(first) != first {
		t.Errorf("the digest %s is not lowercase", first)
	}
	if strings.Trim(first, "0123456789abcdef") != "" {
		t.Errorf("the digest %s is not hexadecimal", first)
	}
}

// TestSchemaLockDigestMovesWithTheTable checks that a change to the tool
// table changes the digest.
func TestSchemaLockDigestMovesWithTheTable(t *testing.T) {
	s := testServer()
	before := SchemaLockDigest(s.Surface())
	s.Tools()[0].Description = "a different description"
	after := SchemaLockDigest(s.Surface())
	if before == after {
		t.Error("the digest did not move when the table changed")
	}
}

// TestSafetyAnnotationsDigestIgnoresTheDescriptions checks that the digest
// of the annotations alone does not move when a description changes.
func TestSafetyAnnotationsDigestIgnoresTheDescriptions(t *testing.T) {
	s := testServer()
	before := SafetyAnnotationsLockDigest(s.Tools())
	s.Tools()[0].Description = "a different description"
	after := SafetyAnnotationsLockDigest(s.Tools())
	if before != after {
		t.Error("the digest moved when only a description changed")
	}
}

// TestSafetyAnnotationsDigestMovesWithTheFlags checks that a change to a
// destructive flag changes the digest of the annotations.
func TestSafetyAnnotationsDigestMovesWithTheFlags(t *testing.T) {
	s := testServer()
	before := SafetyAnnotationsLockDigest(s.Tools())
	s.Tools()[0].Annotations.DestructiveHint = true
	after := SafetyAnnotationsLockDigest(s.Tools())
	if before == after {
		t.Error("the digest did not move when a destructive flag changed")
	}
}

// TestWriteAndVerifyLocks checks that the lock files are written and that the
// server accepts them.
func TestWriteAndVerifyLocks(t *testing.T) {
	directory := t.TempDir()
	s := testServer()
	schemaPath, annotationsPath := LockPaths(directory)
	if err := WriteSchemaLock(schemaPath, s.Surface()); err != nil {
		t.Fatalf("cannot write the schema lock: %v", err)
	}
	if err := WriteSafetyAnnotationsLock(annotationsPath, s.Tools()); err != nil {
		t.Fatalf("cannot write the annotations lock: %v", err)
	}
	if err := VerifyLocks(directory, s.Surface(), s.cfg); err != nil {
		t.Fatalf("the locks were refused: %v", err)
	}
	for _, path := range []string{schemaPath, annotationsPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("cannot read %s: %v", path, err)
		}
		digest := strings.TrimSpace(string(data))
		if len(digest) != 64 {
			t.Errorf("%s holds %q, want a hexadecimal SHA-256", path, digest)
		}
	}
}

// TestVerifyLocksRefusesAStaleLock checks that a lock that does not match
// the tool table stops the server.
func TestVerifyLocksRefusesAStaleLock(t *testing.T) {
	directory := t.TempDir()
	s := testServer()
	schemaPath, annotationsPath := LockPaths(directory)
	if err := WriteSchemaLock(schemaPath, s.Surface()); err != nil {
		t.Fatalf("cannot write the schema lock: %v", err)
	}
	if err := WriteSafetyAnnotationsLock(annotationsPath, s.Tools()); err != nil {
		t.Fatalf("cannot write the annotations lock: %v", err)
	}
	if err := os.WriteFile(schemaPath, []byte(strings.Repeat("0", 64)+"\n"), 0o644); err != nil {
		t.Fatalf("cannot write the schema lock: %v", err)
	}
	err := VerifyLocks(directory, s.Surface(), s.cfg)
	if err == nil {
		t.Fatal("a stale lock should have been refused")
	}
	if !strings.Contains(err.Error(), schemaPath) {
		t.Errorf("error: got %q, want it to name the lock file", err.Error())
	}
}

// TestVerifyLocksAcceptsAStaleLockWhenTheCheckIsNotStrict checks that the
// switch turns a stale lock into a warning.
func TestVerifyLocksAcceptsAStaleLockWhenTheCheckIsNotStrict(t *testing.T) {
	directory := t.TempDir()
	s := testServer()
	s.cfg.StrictSchemaHash = false
	schemaPath, annotationsPath := LockPaths(directory)
	if err := WriteSchemaLock(schemaPath, s.Surface()); err != nil {
		t.Fatalf("cannot write the schema lock: %v", err)
	}
	if err := WriteSafetyAnnotationsLock(annotationsPath, s.Tools()); err != nil {
		t.Fatalf("cannot write the annotations lock: %v", err)
	}
	if err := os.WriteFile(schemaPath, []byte(strings.Repeat("0", 64)+"\n"), 0o644); err != nil {
		t.Fatalf("cannot write the schema lock: %v", err)
	}
	if err := VerifyLocks(directory, s.Surface(), s.cfg); err != nil {
		t.Fatalf("a stale lock should have been a warning: %v", err)
	}
}

// TestVerifyLocksRefusesAMissingLock checks that a missing lock file stops
// the server.
func TestVerifyLocksRefusesAMissingLock(t *testing.T) {
	directory := t.TempDir()
	s := testServer()
	err := VerifyLocks(directory, s.Surface(), s.cfg)
	if err == nil {
		t.Fatal("a missing lock should have been refused")
	}
	if !strings.Contains(err.Error(), SchemaLockFile) {
		t.Errorf("error: got %q, want it to name the lock file", err.Error())
	}
}

// TestVerifyLocksAcceptsAMissingLockWhenItIsAllowed checks that the switch
// lets the server start without the lock files.
func TestVerifyLocksAcceptsAMissingLockWhenItIsAllowed(t *testing.T) {
	directory := t.TempDir()
	s := testServer()
	s.cfg.AllowMissingLocks = true
	if err := VerifyLocks(directory, s.Surface(), s.cfg); err != nil {
		t.Fatalf("the locks should have been allowed to be missing: %v", err)
	}
}

// TestFindLockDirectory checks that the directory holding the lock files is
// found.
func TestFindLockDirectory(t *testing.T) {
	directory := t.TempDir()
	schemaPath, _ := LockPaths(directory)
	if err := WriteSchemaLock(schemaPath, testServer().Surface()); err != nil {
		t.Fatalf("cannot write the schema lock: %v", err)
	}
	t.Chdir(directory)
	found := FindLockDirectory()
	if found != directory {
		t.Errorf("found %q, want %q", found, directory)
	}
}
