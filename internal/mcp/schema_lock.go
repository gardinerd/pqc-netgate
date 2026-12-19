// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The names of the committed lock files.
const (
	// SchemaLockFile holds the SHA-256 of the tool table.
	SchemaLockFile = ".mcp-schema-lock"
	// SafetyAnnotationsLockFile holds the SHA-256 of the annotations alone.
	SafetyAnnotationsLockFile = ".mcp-safety-annotations-lock"
)

// WriteSchemaLock writes the lock file for the whole surface the server
// shows a client.
func WriteSchemaLock(path string, surface Surface) error {
	return writeDigest(path, SchemaLockDigest(surface))
}

// WriteSafetyAnnotationsLock writes the lock file for the annotations.
func WriteSafetyAnnotationsLock(path string, tools []*Tool) error {
	return writeDigest(path, SafetyAnnotationsLockDigest(tools))
}

// writeDigest writes one lowercase hexadecimal digest to a file.
func writeDigest(path, digest string) error {
	if path == "" {
		return fmt.Errorf("no path was given for the lock file")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- the lock is a public file in the source tree
		return err
	}
	return os.WriteFile(path, []byte(digest+"\n"), 0o644) // #nosec G306 -- the lock is a public file in the source tree
}

// readDigest reads one lock file and returns the digest it holds.
func readDigest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// envLockDirectory names the directory the lock files are in, for an
// installation where the binary and its locks are not beside each other.
const envLockDirectory = "PQC_MCP_LOCK_DIR"

// LockPaths returns the paths of the two lock files in a directory.
func LockPaths(dir string) (schema string, annotations string) {
	return filepath.Join(dir, SchemaLockFile), filepath.Join(dir, SafetyAnnotationsLockFile)
}

// VerifyLocks checks the committed lock files against the tool table. A
// missing lock file or a stale one is an error, unless the server was told
// that it may start without them.
func VerifyLocks(dir string, surface Surface, cfg Config) error {
	schemaPath, annotationsPath := LockPaths(dir)
	checks := []struct {
		path   string
		digest string
		label  string
	}{
		{schemaPath, SchemaLockDigest(surface), "the tool table, the prompt table and the resource table"},
		{annotationsPath, SafetyAnnotationsLockDigest(surface.Tools), "the safety annotations"},
	}
	for _, check := range checks {
		committed, err := readDigest(check.path)
		if err != nil {
			if os.IsNotExist(err) {
				if cfg.AllowMissingLocks {
					continue
				}
				return fmt.Errorf("the lock file %s is missing", check.path)
			}
			return fmt.Errorf("cannot read the lock file %s: %w", check.path, err)
		}
		if committed == check.digest {
			continue
		}
		if !cfg.StrictSchemaHash {
			Log(map[string]any{
				"event":  "schema_lock_mismatch",
				"path":   check.path,
				"expect": check.digest,
				"found":  committed,
			})
			continue
		}
		return fmt.Errorf("the lock file %s does not match %s: it holds %s and the server computes %s",
			check.path, check.label, committed, check.digest)
	}
	return nil
}

// FindLockDirectory returns the directory the committed lock files live in.
//
// The search starts beside the executable, because that is where an
// installed server keeps the files that describe it. The working directory
// is only reached when nothing nearer the executable holds a pair of lock
// files, so a file left in the directory a client happens to start the
// server in cannot decide which lock the server checks itself against. An
// operator who wants a particular directory names it in PQC_MCP_LOCK_DIR,
// and that directory is used whatever else is there.
func FindLockDirectory() string {
	candidates := make([]string, 0, 6)
	if configured := strings.TrimSpace(os.Getenv(envLockDirectory)); configured != "" {
		candidates = append(candidates, configured)
	}
	if executable, err := os.Executable(); err == nil {
		directory := filepath.Dir(executable)
		candidates = append(candidates, directory, filepath.Dir(directory))
	}
	candidates = append(candidates,
		filepath.Join("/usr", "share", "pqc-netgate"),
		filepath.Join("/usr", "local", "share", "pqc-netgate"),
	)
	working, err := os.Getwd()
	if err == nil {
		candidates = append(candidates, working)
	}
	found := findLockDirectory(candidates)
	if found != "" {
		return found
	}
	if working != "" {
		return working
	}
	return "."
}

// findLockDirectory picks the first candidate that holds a pair of lock
// files, or the first that holds one of them, so that the operator is told
// which file is missing rather than being told about an empty directory.
func findLockDirectory(candidates []string) string {
	for _, candidate := range candidates {
		if hasLockFiles(candidate) {
			return candidate
		}
	}
	for _, candidate := range candidates {
		if hasAnyLockFile(candidate) {
			return candidate
		}
	}
	return ""
}

// hasLockFiles says whether a directory holds both of the committed lock
// files. A directory that holds only one of them is not a lock directory:
// the other file would then be reported missing, and a stale file could
// stop the server from starting.
func hasLockFiles(directory string) bool {
	schema, annotations := LockPaths(directory)
	for _, path := range []string{schema, annotations} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// hasAnyLockFile says whether a directory holds one of the lock files.
func hasAnyLockFile(directory string) bool {
	schema, annotations := LockPaths(directory)
	for _, path := range []string{schema, annotations} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}
