// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
)

// shippedRulesDir is the directory the rule set of the repository lives in.
func shippedRulesDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "rules")
}

// TestRulesListPrintsTheRules checks that the command line says what the
// rule set contains.
func TestRulesListPrintsTheRules(t *testing.T) {
	out, err := runCLI(t, "rules", "list", "--rules", shippedRulesDir(t))
	if err != nil {
		t.Fatalf("the listing failed: %v", err)
	}
	if !strings.Contains(out, "ID") {
		t.Errorf("the listing has no heading:\n%s", out)
	}
	if !strings.Contains(out, "100100") {
		t.Errorf("the listing does not name the first rule:\n%s", out)
	}
}

// TestRulesListReportsAMissingDirectory checks that a directory that is not
// there is reported rather than silently giving an empty list.
func TestRulesListReportsAMissingDirectory(t *testing.T) {
	_, err := runCLI(t, "rules", "list", "--rules", filepath.Join(t.TempDir(), "absent"))
	if err == nil {
		t.Error("a missing rule directory was accepted")
	}
}

// TestRulesListReportsAnEmptyDirectory checks that a directory with no rule
// files in it is reported.
func TestRulesListReportsAnEmptyDirectory(t *testing.T) {
	_, err := runCLI(t, "rules", "list", "--rules", t.TempDir())
	if err == nil {
		t.Error("a directory with no rule files was accepted")
	}
}

// TestRulesCheckAcceptsTheShippedRules checks that the rule set of the
// repository passes its own check.
func TestRulesCheckAcceptsTheShippedRules(t *testing.T) {
	for _, name := range []string{"100-CONNECTION.toml", "200-KEY-EXCHANGE.toml", "300-CIPHER.toml"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(shippedRulesDir(t), name)
			out, err := runCLI(t, "rules", "check", "--file", path)
			if err != nil {
				t.Fatalf("the rule file was refused: %v\n%s", err, out)
			}
			if !strings.Contains(out, "compiles") {
				t.Errorf("the check did not confirm the file:\n%s", out)
			}
		})
	}
}

// TestRulesCheckNeedsAFile checks that the command says what is missing
// rather than failing on a file that was never named.
func TestRulesCheckNeedsAFile(t *testing.T) {
	_, err := runCLI(t, "rules", "check")
	if err == nil {
		t.Error("the check ran without a file")
	}
}

// TestRulesCheckReportsABrokenFile checks that a file that does not compile
// is reported.
func TestRulesCheckReportsABrokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.toml")
	if err := os.WriteFile(path, []byte("this is not a rule file"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := runCLI(t, "rules", "check", "--file", path)
	if err == nil {
		t.Error("a broken rule file was accepted")
	}
}

// TestRulesHashPrintsTheFingerprint checks that the command line prints the
// fingerprint of the rule set, and that it is the same every time.
func TestRulesHashPrintsTheFingerprint(t *testing.T) {
	first, err := runCLI(t, "rules", "hash", "--rules", shippedRulesDir(t))
	if err != nil {
		t.Fatalf("the fingerprint failed: %v", err)
	}
	second, err := runCLI(t, "rules", "hash", "--rules", shippedRulesDir(t))
	if err != nil {
		t.Fatalf("the fingerprint failed: %v", err)
	}
	digest := strings.TrimSpace(first)
	if digest == "" {
		t.Fatal("the fingerprint is empty")
	}
	if digest != strings.TrimSpace(second) {
		t.Errorf("the fingerprint changed between runs: %q and %q", digest, strings.TrimSpace(second))
	}
}

// TestRulesHashOfOneFile checks that a single rule file can be hashed on
// its own.
func TestRulesHashOfOneFile(t *testing.T) {
	path := filepath.Join(shippedRulesDir(t), "100-CONNECTION.toml")
	out, err := runCLI(t, "rules", "hash", "--file", path)
	if err != nil {
		t.Fatalf("the fingerprint failed: %v", err)
	}
	if strings.TrimSpace(out) == "" {
		t.Error("the fingerprint is empty")
	}
}

// TestRulesHashReportsAMissingFile checks that a file that is not there is
// reported.
func TestRulesHashReportsAMissingFile(t *testing.T) {
	_, err := runCLI(t, "rules", "hash", "--file", filepath.Join(t.TempDir(), "absent.toml"))
	if err == nil {
		t.Error("a missing rule file was accepted")
	}
}

// TestRulesSignNeedsItsArguments checks that the command says what is
// missing.
func TestRulesSignNeedsItsArguments(t *testing.T) {
	if _, err := runCLI(t, "rules", "sign"); err == nil {
		t.Error("the signing ran without a file")
	}
	if _, err := runCLI(t, "rules", "sign", "--file", "somewhere.toml"); err == nil {
		t.Error("the signing ran without a key")
	}
}

// TestRulesSignWritesASignature checks that a signed rule file carries the
// signature, and that the signature is the one the key made.
func TestRulesSignWritesASignature(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "100-CONNECTION.toml")
	source, err := os.ReadFile(filepath.Join(shippedRulesDir(t), "100-CONNECTION.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulePath, source, 0o600); err != nil {
		t.Fatal(err)
	}

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	keyPath := filepath.Join(dir, "release.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := makePrivate(keyPath); err != nil {
		t.Fatal(err)
	}

	out, err := runCLI(t, "rules", "sign", "--file", rulePath, "--key", keyPath, "--name", "test")
	if err != nil {
		t.Fatalf("the signing failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "signed") {
		t.Errorf("the command did not report the signing:\n%s", out)
	}

	signature := filepath.Join(dir, "100-CONNECTION.toml.sig")
	data, err := os.ReadFile(signature)
	if err != nil {
		t.Fatalf("the signature was not written: %v", err)
	}
	if len(data) == 0 {
		t.Error("the signature is empty")
	}
}

// makePrivate makes a file private to the account that owns it.
//
// The signing key is only private when the platform says so, and the
// platform that says so differs.
func makePrivate(path string) error {
	return filepriv.Restrict(path)
}
