// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const signable = `
[[rules]]
id = 200100
phase = "client_hello"
description = "a rule to sign"
severity = "medium"
score = 5

[rules.match]
sni = { ends_with = ".internal" }
`

func signedSource(t *testing.T) (path string, ring *KeyRing) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path = filepath.Join(dir, "site.toml")
	if err := os.WriteFile(path, []byte(signable), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SignFile(path, "site", private); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, "keys")
	text := "[[keys]]\nname = \"site\"\npublic_key = \"" + base64.StdEncoding.EncodeToString(public) +
		"\"\nexpires = \"2030-01-01T00:00:00Z\"\n"
	if err := os.WriteFile(keys, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	ring, err = LoadTrustedKeysFile(keys)
	if err != nil {
		t.Fatal(err)
	}
	return path, ring
}

func canonicalOf(t *testing.T, path string) []byte {
	t.Helper()
	set, err := CompileFile(path, ScopeAuto)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Canonical(set)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestASignedFileVerifies(t *testing.T) {
	path, ring := signedSource(t)
	name, signed, err := VerifySource(path, canonicalOf(t, path), ring, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || !signed || name != "site" {
		t.Fatalf("name=%q signed=%v err=%v", name, signed, err)
	}
}

func TestEditingASignedRuleIsNoticed(t *testing.T) {
	edits := map[string][2]string{
		"score":     {"score = 5", "score = 1"},
		"operand":   {".internal", ".example"},
		"negation":  {"ends_with", "not_ends_with"},
		"transform": {`".internal" }`, `".internal", transforms = ["lowercase"] }`},
		"phase":     {"client_hello", "server_hello"},
	}
	for what, edit := range edits {
		t.Run(what, func(t *testing.T) {
			path, ring := signedSource(t)
			changed := strings.Replace(signable, edit[0], edit[1], 1)
			if err := os.WriteFile(path, []byte(changed), 0o644); err != nil {
				t.Fatal(err)
			}
			_, _, err := VerifySource(path, canonicalOf(t, path), ring, time.Now())
			if err == nil || !strings.Contains(err.Error(), "does not match") {
				t.Fatalf("err = %v, want a signature mismatch", err)
			}
		})
	}
}

func TestASignatureThatCannotBeAccepted(t *testing.T) {
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name, file, want string
		ring             func(*KeyRing) *KeyRing
		now              time.Time
	}{
		{name: "no keys loaded", want: "no trusted keys", ring: func(*KeyRing) *KeyRing { return nil }, now: now},
		{name: "unknown key", want: "not a trusted key", ring: func(*KeyRing) *KeyRing { return NewKeyRing() }, now: now},
		{name: "expired key", want: "expired", now: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)},
		{name: "not toml", file: "][", want: "site.toml.sig", now: now},
		{name: "no key name", file: `signature = "` + b64(64) + `"`, want: "names no key", now: now},
		{name: "not base64", file: "name = \"site\"\nsignature = \"***\"", want: "not valid base64", now: now},
		{name: "wrong length", file: "name = \"site\"\nsignature = \"" + b64(3) + "\"", want: "3 bytes", now: now},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, ring := signedSource(t)
			if tc.ring != nil {
				ring = tc.ring(ring)
			}
			if tc.file != "" {
				if err := os.WriteFile(SignaturePath(path), []byte(tc.file), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, signed, err := VerifySource(path, canonicalOf(t, path), ring, tc.now)
			if !signed || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("signed=%v err=%v, want an error containing %q", signed, err, tc.want)
			}
		})
	}
}

func TestSigningThatCannotBeDone(t *testing.T) {
	dir := t.TempDir()
	_, private, _ := ed25519.GenerateKey(nil)
	if err := SignFile(filepath.Join(dir, "missing.toml"), "site", private); err == nil {
		t.Error("a file that does not exist was signed")
	}
	path, _ := signedSource(t)
	if err := SignFile(path, "site", private[:10]); err == nil {
		t.Error("a file was signed with a truncated key")
	}
	if err := WriteSignature(filepath.Join(dir, "no", "such", "dir.sig"), "site", nil); err == nil {
		t.Error("a signature was written into a directory that does not exist")
	}
	if err := Verify(nil, make([]byte, ed25519.SignatureSize), nil); err == nil {
		t.Error("a signature was checked against no key")
	}
	if _, err := LoadTrustedKeysFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("a keys file that does not exist was loaded")
	}
}

func TestLoadingASigningKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the cases are written in terms of Unix permission bits")
	}
	seed := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize))
	cases := []struct {
		name, contents, want string
		mode                 os.FileMode
	}{
		{"private", seed + "\n", "", 0o600},
		{"readable by others", seed, "readable by others", 0o644},
		{"not base64", "***", "not valid base64", 0o600},
		{"too short", "AAAA", "3 bytes", 0o600},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(path, []byte(tc.contents), tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			key, err := LoadPrivateKey(path)
			if tc.want == "" {
				if err != nil || len(key) != ed25519.PrivateKeySize {
					t.Fatalf("key of %d bytes, err=%v", len(key), err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want an error containing %q", err, tc.want)
			}
		})
	}
	if _, err := LoadPrivateKey(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a key file that does not exist was loaded")
	}
}

func TestRulesThatDoNotCompile(t *testing.T) {
	cases := map[string]string{
		`sni = { equals = 5 }`:                                 "needs a word",
		`sni = { matches = "[" }`:                              "not a valid glob",
		`sni = { matches_regex = "(" }`:                        "does not compile",
		`sni = { in_set = 5 }`:                                 "needs a list of words",
		`sni = { in_set = [5] }`:                               "needs a list of words",
		`sni = { at_least = 5 }`:                               "does not apply",
		`sni = { in_range = [1, 2] }`:                          "does not apply",
		`remote_port = { at_least = "high" }`:                  "needs a number",
		`remote_port = { in_range = [1] }`:                     "needs two numbers",
		`remote_port = { in_range = ["a", "b"] }`:              "needs two numbers",
		`remote_port = { in_range = 5 }`:                       "needs two numbers",
		`client_version = { at_most = 12 }`:                    "needs a version",
		`client_version = { in_range = ["TLS1.2"] }`:           "needs two versions",
		`client_version = { in_range = ["TLS1.2", "latest"] }`: "needs two versions",
		`remote_address = { address_in = 5 }`:                  "needs an address range",
		`remote_address = { address_in = "203.0.113.0/99" }`:   "is not valid",
		`server_group = { is_classical = "yes" }`:              "takes no operand",
		`sni = { is_classical = true }`:                        "does not apply",
		`sni = { is_weak = true }`:                             "does not apply",
		`sni = { sounds_like = "x" }`:                          "unknown operator",
		`sni = { negated = "yes", equals = "x" }`:              "must be true or false",
		`sni = { transforms = 5, equals = "x" }`:               "must be a list of names",
		`sni = { transforms = ["rot13"], equals = "x" }`:       "unknown transformation",
		`sni = { negated = true }`:                             "names no operator",
		`sni = "x"`:                                            "must be a table",
		`colour = { equals = "red" }`:                          "unknown variable",
	}
	for match, want := range cases {
		file := strings.Replace(signable, `sni = { ends_with = ".internal" }`, match, 1)
		_, err := Compile([]byte(file), "test", ScopeOperator)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want an error containing %q", match, err, want)
		}
	}
}

func TestWhichIdentifiersASourceMayUse(t *testing.T) {
	cases := []struct {
		id    int
		scope Scope
		ok    bool
	}{
		{ProductRuleMin, ScopeProduct, true},
		{EnforcementRuleMin, ScopeProduct, true},
		{OperatorRuleMin, ScopeProduct, false},
		{OperatorRuleMin, ScopeOperator, true},
		{ProductRuleMin, ScopeOperator, false},
		{1, ScopeOperator, false},
		{ProductRuleMin, ScopeAuto, true},
		{OperatorRuleMin, ScopeAuto, true},
		{EnforcementRuleMin, ScopeAuto, true},
		{1, ScopeAuto, false},
	}
	for _, tc := range cases {
		if err := checkIdentifier(tc.id, "test", tc.id, tc.scope); (err == nil) != tc.ok {
			t.Errorf("id %d in scope %v: err = %v, want accepted = %v", tc.id, tc.scope, err, tc.ok)
		}
	}
}
