// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/urfave/cli/v2"
)

func TestLoadingTheDaemonsRules(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	shipped := shippedRulesDir(t)
	base, err := loadRuleDirectory(shipped)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := rules.HashHex(base)
	if err != nil {
		t.Fatal(err)
	}
	ownRule := `
[[rules]]
id = 200100
phase = "client_hello"
description = "a rule of the operator's"
severity = "medium"
score = 5

[rules.match]
sni = { ends_with = ".internal" }
`
	exclusion := func(review string) string {
		return "[[exclusions]]\nid = 100100\nreason = \"noisy\"\nowner = \"ops\"\nreview_by = \"" + review + "\"\n"
	}
	missing := filepath.Join(dir, "absent")
	broken := write("broken.toml", "][")
	brokenDir := filepath.Join(dir, "broken-rules")
	if err := os.Mkdir(brokenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join("broken-rules", "100.toml"), "][")

	n := len(base.Rules)
	cases := []struct {
		name            string
		flags           map[string]string
		rules, excluded int
		refused         bool
	}{
		{name: "the shipped rules", rules: n},
		{name: "no rules directory", flags: map[string]string{"rules": missing}, rules: -1},
		{name: "a rules directory that does not compile", flags: map[string]string{"rules": brokenDir}, refused: true},
		{name: "a lock that matches", flags: map[string]string{"rules-lock": write("good.lock", digest+"\n")}, rules: n},
		{name: "a lock that does not", flags: map[string]string{"rules-lock": write("bad.lock", strings.Repeat("0", 64))}, refused: true},
		{name: "no lock file", flags: map[string]string{"rules-lock": missing}, rules: n},
		{name: "an overlay", flags: map[string]string{"rules-overlay": write("own.toml", ownRule)}, rules: n + 1},
		{name: "an overlay that is missing", flags: map[string]string{"rules-overlay": missing}, refused: true},
		{name: "an overlay that does not compile", flags: map[string]string{"rules-overlay": broken}, refused: true},
		{name: "an overlay using the product's identifiers", flags: map[string]string{"rules-overlay": write("theirs.toml", strings.Replace(ownRule, "200100", "100100", 1))}, refused: true},
		{name: "an exclusion", flags: map[string]string{"rules-exclusions": write("off.toml", exclusion("2999-01-01T00:00:00Z"))}, rules: n, excluded: 1},
		{name: "an exclusion past its review date", flags: map[string]string{"rules-exclusions": write("stale.toml", exclusion("2000-01-01T00:00:00Z"))}, rules: n},
		{name: "exclusions that are missing", flags: map[string]string{"rules-exclusions": missing}, refused: true},
		{name: "exclusions that do not compile", flags: map[string]string{"rules-exclusions": broken}, refused: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := map[string]string{"rules": shipped, "rules-lock": "", "rules-overlay": "", "rules-exclusions": ""}
			for k, v := range tc.flags {
				values[k] = v
			}
			flags := flag.NewFlagSet("test", flag.ContinueOnError)
			for k, v := range values {
				flags.String(k, v, "")
			}
			set, _, err := loadDaemonRules(cli.NewContext(nil, flags, nil))
			switch {
			case tc.refused:
				if err == nil {
					t.Fatal("the rules were loaded")
				}
			case err != nil:
				t.Fatal(err)
			case tc.rules == -1:
				if set != nil {
					t.Fatalf("got %d rules from a directory that does not exist", len(set.Rules))
				}
			case len(set.Rules) != tc.rules || len(set.Exclusions) != tc.excluded:
				t.Fatalf("%d rules and %d exclusions, want %d and %d", len(set.Rules), len(set.Exclusions), tc.rules, tc.excluded)
			}
		})
	}
}

func TestTheDaemonChecksTheSignatureOfTheOperatorsRules(t *testing.T) {
	const source = `
[[rules]]
id = 200100
phase = "client_hello"
description = "traffic to internal names"
severity = "high"
score = 90

[rules.match]
sni = { ends_with = ".internal" }
`
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := func(name, expires string) string {
		return "[[keys]]\nname = \"" + name + "\"\npublic_key = \"" + base64.StdEncoding.EncodeToString(public) + "\"\nexpires = \"" + expires + "\"\n"
	}
	sign := func(key ed25519.PrivateKey) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			if err := rules.SignFile(path, "site", key); err != nil {
				t.Fatal(err)
			}
		}
	}
	edit := func(old, new string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			sign(private)(t, path)
			if err := os.WriteFile(path, []byte(strings.Replace(source, old, new, 1)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := []struct {
		name    string
		prepare func(t *testing.T, path string)
		keys    string
		refused string
		status  string
	}{
		{name: "signed by a trusted key", prepare: sign(private), keys: keys("site", "2999-01-01"), status: "signed by site"},
		{name: "not signed", keys: keys("site", "2999-01-01"), status: "not signed"},
		{name: "not signed, and no keys file", status: "not signed"},
		{name: "score edited after signing", prepare: edit("score = 90", "score = 1"), keys: keys("site", "2999-01-01"), refused: "does not match"},
		{name: "text edited after signing", prepare: edit("traffic to internal names", "nothing to see"), keys: keys("site", "2999-01-01"), refused: "does not match"},
		{name: "signed with another key of the same name", prepare: sign(stranger), keys: keys("site", "2999-01-01"), refused: "does not match"},
		{name: "signed by a key that is not trusted", prepare: sign(private), keys: keys("someone-else", "2999-01-01"), refused: "not a trusted key"},
		{name: "signed, but there is no keys file", prepare: sign(private), refused: "not a trusted key"},
		{name: "signed by an expired key", prepare: sign(private), keys: keys("site", "2000-01-01"), refused: "expired"},
		{name: "a keys file that cannot be read", prepare: sign(private), keys: "][", refused: "trusted-keys.toml"},
		{name: "a signature file that cannot be read", prepare: func(t *testing.T, path string) {
			if err := os.WriteFile(path+".sig", []byte("]["), 0o644); err != nil {
				t.Fatal(err)
			}
		}, keys: keys("site", "2999-01-01"), refused: ".sig"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "site.toml")
			if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.prepare != nil {
				tc.prepare(t, path)
			}
			keysPath := filepath.Join(dir, "trusted-keys.toml")
			if tc.keys != "" {
				if err := os.WriteFile(keysPath, []byte(tc.keys), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			flags := flag.NewFlagSet("test", flag.ContinueOnError)
			flags.String("rules", shippedRulesDir(t), "")
			flags.String("rules-lock", "", "")
			flags.String("rules-overlay", path, "")
			flags.String("rules-exclusions", "", "")
			flags.String("rules-trusted-keys", keysPath, "")
			set, status, err := loadDaemonRules(cli.NewContext(nil, flags, nil))
			if tc.refused != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refused) {
					t.Fatalf("err = %v, want the rules refused with %q", err, tc.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if set.Rule(200100) == nil || !strings.Contains(status, tc.status) || !strings.Contains(status, path) {
				t.Fatalf("status %q, want it to name the file and say %q", status, tc.status)
			}
		})
	}
}
