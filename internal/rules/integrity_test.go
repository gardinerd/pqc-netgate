// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

func canonicalFor(t *testing.T, source string) []byte {
	t.Helper()
	set, err := Compile([]byte(source), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("%v\n%s", err, source)
	}
	out, err := Canonical(set)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Everything a rule says or does is under its signature, the text it shows
// an operator included.
func TestTheSignedFormCoversEveryFieldOfARule(t *testing.T) {
	base := `
[[rules]]
id = 200100
phase = "client_hello"
description = "what it is for"
severity = "medium"
tags = ["ONE"]
score = 5

[rules.action]
action = "log"
message = "what it says"

[rules.match]
sni = { ends_with = ".internal" }
`
	edits := map[string][2]string{
		"id":          {"200100", "200101"},
		"phase":       {"client_hello", "server_hello"},
		"description": {"what it is for", "nothing to see here"},
		"severity":    {"medium", "low"},
		"tags":        {"ONE", "TWO"},
		"score":       {"score = 5", "score = 6"},
		"action":      {`action = "log"`, `action = "audit"`},
		"message":     {"what it says", "all is well"},
		"operand":     {".internal", ".example"},
	}
	for field, edit := range edits {
		changed := strings.Replace(base, edit[0], edit[1], 1)
		if bytes.Equal(canonicalFor(t, base), canonicalFor(t, changed)) {
			t.Errorf("changing the %s does not change what is signed", field)
		}
	}
}

// A value must not be able to pass itself off as the lines that follow it.
func TestAValueCannotForgeTheSignedFormOfAnotherRule(t *testing.T) {
	rule := func(id, tags string) string {
		return `
[[rules]]
id = ` + id + `
phase = "client_hello"
description = "d"
severity = "medium"
tags = ` + tags + `
score = 5

[rules.match]
sni = { equals = "a" }
`
	}
	if bytes.Equal(canonicalFor(t, rule("200100", `["A,B"]`)), canonicalFor(t, rule("200100", `["A", "B"]`))) {
		t.Error("one tag containing a comma is signed the same as two tags")
	}

	two := rule("200100", `["A"]`) + rule("200200", `["B"]`)
	signed := string(canonicalFor(t, two))
	// Take everything between the first tag and the last, and hide it inside
	// a single rule's tag.
	found := regexp.MustCompile(`(?s)  tag A\n(.*)  tag B\n`).FindStringSubmatch(signed)
	if found == nil {
		t.Fatalf("the signed form is not laid out as this test expects:\n%s", signed)
	}
	forged := `
[[rules]]
id = 200100
phase = "client_hello"
description = "d"
severity = "medium"
tags = [` + tomlString("A\n"+found[1]+"  tag B") + `]
score = 5

[rules.match]
sni = { equals = "a" }
`
	if bytes.Equal([]byte(signed), canonicalFor(t, forged)) {
		t.Error("one rule with a crafted tag has the same signed form as two rules")
	}
}

func tomlString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func TestARuleOnSignatureAlgorithmsIsRefused(t *testing.T) {
	_, err := Compile([]byte(strings.Replace(signable, `sni = { ends_with = ".internal" }`,
		`signature_algorithms = { contains = "ed25519" }`, 1)), "test", ScopeOperator)
	if err == nil || !strings.Contains(err.Error(), "not recorded") {
		t.Fatalf("err = %v, want the rule to be refused because the value is not recorded", err)
	}
}

// The examples in the rules guide are what an operator will paste.
func TestTheExamplesInTheGuideLoad(t *testing.T) {
	data, err := os.ReadFile("../../docs/rules.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```toml\r?\n(.*?)```").FindAllStringSubmatch(string(data), -1)
	seen := 0
	for _, b := range blocks {
		text := b[1]
		switch {
		case strings.Contains(text, "[[exclusions]]"):
			seen++
			if _, err := CompileExclusions([]byte(text), "docs/rules.md"); err != nil {
				t.Errorf("the exclusions example does not load: %v", err)
			}
		case strings.Contains(text, "[[keys]]"):
			seen++
			key, err := ProductKey()
			if err != nil {
				t.Fatal(err)
			}
			text = strings.Replace(text, "BASE64_OF_THE_PUBLIC_KEY", ProductSigningPublicKey, 1)
			ring, err := LoadTrustedKeys([]byte(text), "docs/rules.md")
			if err != nil {
				t.Errorf("the trusted keys example does not load: %v", err)
			} else if k := ring.Keys(); len(k) != 1 || !k[0].PublicKey.Equal(key.PublicKey) {
				t.Errorf("the trusted keys example loaded as %+v", k)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("found %d examples, want the exclusions file and the trusted keys file", seen)
	}
}
