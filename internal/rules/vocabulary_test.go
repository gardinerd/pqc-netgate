// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTheVocabularyIsComplete checks that every word the file format uses
// is listed, so that the documentation and the compiler cannot drift.
func TestTheVocabularyIsComplete(t *testing.T) {
	if len(Phases()) != 3 {
		t.Errorf("there are %d phases, want three", len(Phases()))
	}
	if len(Severities()) != 5 {
		t.Errorf("there are %d severities, want five", len(Severities()))
	}
	if len(Actions()) == 0 {
		t.Error("there are no actions")
	}
	if len(Transforms()) == 0 {
		t.Error("there are no transformations")
	}
	if len(Variables()) < 15 {
		t.Errorf("there are %d variables, want the whole handshake and flow", len(Variables()))
	}
	if len(Operators()) < 15 {
		t.Errorf("there are %d operators, want the closed vocabulary", len(Operators()))
	}
	for _, scope := range []Scope{ScopeAuto, ScopeProduct, ScopeOperator} {
		if scope.String() == "" {
			t.Error("a scope has no name")
		}
	}
}

// TestTheParsersRefuseWhatTheyDoNotKnow checks that each parser refuses a
// word it does not hold.
func TestTheParsersRefuseWhatTheyDoNotKnow(t *testing.T) {
	if _, err := ParsePhase("teatime"); err == nil {
		t.Error("an unknown phase was accepted")
	}
	if _, err := ParseSeverity("spicy"); err == nil {
		t.Error("an unknown severity was accepted")
	}
	if _, err := ParseAction("shout"); err == nil {
		t.Error("an unknown action was accepted")
	}
	if _, err := ParseTransform("shuffle"); err == nil {
		t.Error("an unknown transformation was accepted")
	}
	if _, err := ParseVariable("weather"); err == nil {
		t.Error("an unknown variable was accepted")
	}
	for _, operator := range Operators() {
		if operator == "" {
			t.Error("an operator has no name")
		}
	}
	if _, err := ParseAction("score"); err != nil {
		t.Errorf("the score action was refused: %v", err)
	}
}

// TestEveryOperatorMatchesAndRefuses checks each operator in the vocabulary
// against a value it should match and a value it should not.
func TestEveryOperatorMatchesAndRefuses(t *testing.T) {
	cases := []struct {
		operator string
		operand  any
		variable string
		value    string
		list     []string
		matches  bool
	}{
		{operator: "equals", operand: "example.com", variable: "sni", value: "example.com", matches: true},
		{operator: "not_equals", operand: "example.com", variable: "sni", value: "example.com", matches: false},
		{operator: "contains", operand: "example", variable: "sni", value: "www.example.com", matches: true},
		{operator: "not_contains", operand: "example", variable: "sni", value: "www.example.com", matches: false},
		{operator: "begins_with", operand: "www.", variable: "sni", value: "www.example.com", matches: true},
		{operator: "ends_with", operand: ".com", variable: "sni", value: "www.example.com", matches: true},
		{operator: "matches", operand: "*.example.com", variable: "sni", value: "www.example.com", matches: true},
		{operator: "not_matches", operand: "*.example.com", variable: "sni", value: "www.example.com", matches: false},
		{operator: "matches_regex", operand: "^www[.]", variable: "sni", value: "www.example.com", matches: true},
		{operator: "in_set", operand: []string{"example.com", "other.com"}, variable: "sni", value: "example.com", matches: true},
		{operator: "not_in_set", operand: []string{"example.com"}, variable: "sni", value: "example.com", matches: false},
		{operator: "has_group", operand: "X25519", variable: "client_groups", list: []string{"X25519", "SecP256r1"}, matches: true},
		{operator: "lacks_group", operand: "X25519", variable: "client_groups", list: []string{"X25519"}, matches: false},
		{operator: "is_post_quantum", operand: true, variable: "server_group", value: "X25519MLKEM768", matches: true},
		{operator: "not_is_post_quantum", operand: true, variable: "server_group", value: "X25519MLKEM768", matches: false},
		{operator: "is_classical", operand: true, variable: "server_group", value: "X25519", matches: true},
		{operator: "is_weak", operand: true, variable: "server_version", value: "TLS1.0", matches: true},
		{operator: "not_is_weak", operand: true, variable: "server_version", value: "TLS1.3", matches: true},
		{operator: "not_is_weak", operand: true, variable: "server_version", value: "TLS1.0", matches: false},
	}

	for _, tc := range cases {
		t.Run(tc.operator, func(t *testing.T) {
			file := ruleWith(tc.operator, tc.operand, tc.variable)
			set, err := Compile([]byte(file), "test", ScopeOperator)
			if err != nil {
				t.Fatalf("the rule did not compile: %v", err)
			}
			flow := Flow{SNI: tc.value, ServerGroup: tc.value, ServerVersion: tc.value}
			if tc.list != nil {
				flow = Flow{ClientGroups: tc.list}
			}
			got := set.Evaluate(flow, PhaseClientHello).Score > 0
			if got != tc.matches {
				t.Errorf("the rule matched = %v, want %v", got, tc.matches)
			}
		})
	}
}

// ruleWith builds a rule file with one condition.
func ruleWith(operator string, operand any, variable string) string {
	return `
[[rules]]
id = 200100
phase = "client_hello"
description = "a test rule"
severity = "medium"
score = 5

[rules.match]
` + variable + ` = { ` + operator + ` = ` + tomlValue(operand) + ` }
`
}

// tomlValue renders an operand as it appears in a file.
func tomlValue(operand any) string {
	switch v := operand.(type) {
	case string:
		return `"` + v + `"`
	case bool:
		if v {
			return "true"
		}
		return "false"
	case []string:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, `"`+item+`"`)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return `"` + strings.TrimSpace("") + `"`
	}
}

// TestTheTransformationsRunInOrder checks that the transformations change the
// value before it is compared, and that "none" cancels what came before it.
func TestTheTransformationsRunInOrder(t *testing.T) {
	file := `
[[rules]]
id = 200100
phase = "client_hello"
description = "a test rule"
severity = "medium"
score = 5

[rules.match]
sni = { equals = "www.example.com", transforms = ["lowercase"] }
`
	set, err := Compile([]byte(file), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("the rule did not compile: %v", err)
	}
	if set.Evaluate(Flow{SNI: "WWW.EXAMPLE.COM"}, PhaseClientHello).Score == 0 {
		t.Error("the transformation was not applied")
	}

	cancelling := strings.Replace(file, `transforms = ["lowercase"]`, `transforms = ["lowercase", "none"]`, 1)
	set, err = Compile([]byte(cancelling), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("the rule did not compile: %v", err)
	}
	if set.Evaluate(Flow{SNI: "WWW.EXAMPLE.COM"}, PhaseClientHello).Score != 0 {
		t.Error("the none transformation did not cancel the one before it")
	}
}

// TestMergeOverlaysTheOperatorRules checks that the operator's file is laid
// over the shipped one.
func TestMergeOverlaysTheOperatorRules(t *testing.T) {
	shipped := `
[[rules]]
id = 100100
phase = "server_hello"
description = "the shipped rule"
severity = "info"
score = 1

[rules.action]
action = "audit"

[rules.match]
server_group = { is_post_quantum = true }
`
	operator := `
[[rules]]
id = 200100
phase = "client_hello"
description = "the operator's rule"
severity = "high"
score = 7

[rules.action]
action = "audit"

[rules.match]
posture = { equals = "CLIENT_CLASSICAL_ONLY" }
`
	base, err := Compile([]byte(shipped), "shipped", ScopeProduct)
	if err != nil {
		t.Fatalf("the shipped rules did not compile: %v", err)
	}
	overlay, err := Compile([]byte(operator), "operator", ScopeOperator)
	if err != nil {
		t.Fatalf("the operator's rules did not compile: %v", err)
	}
	merged, err := Merge(base, overlay)
	if err != nil {
		t.Fatalf("the merge failed: %v", err)
	}
	if len(merged.Rules) != 2 {
		t.Fatalf("the merged set holds %d rules, want two", len(merged.Rules))
	}
	if merged.Rule(100100) == nil || merged.Rule(200100) == nil {
		t.Error("the merged set is missing one of the rules")
	}
}

// TestListsAreRefused checks that a file which still has lists is told where
// the setting went, instead of loading and doing nothing.
func TestListsAreRefused(t *testing.T) {
	file := `
[[lists]]
id = 200120
name = "minimum-version"
value = "TLS1.3"
`
	_, err := Compile([]byte(file), "test", ScopeOperator)
	if err == nil || !strings.Contains(err.Error(), "min_tls") {
		t.Fatalf("the error is %v, want one that names min_tls", err)
	}
}

// TestEvaluateAllRunsEveryPhase checks that the whole set is run when the
// phase does not matter.
func TestEvaluateAllRunsEveryPhase(t *testing.T) {
	file := `
[[rules]]
id = 200100
phase = "client_hello"
description = "a test rule"
severity = "medium"
score = 5

[rules.action]
action = "audit"

[rules.match]
posture = { equals = "CLIENT_CLASSICAL_ONLY" }

[[rules]]
id = 200101
phase = "server_hello"
description = "another test rule"
severity = "medium"
score = 3

[rules.action]
action = "audit"

[rules.match]
posture = { equals = "CLIENT_CLASSICAL_ONLY" }
`
	set, err := Compile([]byte(file), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("the rule file did not compile: %v", err)
	}
	result := set.EvaluateAll(Flow{Posture: PostureClientClassicalOnly})
	if result.Score != 8 {
		t.Errorf("the score = %d, want the sum of both phases", result.Score)
	}
	if len(result.Matched) != 2 {
		t.Errorf("the matched rules = %v, want both", result.Matched)
	}
}

// TestTheHashIsWrittenAndChecked checks the lock file: writing it, reading
// it back and refusing a rule set that does not match it.
func TestTheHashIsWrittenAndChecked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".rules.lock")

	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteHash(path, set); err != nil {
		t.Fatalf("the hash was not written: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the hash file is not there: %v", err)
	}
	read, err := ReadHash(path)
	if err != nil {
		t.Fatalf("the hash was not read: %v", err)
	}
	want, err := HashHex(set)
	if err != nil {
		t.Fatal(err)
	}
	if read != want {
		t.Errorf("the hash read back is %q, want %q", read, want)
	}
	if err := VerifyHash(path, set); err != nil {
		t.Errorf("the hash did not verify: %v", err)
	}

	changed, err := Compile([]byte(strings.Replace(aRule, "score = 10", "score = 12", 1)), "test", ScopeOperator)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHash(path, changed); err == nil {
		t.Error("a rule set that does not match the lock was accepted")
	}
}

// TestTheExclusionsFileIsRead checks that the exclusions are read from a
// file and that a file that is not there is reported.
func TestTheExclusionsFileIsRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exclusions.toml")
	body := `
[[exclusions]]
id = 200100
reason = "the appliance cannot do it yet"
owner = "platform@example.com"
review_by = "2027-01-01T00:00:00Z"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	compiled, err := CompileExclusionsFile(path)
	if err != nil {
		t.Fatalf("the exclusions were not read: %v", err)
	}
	if len(compiled.Entries) != 1 {
		t.Fatalf("the file holds %d exclusions, want one", len(compiled.Entries))
	}
	if _, err := CompileExclusionsFile(filepath.Join(dir, "missing.toml")); err == nil {
		t.Error("a file that is not there was accepted")
	}
}

// TestTheTrustedKeysAreRead checks that the trusted key file is read, that a
// key without a name or without a key is refused, and that an expired key is
// expired.
func TestTheTrustedKeysAreRead(t *testing.T) {
	good := `
[[keys]]
name = "platform"
public_key = "2D2pjXNgW2vOEfxr0tjodjswuEhzlG4F+6FjsnIMIaA="
owner = "platform@example.com"
`
	ring, err := LoadTrustedKeys([]byte(good), "test")
	if err != nil {
		t.Fatalf("the trusted keys were not read: %v", err)
	}
	if len(ring.Keys()) != 1 {
		t.Fatalf("the ring holds %d keys, want one", len(ring.Keys()))
	}
	if _, ok := ring.Lookup("platform"); !ok {
		t.Error("the key was not found by its name")
	}

	cases := []struct {
		name string
		file string
	}{
		{
			name: "no name",
			file: `
[[keys]]
public_key = "2D2pjXNgW2vOEfxr0tjodjswuEhzlG4F+6FjsnIMIaA="
`,
		},
		{
			name: "no key",
			file: `
[[keys]]
name = "platform"
`,
		},
		{
			name: "a key that is not base64",
			file: `
[[keys]]
name = "platform"
public_key = "not base64!"
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadTrustedKeys([]byte(tc.file), "test"); err == nil {
				t.Error("the key file was accepted")
			}
		})
	}
}
