// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestTheNumericOperators checks the operators that compare a number, and
// the one that compares an address.
func TestTheNumericOperators(t *testing.T) {
	cases := []struct {
		operator string
		operand  any
		variable string
		value    any
		matches  bool
	}{
		{operator: "in_range", operand: []any{400, 500}, variable: "remote_port", value: 443, matches: true},
		{operator: "in_range", operand: []any{400, 500}, variable: "remote_port", value: 443, matches: true},
		{operator: "at_least", operand: 400, variable: "remote_port", value: 443, matches: true},
		{operator: "at_least", operand: 500, variable: "remote_port", value: 443, matches: false},
		{operator: "at_most", operand: 500, variable: "remote_port", value: 443, matches: true},
		{operator: "at_most", operand: 400, variable: "remote_port", value: 443, matches: false},
		{operator: "address_in", operand: []any{"203.0.113.0/24"}, variable: "remote_address", value: "203.0.113.9", matches: true},
		{operator: "address_not_in", operand: []any{"203.0.113.0/24"}, variable: "remote_address", value: "198.51.100.4", matches: true},
	}
	for _, tc := range cases {
		t.Run(tc.operator, func(t *testing.T) {
			file := `
[[rules]]
id = 200100
phase = "client_hello"
description = "a test rule"
severity = "medium"
score = 5

[rules.match]
` + tc.variable + ` = { ` + tc.operator + ` = ` + renderOperand(tc.operand) + ` }
`
			set, err := Compile([]byte(file), "test", ScopeOperator)
			if err != nil {
				t.Fatalf("the rule did not compile: %v", err)
			}
			flow := Flow{RemotePort: portOf(tc.value), RemoteAddress: addressOf(tc.value)}
			got := set.Evaluate(flow, PhaseClientHello).Score > 0
			if got != tc.matches {
				t.Errorf("the rule matched = %v, want %v", got, tc.matches)
			}
		})
	}
}

// renderOperand renders an operand as it appears in a file.
func renderOperand(operand any) string {
	switch v := operand.(type) {
	case string:
		return `"` + v + `"`
	case int:
		return itoa(v)
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, renderOperand(item))
		}
		return "[" + join(parts, ", ") + "]"
	default:
		return "0"
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	digits := ""
	for v > 0 {
		digits = string(rune('0'+v%10)) + digits
		v /= 10
	}
	return digits
}

func join(parts []string, sep string) string {
	out := ""
	for i, part := range parts {
		if i > 0 {
			out += sep
		}
		out += part
	}
	return out
}

// portOf reads the port out of a test value.
func portOf(value any) int {
	if v, ok := value.(int); ok {
		return v
	}
	return 0
}

// addressOf reads the address out of a test value.
func addressOf(value any) string {
	if v, ok := value.(string); ok {
		return v
	}
	return ""
}

// TestTheTransformationsChangeTheValue checks each transformation in the
// vocabulary.
func TestTheTransformationsChangeTheValue(t *testing.T) {
	cases := []struct {
		transform string
		value     string
		want      string
	}{
		{transform: "lowercase", value: "WWW.EXAMPLE.COM", want: "www.example.com"},
		{transform: "uppercase", value: "www.example.com", want: "WWW.EXAMPLE.COM"},
		{transform: "trim", value: "  www.example.com  ", want: "www.example.com"},
		{transform: "strip_port", value: "www.example.com:443", want: "www.example.com"},
		{transform: "first_label", value: "www.example.com", want: "www"},
		{transform: "last_label", value: "www.example.com", want: "com"},
		{transform: "strip_dot", value: "www.example.com.", want: "www.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.transform, func(t *testing.T) {
			file := `
[[rules]]
id = 200100
phase = "client_hello"
description = "a test rule"
severity = "medium"
score = 5

[rules.match]
sni = { equals = "` + tc.want + `", transforms = ["` + tc.transform + `"] }
`
			set, err := Compile([]byte(file), "test", ScopeOperator)
			if err != nil {
				t.Fatalf("the rule did not compile: %v", err)
			}
			if set.Evaluate(Flow{SNI: tc.value}, PhaseClientHello).Score == 0 {
				t.Errorf("the transformation did not turn %q into %q", tc.value, tc.want)
			}
		})
	}
}

// TestTheLoaderReadsADirectory checks that the loader reads every file in a
// directory and refuses one that does not compile.
func TestTheLoaderReadsADirectory(t *testing.T) {
	dir := t.TempDir()
	good := `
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
`
	if err := os.WriteFile(filepath.Join(dir, "a.toml"), []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	loader := &Loader{Scope: ScopeOperator}
	loaded, err := loader.LoadDirectory(dir)
	if err != nil {
		t.Fatalf("the directory was not read: %v", err)
	}
	if len(loaded.Set.Rules) != 1 {
		t.Errorf("the set holds %d rules, want one", len(loaded.Set.Rules))
	}

	bad := filepath.Join(dir, "b.toml")
	if err := os.WriteFile(bad, []byte("[[rules]]\nid = 200101\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.LoadDirectory(dir); err == nil {
		t.Error("a directory with a rule file that does not compile was accepted")
	}
}

// TestTheLoaderRefusesAnOverdueExclusion checks that the loader can be told
// to refuse the exclusions whose review date has passed.
func TestTheLoaderRefusesAnOverdueExclusion(t *testing.T) {
	dir := t.TempDir()
	rule := `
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
`
	if err := os.WriteFile(filepath.Join(dir, "rules.toml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	exclusions := `
[[exclusions]]
id = 200100
reason = "the appliance cannot do it yet"
owner = "platform@example.com"
review_by = "2020-01-01T00:00:00Z"
`
	path := filepath.Join(dir, "exclusions.toml")
	if err := os.WriteFile(path, []byte(exclusions), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	loader := &Loader{Scope: ScopeOperator, Now: now}
	loaded, err := loader.Load(filepath.Join(dir, "rules.toml"))
	if err != nil {
		t.Fatalf("the rules were not read: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := CompileExclusions(data, path, loaded.Set)
	if err != nil {
		t.Fatalf("the exclusions were not read: %v", err)
	}
	compiled.Apply(loaded.Set, loader.Now, true)
	if len(loaded.Set.Exclusions) != 0 {
		t.Errorf("the set holds %d exclusions, want none: the review date has passed", len(loaded.Set.Exclusions))
	}
}
