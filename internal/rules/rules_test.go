// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// aRule is a rule file with one rule, used across the compiler's tests.
const aRule = `
[[rules]]
id = 200100
phase = "client_hello"
description = "The client offered only classical cryptography"
severity = "medium"
tags = ["CLASSICAL"]
score = 10

[rules.action]
action = "audit"

[rules.match]
posture = { equals = "CLIENT_CLASSICAL_ONLY" }
`

// TestCompileAcceptsAValidRule checks that a rule file with one sound rule
// compiles.
func TestCompileAcceptsAValidRule(t *testing.T) {
	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("the rule file did not compile: %v", err)
	}
	if len(set.Rules) != 1 {
		t.Fatalf("the set holds %d rules, want one", len(set.Rules))
	}
	rule := set.Rules[0]
	if rule.Id != 200100 {
		t.Errorf("the identifier = %d, want 200100", rule.Id)
	}
	if rule.Score != 10 {
		t.Errorf("the score = %d, want 10", rule.Score)
	}
	if rule.Phase != PhaseClientHello {
		t.Errorf("the phase = %s, want %s", rule.Phase, PhaseClientHello)
	}
}

// TestCompileRefusesBadRuleFiles checks each of the compiler's refusals, one
// by one, and the message it gives.
func TestCompileRefusesBadRuleFiles(t *testing.T) {
	cases := []struct {
		name string
		file string
		want string
	}{
		{
			name: "an unknown field",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "medium"
score = 1
colour = "blue"

[rules.match]
posture = { equals = "X" }
`,
			want: "colour",
		},
		{
			name: "an unknown variable",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "medium"
score = 1

[rules.match]
weather = { equals = "X" }
`,
			want: "weather",
		},
		{
			name: "an unknown operator",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "medium"
score = 1

[rules.match]
posture = { smells_like = "X" }
`,
			want: "smells_like",
		},
		{
			name: "an unknown phase",
			file: `
[[rules]]
id = 200100
phase = "teatime"
description = "x"
severity = "medium"
score = 1

[rules.match]
posture = { equals = "X" }
`,
			want: "teatime",
		},
		{
			name: "an unknown action",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "medium"
score = 1

[rules.action]
action = "shout"

[rules.match]
posture = { equals = "X" }
`,
			want: "shout",
		},
		{
			name: "an unknown severity",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "spicy"
score = 1

[rules.match]
posture = { equals = "X" }
`,
			want: "spicy",
		},
		{
			name: "a duplicate identifier",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "medium"
score = 1

[rules.match]
posture = { equals = "X" }

[[rules]]
id = 200100
phase = "client_hello"
description = "y"
severity = "medium"
score = 1

[rules.match]
posture = { equals = "Y" }
`,
			want: "200100",
		},
		{
			name: "an identifier in the product's range from the operator's file",
			file: `
[[rules]]
id = 100100
phase = "client_hello"
description = "x"
severity = "medium"
score = 1

[rules.match]
posture = { equals = "X" }
`,
			want: "range",
		},
		{
			name: "a rule with neither a score nor an action",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "medium"

[rules.match]
posture = { equals = "X" }
`,
			want: "score",
		},
		{
			name: "a regular expression that does not compile",
			file: `
[[rules]]
id = 200100
phase = "client_hello"
description = "x"
severity = "medium"
score = 1

[rules.match]
sni = { matches_regex = "([a-z" }
`,
			want: "does not compile",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile([]byte(tc.file), "test", ScopeOperator)
			if err == nil {
				t.Fatal("the rule file was accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the error is %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestEvaluateScoresTheFlow checks that a matching rule contributes its
// score and is named, and that a rule that does not match contributes
// nothing.
func TestEvaluateScoresTheFlow(t *testing.T) {
	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("the rule file did not compile: %v", err)
	}

	result := set.Evaluate(Flow{Posture: PostureClientClassicalOnly}, PhaseClientHello)
	if result.Score != 10 {
		t.Errorf("the score = %d, want 10", result.Score)
	}
	if len(result.Matched) != 1 || result.Matched[0] != 200100 {
		t.Errorf("the matched rules = %v, want the one that matched", result.Matched)
	}

	result = set.Evaluate(Flow{Posture: PosturePQCNegotiated}, PhaseClientHello)
	if result.Score != 0 {
		t.Errorf("the score = %d, want none", result.Score)
	}
	if len(result.Matched) != 0 {
		t.Errorf("the matched rules = %v, want none", result.Matched)
	}
}

// TestEvaluateSkipsTheOtherPhases checks that a rule only runs in its own
// phase.
func TestEvaluateSkipsTheOtherPhases(t *testing.T) {
	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("the rule file did not compile: %v", err)
	}
	result := set.Evaluate(Flow{Posture: PostureClientClassicalOnly}, PhaseServerHello)
	if result.Score != 0 {
		t.Errorf("the score = %d, want none: the rule is for another phase", result.Score)
	}
}

// TestTheHashIsStable checks that the same rules hash the same way twice and
// that a change to a rule changes the hash.
func TestTheHashIsStable(t *testing.T) {
	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("the rule file did not compile: %v", err)
	}
	first, err := HashHex(set)
	if err != nil {
		t.Fatal(err)
	}
	again, err := HashHex(set)
	if err != nil {
		t.Fatal(err)
	}
	if first != again {
		t.Errorf("the hash changed between two runs: %s and %s", first, again)
	}

	changed, err := Compile([]byte(strings.Replace(aRule, "score = 10", "score = 11", 1)), "test", ScopeOperator)
	if err != nil {
		t.Fatal(err)
	}
	other, err := HashHex(changed)
	if err != nil {
		t.Fatal(err)
	}
	if other == first {
		t.Error("the hash did not change when a rule did")
	}
}

// TestTheShippedRulesCompileAndMatchTheirLock checks the rule set the
// product ships: it compiles, it holds the seven baseline rules, and its
// fingerprint matches the committed lock.
func TestTheShippedRulesCompileAndMatchTheirLock(t *testing.T) {
	root := filepath.Join("..", "..")
	loader := &Loader{Scope: ScopeProduct}
	loaded, err := loader.LoadDirectory(filepath.Join(root, "rules"))
	if err != nil {
		t.Fatalf("the shipped rules did not load: %v", err)
	}
	if len(loaded.Set.Rules) != 7 {
		t.Errorf("the shipped set holds %d rules, want the seven baseline rules", len(loaded.Set.Rules))
	}
	for _, id := range []int{100100, 100110, 100120, 100130, 100140, 100150, 100160} {
		if loaded.Set.Rule(id) == nil {
			t.Errorf("the rule %d is missing", id)
		}
	}
	if err := VerifyHash(filepath.Join(root, ".rules.lock"), loaded.Set); err != nil {
		t.Errorf("the committed lock does not match the shipped rules: %v", err)
	}
}

// TestExclusionsNeedAReasonAndAnOwner checks that an exclusion without a
// reason or an owner is refused, and that an exclusion names a rule that
// exists.
func TestExclusionsNeedAReasonAndAnOwner(t *testing.T) {
	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name string
		file string
	}{
		{
			name: "no reason",
			file: `
[[exclusions]]
id = 200100
owner = "platform@example.com"
review_by = "2027-01-01T00:00:00Z"
`,
		},
		{
			name: "no owner",
			file: `
[[exclusions]]
id = 200100
reason = "the appliance cannot do it yet"
review_by = "2027-01-01T00:00:00Z"
`,
		},
		{
			name: "no review date",
			file: `
[[exclusions]]
id = 200100
reason = "the appliance cannot do it yet"
owner = "platform@example.com"
`,
		},
		{
			name: "a rule that does not exist",
			file: `
[[exclusions]]
id = 999999
reason = "the appliance cannot do it yet"
owner = "platform@example.com"
review_by = "2027-01-01T00:00:00Z"
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CompileExclusions([]byte(tc.file), "test", set); err == nil {
				t.Fatal("the exclusion was accepted")
			}
		})
	}

	good := `
[[exclusions]]
id = 200100
reason = "the appliance cannot do it yet"
owner = "platform@example.com"
review_by = "2027-01-01T00:00:00Z"
`
	compiled, err := CompileExclusions([]byte(good), "test", set)
	if err != nil {
		t.Fatalf("the exclusion was refused: %v", err)
	}
	if len(compiled.Overdue(now)) != 0 {
		t.Error("an exclusion that is not due was reported as due")
	}

	compiled.Apply(set, now, false)
	if !set.Excluded(200100) {
		t.Error("the excluded rule still contributes")
	}
	result := set.Evaluate(Flow{Posture: PostureClientClassicalOnly}, PhaseClientHello)
	if result.Score != 0 {
		t.Errorf("the score = %d, want none: the rule is excluded", result.Score)
	}
}

// TestAnOverdueExclusionIsRefused checks that an exclusion whose review date
// has passed is not applied when the caller refuses overdue ones.
func TestAnOverdueExclusionIsRefused(t *testing.T) {
	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatal(err)
	}
	file := `
[[exclusions]]
id = 200100
reason = "the appliance cannot do it yet"
owner = "platform@example.com"
review_by = "2020-01-01T00:00:00Z"
`
	compiled, err := CompileExclusions([]byte(file), "test", set)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	if len(compiled.Overdue(now)) != 1 {
		t.Fatal("the overdue exclusion was not reported")
	}
	compiled.Apply(set, now, true)
	if set.Excluded(200100) {
		t.Error("an overdue exclusion was applied")
	}
}

// TestSignaturesAreChecked checks that a signature verifies, that a changed
// rule set does not, and that an unknown key is refused.
func TestSignaturesAreChecked(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "release.key")
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)

	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("the private key was refused: %v", err)
	}

	set, err := Compile([]byte(aRule), "test", ScopeOperator)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := Canonical(set)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := Sign(canonical, loaded)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(canonical, signature, public); err != nil {
		t.Fatalf("the signature did not verify: %v", err)
	}
	if err := Verify([]byte("something else"), signature, public); err == nil {
		t.Error("a signature over other bytes verified")
	}

	ring := NewKeyRing(TrustedKey{Name: "platform", PublicKey: public})
	_, signed, err := VerifySource(writeSigned(t, dir, canonical, signature), canonical, ring, time.Now())
	if err != nil {
		t.Fatalf("the signed source was refused: %v", err)
	}
	if !signed {
		t.Error("the source was not reported as signed")
	}

	unknown := NewKeyRing(TrustedKey{Name: "someone else", PublicKey: public})
	if _, _, err := VerifySource(writeSigned(t, dir, canonical, signature), canonical, unknown, time.Now()); err == nil {
		t.Error("a source signed by an unknown key was accepted")
	}
}

// TestAnUnsignedSourceLoads checks that a source with no signature loads and
// says that it is not signed.
func TestAnUnsignedSourceLoads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.toml")
	if err := os.WriteFile(path, []byte(aRule), 0o600); err != nil {
		t.Fatal(err)
	}
	loader := &Loader{Scope: ScopeOperator}
	loaded, err := loader.Load(path)
	if err != nil {
		t.Fatalf("the unsigned source was refused: %v", err)
	}
	if loaded.Signed {
		t.Error("the source was reported as signed")
	}
}

// writeSigned writes a rule file and signs it.
func writeSigned(t *testing.T, dir string, canonical, signature []byte) string {
	t.Helper()
	path := filepath.Join(dir, "signed.toml")
	if err := os.WriteFile(path, []byte(aRule), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSignature(SignaturePath(path), "platform", signature); err != nil {
		t.Fatal(err)
	}
	return path
}
