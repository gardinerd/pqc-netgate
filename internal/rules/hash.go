// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Canonical returns the canonical form of a compiled rule set.
//
// The canonical form is written out explicitly rather than taken from a Go
// struct or a map, so that it is the same on every build and on every
// machine: the rules in identifier order, each contributing its identifier,
// phase, severity, score, description, action and message, sorted tags, and
// its match in a fixed field order. This is what a signature covers, so every
// field of a rule is in it, and every value that a rule file can choose is
// escaped so that it stays on its own line.
func Canonical(set *Set) ([]byte, error) {
	if set == nil {
		return nil, fmt.Errorf("no rule set")
	}
	rules := append([]*Rule{}, set.Rules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].Id < rules[j].Id })

	var b strings.Builder
	b.WriteString("pqc-netgate rules v2\n")
	for _, rule := range rules {
		writeCanonicalRule(&b, rule)
	}
	return []byte(b.String()), nil
}

// writeCanonicalRule writes one rule in the canonical form.
func writeCanonicalRule(b *strings.Builder, rule *Rule) {
	fmt.Fprintf(b, "rule %d\n", rule.Id)
	fmt.Fprintf(b, "  phase %s\n", rule.Phase)
	fmt.Fprintf(b, "  severity %s\n", rule.Severity)
	fmt.Fprintf(b, "  score %d\n", rule.Score)
	fmt.Fprintf(b, "  description %s\n", canonicalText(rule.Description))
	fmt.Fprintf(b, "  action %s\n", rule.Action)
	fmt.Fprintf(b, "  message %s\n", canonicalText(rule.Message))
	for _, tag := range sortedTags(rule.Tags) {
		fmt.Fprintf(b, "  tag %s\n", canonicalText(tag))
	}
	for i, group := range rule.Match {
		fmt.Fprintf(b, "  group %d\n", i)
		conditions := append([]Condition{}, group.Conditions...)
		sort.Slice(conditions, func(a, c int) bool {
			if conditions[a].Variable != conditions[c].Variable {
				return conditions[a].Variable < conditions[c].Variable
			}
			return conditions[a].Operator < conditions[c].Operator
		})
		for _, condition := range conditions {
			writeCanonicalCondition(b, condition)
		}
	}
}

// writeCanonicalCondition writes one condition in the canonical form.
func writeCanonicalCondition(b *strings.Builder, condition Condition) {
	fmt.Fprintf(b, "    condition %s %s negated=%t\n",
		condition.Variable, condition.Operator, condition.Negated)
	if condition.Text != "" {
		fmt.Fprintf(b, "      text %s\n", canonicalText(condition.Text))
	}
	for _, item := range condition.Set {
		fmt.Fprintf(b, "      set %s\n", canonicalText(item))
	}
	for _, number := range condition.Numbers {
		fmt.Fprintf(b, "      number %d\n", number)
	}
	for _, prefix := range condition.Ranges {
		fmt.Fprintf(b, "      range %s\n", prefix.String())
	}
	transforms := make([]string, 0, len(condition.Transforms))
	for _, transform := range condition.Transforms {
		transforms = append(transforms, string(transform))
	}
	fmt.Fprintf(b, "      transforms %s\n", strings.Join(transforms, ","))
}

// canonicalText escapes a value so that it cannot break the line it is on.
func canonicalText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Hash returns the SHA-256 of the canonical form of a compiled rule set.
func Hash(set *Set) ([]byte, error) {
	canonical, err := Canonical(set)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)
	return sum[:], nil
}

// HashHex returns the lowercase hexadecimal SHA-256 of a compiled rule set.
func HashHex(set *Set) (string, error) {
	sum, err := Hash(set)
	if err != nil {
		return "", err
	}
	return hexEncode(sum), nil
}

// hexEncode returns the lowercase hexadecimal form of a byte slice.
func hexEncode(data []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(data)*2)
	for _, b := range data {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}
	return string(out)
}

// WriteHash writes the hexadecimal hash of a compiled rule set to a file.
//
// The file holds the hash and nothing else, so that it can be compared with
// a value read by eye.
func WriteHash(path string, set *Set) error {
	hex, err := HashHex(set)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(hex+"\n"), 0o644); err != nil { // #nosec G306 -- a digest is public
		return err
	}
	return nil
}

// ReadHash reads a hash from a file and returns it in lowercase hexadecimal.
func ReadHash(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(string(data))), nil
}

// VerifyHash reports whether a compiled rule set matches a hash file.
func VerifyHash(path string, set *Set) error {
	want, err := ReadHash(path)
	if err != nil {
		return err
	}
	got, err := HashHex(set)
	if err != nil {
		return err
	}
	if want != got {
		return fmt.Errorf("%s: the rule set has changed: the file says %s and the rules hash to %s", path, want, got)
	}
	return nil
}
