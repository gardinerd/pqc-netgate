// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"bytes"
	"testing"
	"time"
)

func TestExclusionsCanonical(t *testing.T) {
	review := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	a := Exclusion{Id: 100110, Reason: "noisy", Owner: "platform", ReviewBy: review}
	b := Exclusion{Id: 100130, Reason: "legacy", Owner: "network", ReviewBy: review}
	form := func(entries ...Exclusion) []byte { return (&Exclusions{Entries: entries}).Canonical() }

	if !bytes.Equal(form(a, b), form(b, a)) {
		t.Error("the order of the entries changes what is signed")
	}
	for name, change := range map[string]func(*Exclusion){
		"id":          func(e *Exclusion) { e.Id++ },
		"reason":      func(e *Exclusion) { e.Reason = "other" },
		"owner":       func(e *Exclusion) { e.Owner = "other" },
		"review date": func(e *Exclusion) { e.ReviewBy = review.Add(time.Hour) },
	} {
		changed := a
		change(&changed)
		if bytes.Equal(form(a), form(changed)) {
			t.Errorf("the %s is not covered by the signature", name)
		}
	}
	forged := a
	forged.Reason = "noisy\"\n  owner \"platform"
	if bytes.Equal(form(a), form(forged)) {
		t.Error("a crafted reason has the same signed form as an honest one")
	}
}

func TestIsExclusions(t *testing.T) {
	for text, want := range map[string]bool{
		"[[exclusions]]\nid = 1\n": true,
		"[[rules]]\nid = 1\n":      false,
		"":                         false,
		"not toml [":               false,
	} {
		if got := IsExclusions([]byte(text)); got != want {
			t.Errorf("IsExclusions(%q) = %v, want %v", text, got, want)
		}
	}
}
