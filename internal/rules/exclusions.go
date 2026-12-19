// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// Exclusion turns a rule off for a while, and says why.
type Exclusion struct {
	// Id is the rule that is turned off.
	Id int
	// Reason says why the rule is off.
	Reason string
	// Owner says who is answerable for it.
	Owner string
	// ReviewBy is when the exclusion is to be looked at again.
	ReviewBy time.Time
}

// Overdue reports whether the exclusion is past its review date.
func (e Exclusion) Overdue(now time.Time) bool {
	return !e.ReviewBy.IsZero() && e.ReviewBy.Before(now)
}

// Exclusions is the set of exclusions.
type Exclusions struct {
	// Entries are the exclusions, in the order they were loaded.
	Entries []Exclusion
	// Source is where they came from.
	Source string
}

// exclusionFile is the on-disk form of the exclusions file.
type exclusionFile struct {
	Exclusions []exclusionEntry `toml:"exclusions"`
}

// exclusionEntry is one exclusion as it appears in a file.
type exclusionEntry struct {
	ID       int    `toml:"id"`
	Reason   string `toml:"reason"`
	Owner    string `toml:"owner"`
	ReviewBy string `toml:"review_by"`
}

// CompileExclusions compiles an exclusions file.
//
// An exclusion must say why it is there, who is answerable for it, and when
// it is to be looked at again, so that the exclusions file is a record of
// decisions rather than a list of switches.
//
// When the rule set is given, an exclusion that names a rule the set does
// not have is refused as well: a decision recorded against a rule that no
// longer exists is a decision that was never made.
func CompileExclusions(data []byte, source string, known ...*Set) (*Exclusions, error) {
	var file exclusionFile
	dec := toml.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}

	problems := &Errors{}
	seen := map[int]bool{}
	out := &Exclusions{Source: source}
	for _, entry := range file.Exclusions {
		if entry.ID <= 0 {
			problems.problem("%s: exclusion %d: the identifier must be a positive number", source, entry.ID)
		}
		if seen[entry.ID] {
			problems.problem("%s: exclusion %d: the rule is excluded twice", source, entry.ID)
		}
		seen[entry.ID] = true
		if strings.TrimSpace(entry.Reason) == "" {
			problems.problem("%s: exclusion %d: the exclusion has no reason", source, entry.ID)
		}
		if strings.TrimSpace(entry.Owner) == "" {
			problems.problem("%s: exclusion %d: the exclusion has no owner", source, entry.ID)
		}
		review := time.Time{}
		if strings.TrimSpace(entry.ReviewBy) == "" {
			problems.problem("%s: exclusion %d: the exclusion has no review date", source, entry.ID)
		} else {
			parsed, err := parseDate(entry.ReviewBy)
			if err != nil {
				problems.problem("%s: exclusion %d: the review date cannot be read: %s",
					source, entry.ID, err.Error())
			} else {
				review = parsed.UTC()
			}
		}
		out.Entries = append(out.Entries, Exclusion{
			Id:       entry.ID,
			Reason:   entry.Reason,
			Owner:    entry.Owner,
			ReviewBy: review,
		})
	}
	if len(known) > 0 && known[0] != nil {
		appendProblems(problems, out.Check(known[0]))
	}
	if err := problems.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Canonical is the form of the exclusions that is signed. It has a header of
// its own, so a signature over a rule file is never valid for exclusions.
func (e *Exclusions) Canonical() []byte {
	entries := slices.Clone(e.Entries)
	slices.SortFunc(entries, func(a, b Exclusion) int { return a.Id - b.Id })
	var b strings.Builder
	b.WriteString("pqc-netgate exclusions v1\n")
	for _, entry := range entries {
		fmt.Fprintf(&b, "exclude %d\n  reason %q\n  owner %q\n  review_by %s\n",
			entry.Id, entry.Reason, entry.Owner, entry.ReviewBy.UTC().Format(time.RFC3339))
	}
	return []byte(b.String())
}

// IsExclusions reports whether a file is an exclusions file rather than a
// rule file.
func IsExclusions(data []byte) bool {
	var top map[string]any
	if toml.Unmarshal(data, &top) != nil {
		return false
	}
	_, ok := top["exclusions"]
	return ok
}

// CompileExclusionsFile compiles an exclusions file from disk.
func CompileExclusionsFile(path string) (*Exclusions, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return CompileExclusions(data, path)
}

// Check refuses an exclusion for a rule that is not there.
//
// An exclusion names a rule, and the name has to mean one thing: an
// exclusion that names a rule the set does not have is a decision that was
// recorded against a rule that no longer exists.
func (e *Exclusions) Check(set *Set) error {
	problems := &Errors{}
	for _, entry := range e.Entries {
		if set == nil || set.Rule(entry.Id) == nil {
			problems.problem("%s: exclusion %d: the set has no rule with that identifier", e.Source, entry.Id)
		}
	}
	if err := problems.Err(); err != nil {
		return err
	}
	return nil
}

// Overdue returns the exclusions whose review date has passed.
//
// These are the exclusions that are due to be looked at again. The loader
// reports them so that the operator sees a decision that has gone stale.
func (e *Exclusions) Overdue(now time.Time) []Exclusion {
	var out []Exclusion
	for _, entry := range e.Entries {
		if entry.Overdue(now) {
			out = append(out, entry)
		}
	}
	return out
}

// InForce returns the exclusions that are in force at the given time.
//
// When refuseOverdue is set, an exclusion whose review date has passed is
// refused outright: it no longer turns its rule off, and the rule applies
// again.
func (e *Exclusions) InForce(now time.Time, refuseOverdue bool) []Exclusion {
	var out []Exclusion
	for _, entry := range e.Entries {
		if refuseOverdue && entry.Overdue(now) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// Apply puts the exclusions into a rule set.
func (e *Exclusions) Apply(set *Set, now time.Time, refuseOverdue bool) {
	if set == nil {
		return
	}
	set.Exclusions = e.InForce(now, refuseOverdue)
}
