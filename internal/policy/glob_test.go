// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"testing"
)

// TestTheNamePatternIsCaseInsensitive checks that a zone that names a host
// pattern in one case matches the same hosts whatever case they arrive in.
//
// Host names are case insensitive, so a policy that says "*.GOV" has to
// cover "secure.gov" as well as "SECURE.GOV".
func TestTheNamePatternIsCaseInsensitive(t *testing.T) {
	zone := Zone{
		Name:   "government",
		Action: ActionEnforce,
		SNI:    []string{"*.GOV"},
	}
	cases := []struct {
		sni  string
		want bool
	}{
		{sni: "secure.gov", want: true},
		{sni: "SECURE.GOV", want: true},
		{sni: "Secure.Gov", want: true},
		{sni: "www.example.gov", want: true},
		{sni: "www.example.com", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.sni, func(t *testing.T) {
			got := zone.Matches(Flow{SNI: tc.sni})
			if got != tc.want {
				t.Errorf("the zone %+v matches %q: %v, want %v", zone, tc.sni, got, tc.want)
			}
		})
	}
}

// TestTheWholeNameIsStillMatched checks that a pattern covers the whole host
// name, so that a pattern does not match a longer name that only starts the
// same way.
func TestTheWholeNameIsStillMatched(t *testing.T) {
	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{pattern: "*.gov", value: "secure.gov", want: true},
		{pattern: "*.gov", value: "secure.gov.uk", want: false},
		{pattern: "*.gov", value: "notgov", want: false},
		{pattern: "gov", value: "secure.gov", want: false},
		{pattern: "secure.gov", value: "secure.gov", want: true},
		{pattern: "secure.gov", value: "www.secure.gov", want: false},
		{pattern: "*", value: "anything.example.com", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.pattern+" against "+tc.value, func(t *testing.T) {
			if got := matchGlob(tc.pattern, tc.value); got != tc.want {
				t.Errorf("the pattern %q matches %q: %v, want %v", tc.pattern, tc.value, got, tc.want)
			}
		})
	}
}

// TestTheCaseOfThePatternDoesNotChangeTheMatch checks that a pattern in one
// case covers the same names as the same pattern in another.
func TestTheCaseOfThePatternDoesNotChangeTheMatch(t *testing.T) {
	names := []string{"secure.gov", "SECURE.GOV", "www.example.gov"}
	patterns := []string{"*.gov", "*.GOV", "*.Gov"}
	for _, pattern := range patterns {
		for _, name := range names {
			if !matchGlob(pattern, name) {
				t.Errorf("the pattern %q does not match %q", pattern, name)
			}
		}
	}
}

// TestAZoneWithAMixedCasePatternCoversItsHosts checks that the decision a
// zone makes does not depend on the case of the host name that arrived.
func TestAZoneWithAMixedCasePatternCoversItsHosts(t *testing.T) {
	compiled := &Compiled{
		Mode: ActionAudit,
		Zones: []Zone{{
			Name:   "government",
			Action: ActionEnforce,
			SNI:    []string{"*.GOV"},
		}},
	}
	for _, sni := range []string{"secure.gov", "SECURE.GOV", "Secure.Gov"} {
		action, zone := compiled.Decide(Flow{SNI: sni})
		if action != ActionEnforce {
			t.Errorf("the action for %q is %q, want enforce", sni, action)
		}
		if zone != "government" {
			t.Errorf("the zone for %q is %q, want government", sni, zone)
		}
	}
	action, zone := compiled.Decide(Flow{SNI: "www.example.com"})
	if action != ActionAudit || zone != "" {
		t.Errorf("the action for an unrelated host is %q in zone %q, want audit in no zone", action, zone)
	}
}
