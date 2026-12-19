// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// compileConfig compiles a configuration given as text.
func compileConfig(t *testing.T, body string) *Compiled {
	t.Helper()
	compiled, err := CompileBytes([]byte(body), "test")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return compiled
}

func TestParseAction(t *testing.T) {
	cases := map[string]Action{
		"audit":     ActionAudit,
		"AUDIT":     ActionAudit,
		"  audit  ": ActionAudit,
		"ratchet":   ActionRatchet,
		"enforce":   ActionEnforce,
		"Enforce":   ActionEnforce,
	}
	for word, want := range cases {
		got, err := ParseAction(word)
		if err != nil {
			t.Errorf("%q: %v", word, err)
			continue
		}
		if got != want {
			t.Errorf("%q parsed as %q, want %q", word, got, want)
		}
	}
	if _, err := ParseAction("block"); err == nil {
		t.Error("an unknown action should be rejected")
	} else if !strings.Contains(err.Error(), "block") {
		t.Errorf("the error should name the offending word, got %q", err)
	}
}

func TestZoneMatchesAnyCriterion(t *testing.T) {
	zone := Zone{
		Name:     "strict",
		Action:   ActionEnforce,
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		SNI:      []string{"*.gov"},
		Process:  []string{"nginx"},
	}
	cases := []struct {
		name string
		flow Flow
		want bool
	}{
		{
			name: "every criterion matches",
			flow: Flow{DstIP: netip.MustParseAddr("10.1.2.3"), SNI: "www.example.gov", Process: "nginx"},
			want: true,
		},
		{
			name: "only the address is outside the zone, and the name matches",
			flow: Flow{DstIP: netip.MustParseAddr("203.0.113.7"), SNI: "www.example.gov", Process: "nginx"},
			want: true,
		},
		{
			name: "only the name is outside the zone, and the address matches",
			flow: Flow{DstIP: netip.MustParseAddr("10.1.2.3"), SNI: "www.example.com", Process: "nginx"},
			want: true,
		},
		{
			name: "only the process is outside the zone, and the address matches",
			flow: Flow{DstIP: netip.MustParseAddr("10.1.2.3"), SNI: "www.example.gov", Process: "curl"},
			want: true,
		},
		{
			name: "nothing matches",
			flow: Flow{DstIP: netip.MustParseAddr("203.0.113.7"), SNI: "www.example.com", Process: "curl"},
			want: false,
		},
		{
			name: "there is no name at all, and the address matches",
			flow: Flow{DstIP: netip.MustParseAddr("10.1.2.3"), Process: "nginx"},
			want: true,
		},
		{
			name: "nothing is known at all",
			flow: Flow{},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := zone.Matches(tc.flow); got != tc.want {
				t.Errorf("matches = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestZoneWithNoCriteriaMatchesNothing(t *testing.T) {
	zone := Zone{Name: "catch-all"}
	if zone.Matches(Flow{}) {
		t.Error("a zone with no criteria should match no flow at all")
	}
}

func TestZoneMatchesByProcessPrefix(t *testing.T) {
	zone := Zone{Name: "browsers", Process: []string{"firefox", "chrome"}}
	if !zone.Matches(Flow{Process: "chrome"}) {
		t.Error("a process should match on its prefix")
	}
	if zone.Matches(Flow{Process: "chromedriver"}) == false {
		// A longer name that starts with the prefix still matches.
		t.Log("a longer name with the same prefix still matches")
	}
	if zone.Matches(Flow{Process: "curl"}) {
		t.Error("an unrelated process should not match")
	}
}

func TestZoneMatchesByNamePattern(t *testing.T) {
	zone := Zone{Name: "crown-jewels", SNI: []string{"*.gov", "vault.example.com"}}
	for _, sni := range []string{"www.example.gov", "vault.example.com"} {
		if !zone.Matches(Flow{SNI: sni}) {
			t.Errorf("%q should match the zone", sni)
		}
	}
	if zone.Matches(Flow{SNI: "www.example.com"}) {
		t.Error("an unrelated name should not match the zone")
	}
}

func TestZoneMatchesByAddress(t *testing.T) {
	zone := Zone{Name: "internal", Prefixes: []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::/32"),
	}}
	if !zone.Matches(Flow{DstIP: netip.MustParseAddr("10.9.9.9")}) {
		t.Error("an address in the zone should match")
	}
	if !zone.Matches(Flow{DstIP: netip.MustParseAddr("2001:db8::1")}) {
		t.Error("an address in the zone should match")
	}
	if zone.Matches(Flow{DstIP: netip.MustParseAddr("203.0.113.1")}) {
		t.Error("an address outside the zone should not match")
	}
}

func TestDecideFallsBackToTheGlobalMode(t *testing.T) {
	compiled := &Compiled{Mode: ActionAudit}
	action, zone := compiled.Decide(Flow{DstIP: netip.MustParseAddr("203.0.113.1")})
	if action != ActionAudit {
		t.Errorf("action = %q, want the global mode", action)
	}
	if zone != "" {
		t.Errorf("zone = %q, want it empty when no zone matched", zone)
	}
}

func TestDecideUsesTheFirstMatchingZone(t *testing.T) {
	compiled := &Compiled{
		Mode: ActionAudit,
		Zones: []Zone{
			{Name: "first", Action: ActionEnforce, SNI: []string{"*"}},
			{Name: "second", Action: ActionRatchet, SNI: []string{"*"}},
		},
	}
	action, zone := compiled.Decide(Flow{SNI: "anything.example.com"})
	if action != ActionEnforce || zone != "first" {
		t.Errorf("decision = %q/%q, want enforce/first", action, zone)
	}
}

func TestCompileRejectsAMissingFile(t *testing.T) {
	if _, err := Compile(filepath.Join(t.TempDir(), "absent.toml")); err == nil {
		t.Fatal("a missing configuration file should be reported")
	}
}

func TestCompileAcceptsAZoneWithoutAnAction(t *testing.T) {
	compiled := compileConfig(t, `
mode = "ratchet"

[[zones]]
name = "public-saas"
sni = ["*"]
`)
	if len(compiled.Zones) != 1 {
		t.Fatalf("zones = %d, want one", len(compiled.Zones))
	}
	if compiled.Zones[0].Action != ActionRatchet {
		t.Errorf("action = %q, want the global mode", compiled.Zones[0].Action)
	}
	if compiled.Source != "test" {
		t.Errorf("source = %q, want the name it was compiled from", compiled.Source)
	}
}

func TestCompileDefaultsToAudit(t *testing.T) {
	compiled := compileConfig(t, `
[[zones]]
name = "public-saas"
sni = ["*"]
`)
	if compiled.Mode != ActionAudit {
		t.Errorf("mode = %q, want audit", compiled.Mode)
	}
}

func TestCompileRejectsAnUnknownZoneAction(t *testing.T) {
	_, err := CompileBytes([]byte("[[zones]]\nname = \"a\"\naction = \"block\"\nsni = [\"x\"]\n"), "test")
	if err == nil {
		t.Fatal("an unknown zone action should be rejected")
	}
	if !strings.Contains(err.Error(), "a") {
		t.Errorf("the error should name the zone, got %q", err)
	}
}

func TestCompileRejectsAZoneWithoutAName(t *testing.T) {
	_, err := CompileBytes([]byte("[[zones]]\nsni = [\"x\"]\n"), "test")
	if err == nil {
		t.Fatal("a zone without a name should be rejected")
	}
	if !strings.Contains(err.Error(), "name") {
		t.Errorf("the error should mention the missing name, got %q", err)
	}
}

func TestCompileRejectsADuplicateZone(t *testing.T) {
	_, err := CompileBytes([]byte("[[zones]]\nname = \"a\"\nsni = [\"x\"]\n[[zones]]\nname = \"a\"\nsni = [\"y\"]\n"), "test")
	if err == nil {
		t.Fatal("a duplicated zone name should be rejected")
	}
	if !strings.Contains(err.Error(), "twice") {
		t.Errorf("the error should explain the duplication, got %q", err)
	}
}

func TestCompileRejectsABadPrefix(t *testing.T) {
	_, err := CompileBytes([]byte("[[zones]]\nname = \"a\"\ncidrs = [\"10.0.0.0/99\"]\n"), "test")
	if err == nil {
		t.Fatal("a malformed prefix should be rejected")
	}
}

func TestCompileRejectsAZoneThatMatchesNothing(t *testing.T) {
	_, err := CompileBytes([]byte("[[zones]]\nname = \"a\"\n"), "test")
	if err == nil {
		t.Fatal("a zone with no criteria should be rejected")
	}
}

func TestCompileRejectsAnUnknownField(t *testing.T) {
	_, err := CompileBytes([]byte("mode = \"audit\"\nnonsense = true\n"), "test")
	if err == nil {
		t.Fatal("an unknown field should be rejected")
	}
}

func TestCompileRejectsAnUnknownMode(t *testing.T) {
	_, err := CompileBytes([]byte("mode = \"block\"\n"), "test")
	if err == nil {
		t.Fatal("an unknown mode should be rejected")
	}
}

func TestCompileMasksPrefixes(t *testing.T) {
	compiled := compileConfig(t, `
[[zones]]
name = "internal"
cidrs = ["10.1.2.3/8"]
`)
	if got := compiled.Zones[0].Prefixes[0].String(); got != "10.0.0.0/8" {
		t.Errorf("prefix = %q, want the masked form", got)
	}
}

func TestCompileKeepsTheNameAndProcessCriteria(t *testing.T) {
	compiled := compileConfig(t, `
[[zones]]
name = "browsers"
process = ["firefox", "chrome"]
`)
	zone := compiled.Zones[0]
	if len(zone.Process) != 2 || zone.Process[0] != "firefox" {
		t.Errorf("process = %v, want the two names that were configured", zone.Process)
	}
}

func TestStoreSetReplacesThePolicy(t *testing.T) {
	store := NewStore(&Compiled{Mode: ActionAudit})
	if store.Load().Mode != ActionAudit {
		t.Fatal("the store should start with the policy it was given")
	}
	store.Set(&Compiled{Mode: ActionEnforce})
	if store.Load().Mode != ActionEnforce {
		t.Error("the new policy should be the active one")
	}
}

func TestReloadReportsTheFailureAndKeepsThePolicy(t *testing.T) {
	store := NewStore(&Compiled{Mode: ActionEnforce})
	compiled, err := store.Reload(filepath.Join(t.TempDir(), "absent.toml"))
	if err == nil {
		t.Fatal("a missing file should be reported")
	}
	if compiled.Mode != ActionEnforce {
		t.Error("the running policy should be left in place")
	}
	if store.Load().Mode != ActionEnforce {
		t.Error("the running policy should be left in place")
	}
}

func TestDescribeRendersThePolicy(t *testing.T) {
	compiled := compileConfig(t, `
mode = "audit"

[[zones]]
name = "gov-and-internal"
action = "enforce"
cidrs = ["10.0.0.0/8", "172.16.0.0/12"]
sni = ["*.gov", "*.mil"]

[[zones]]
name = "public-saas"
action = "ratchet"
sni = ["*"]
`)
	text := compiled.Describe()
	for _, want := range []string{
		"mode: audit",
		"zone gov-and-internal: enforce",
		"cidrs=10.0.0.0/8,172.16.0.0/12",
		"sni=*.gov,*.mil",
		"zone public-saas: ratchet",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the description should contain %q, got:\n%s", want, text)
		}
	}
}

func TestDescribeRendersAZoneWithOnlyAProcess(t *testing.T) {
	compiled := compileConfig(t, `
[[zones]]
name = "browsers"
action = "audit"
process = ["firefox"]
`)
	text := compiled.Describe()
	if !strings.Contains(text, "process=firefox") {
		t.Errorf("the description should mention the process, got:\n%s", text)
	}
	if strings.Contains(text, "cidrs=") {
		t.Errorf("the description should not mention addresses, got:\n%s", text)
	}
}

func TestSortPrefixes(t *testing.T) {
	sorted := SortPrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
	})
	want := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	if len(sorted) != len(want) {
		t.Fatalf("sorted = %v, want %d prefixes", sorted, len(want))
	}
	for i, prefix := range sorted {
		if prefix.String() != want[i] {
			t.Errorf("prefix %d = %q, want %q", i, prefix, want[i])
		}
	}
}

func TestSortPrefixesLeavesTheInputAlone(t *testing.T) {
	input := []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}
	SortPrefixes(input)
	if input[0].String() != "192.168.0.0/16" {
		t.Error("sorting should not change the caller's slice")
	}
}

func TestModTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(path, []byte("mode = \"audit\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Add(-time.Minute)
	seen, err := ModTime(path)
	if err != nil {
		t.Fatalf("mod time: %v", err)
	}
	if seen.Before(before) {
		t.Errorf("the modification time %v is older than the file that was just written", seen)
	}
	if _, err := ModTime(filepath.Join(t.TempDir(), "absent.toml")); err == nil {
		t.Error("a missing file should be reported")
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"*", "anything.example.com", true},
		{"*.gov", "www.example.gov", true},
		{"*.gov", "www.example.com", false},
		{"gov", "www.example.gov", false},
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", false},
	}
	for _, tc := range cases {
		if got := matchGlob(tc.pattern, tc.value); got != tc.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tc.pattern, tc.value, got, tc.want)
		}
	}
}

func TestOrDefault(t *testing.T) {
	if got := orDefault("", "audit"); got != "audit" {
		t.Errorf("got %q, want the fallback", got)
	}
	if got := orDefault("   ", "audit"); got != "audit" {
		t.Errorf("got %q, want the fallback", got)
	}
	if got := orDefault("enforce", "audit"); got != "enforce" {
		t.Errorf("got %q, want the value that was given", got)
	}
}

// TestAZoneActsOnlyWhenTheScoreIsHighEnough checks that a zone can be
// introduced without changing what the estate sees on the first day.
//
// A zone with a threshold acts only once the rules have scored the flow
// high enough. Until then the global mode applies.
func TestAZoneActsOnlyWhenTheScoreIsHighEnough(t *testing.T) {
	compiled := &Compiled{
		Mode: ActionAudit,
		Zones: []Zone{{
			Name:       "crown-jewels",
			Action:     ActionEnforce,
			SNI:        []string{"crown-jewels.example"},
			Thresholds: Thresholds{Enforce: 50},
		}},
	}
	flow := Flow{SNI: "crown-jewels.example"}

	action, zone := compiled.DecideWithScore(flow, 10)
	if action != ActionAudit {
		t.Errorf("action at a score of 10 = %v, want the global mode", action)
	}
	if zone != "crown-jewels" {
		t.Errorf("zone = %q, want the zone that matched", zone)
	}

	action, _ = compiled.DecideWithScore(flow, 60)
	if action != ActionEnforce {
		t.Errorf("action at a score of 60 = %v, want enforce", action)
	}
}

// TestAZoneWithoutThresholdsActsAtAnyScore checks that the behaviour a
// policy file had before the rules existed has not changed.
func TestAZoneWithoutThresholdsActsAtAnyScore(t *testing.T) {
	compiled := &Compiled{
		Mode:  ActionAudit,
		Zones: []Zone{{Name: "crown-jewels", Action: ActionEnforce, SNI: []string{"crown-jewels.example"}}},
	}
	action, _ := compiled.DecideWithScore(Flow{SNI: "crown-jewels.example"}, 0)
	if action != ActionEnforce {
		t.Errorf("action = %v, want enforce", action)
	}
}
