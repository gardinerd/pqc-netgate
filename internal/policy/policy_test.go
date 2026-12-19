// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCompileZones(t *testing.T) {
	path := writeConfig(t, `
mode = "audit"

[[zones]]
name = "gov-and-internal"
action = "enforce"
cidrs = ["10.0.0.0/8"]
sni = ["*.gov"]

[[zones]]
name = "public-saas"
action = "ratchet"
sni = ["*"]
`)
	p, err := Compile(path)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if p.Mode != ActionAudit {
		t.Errorf("mode = %v, want audit", p.Mode)
	}
	if len(p.Zones) != 2 {
		t.Fatalf("zones = %d, want two", len(p.Zones))
	}

	flow := Flow{DstIP: netip.MustParseAddr("10.1.2.3"), SNI: "www.example.gov"}
	action, zone := p.Decide(flow)
	if action != ActionEnforce || zone != "gov-and-internal" {
		t.Errorf("decision = %v/%v, want enforce/gov-and-internal", action, zone)
	}

	flow = Flow{DstIP: netip.MustParseAddr("203.0.113.7"), SNI: "saas.example.com"}
	action, zone = p.Decide(flow)
	if action != ActionRatchet || zone != "public-saas" {
		t.Errorf("decision = %v/%v, want ratchet/public-saas", action, zone)
	}
}

func TestACompiledZoneMatchesAnyCriterion(t *testing.T) {
	path := writeConfig(t, `
[[zones]]
name = "gov-and-internal"
action = "enforce"
cidrs = ["10.0.0.0/8"]
sni = ["*.gov"]
`)
	p, err := Compile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The name matches, so the zone applies, even though the address is
	// outside the range the zone also names.
	flow := Flow{DstIP: netip.MustParseAddr("203.0.113.7"), SNI: "www.example.gov"}
	if action, _ := p.Decide(flow); action != ActionEnforce {
		t.Errorf("action = %v, want enforce", action)
	}
	// The address matches, so the zone applies too.
	flow = Flow{DstIP: netip.MustParseAddr("10.1.2.3"), SNI: "www.example.com"}
	if action, _ := p.Decide(flow); action != ActionEnforce {
		t.Errorf("action = %v, want enforce", action)
	}
	// Neither matches, so the zone does not apply.
	flow = Flow{DstIP: netip.MustParseAddr("203.0.113.7"), SNI: "www.example.com"}
	if action, _ := p.Decide(flow); action != ActionAudit {
		t.Errorf("action = %v, want the default audit", action)
	}
}

func TestCompileRejectsBadConfiguration(t *testing.T) {
	cases := map[string]string{
		"unknown action":      "mode = \"block\"\n",
		"unknown field":       "mode = \"audit\"\nnonsense = true\n",
		"bad cidr":            "[[zones]]\nname = \"a\"\ncidrs = [\"10.0.0.0/99\"]\n",
		"zone without a name": "[[zones]]\naction = \"audit\"\n",
		"duplicate zone":      "[[zones]]\nname = \"a\"\nsni = [\"x\"]\n[[zones]]\nname = \"a\"\nsni = [\"y\"]\n",
		"empty zone":          "[[zones]]\nname = \"a\"\n",
	}
	for name, body := range cases {
		path := writeConfig(t, body)
		if _, err := Compile(path); err == nil {
			t.Errorf("%s: a bad configuration should be rejected", name)
		}
	}
}

func TestReloadKeepsLastKnownGood(t *testing.T) {
	good := writeConfig(t, "mode = \"enforce\"\n")
	store := NewStore(&Compiled{Mode: ActionAudit})
	if _, err := store.Reload(good); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if store.Load().Mode != ActionEnforce {
		t.Fatal("the reload did not take effect")
	}
	bad := writeConfig(t, "mode = \"nonsense\"\n")
	if _, err := store.Reload(bad); err == nil {
		t.Fatal("a broken configuration should be rejected")
	}
	if store.Load().Mode != ActionEnforce {
		t.Error("a rejected reload must leave the running policy in place")
	}
}

func TestGlobMatching(t *testing.T) {
	if !matchGlob("*.gov", "www.example.gov") {
		t.Error("*.gov should match www.example.gov")
	}
	if matchGlob("*.gov", "www.example.com") {
		t.Error("*.gov should not match www.example.com")
	}
	if !matchGlob("*", "anything.example.com") {
		t.Error("* should match anything")
	}
}
