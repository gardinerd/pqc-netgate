// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// scoringRules is a rule set that scores a client which offers nothing but
// classical cryptography.
const scoringRules = `
[[rules]]
id = 200100
phase = "client_hello"
description = "The client offered only classical cryptography"
severity = "medium"
tags = ["CLASSICAL"]
score = 10

[rules.match]
posture = { equals = "CLIENT_CLASSICAL_ONLY" }
`

// TestTheRulesScoreTheFlow checks that the rules see the flow and that the
// score reaches the decision.
func TestTheRulesScoreTheFlow(t *testing.T) {
	set, err := rules.Compile([]byte(scoringRules), "test", rules.ScopeOperator)
	if err != nil {
		t.Fatalf("the rule set did not compile: %v", err)
	}
	e := New(Options{Rules: set})

	d := e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   51000,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	if d.Score != 10 {
		t.Errorf("the score = %d, want 10", d.Score)
	}
	if len(d.Rules) != 1 || d.Rules[0] != 200100 {
		t.Errorf("the matched rules = %v, want the one that matched", d.Rules)
	}
}

// TestAZoneActsOnlyWhenTheScoreIsHighEnough checks that the score the rules
// make is what the policy's thresholds are compared with.
func TestAZoneActsOnlyWhenTheScoreIsHighEnough(t *testing.T) {
	set, err := rules.Compile([]byte(scoringRules), "test", rules.ScopeOperator)
	if err != nil {
		t.Fatalf("the rule set did not compile: %v", err)
	}
	store := policy.NewStore(&policy.Compiled{
		Mode: policy.ActionAudit,
		Zones: []policy.Zone{{
			Name:       "crown-jewels",
			Action:     policy.ActionEnforce,
			SNI:        []string{"crown-jewels.example"},
			Thresholds: policy.Thresholds{Enforce: 5},
		}},
	})
	e := New(Options{Rules: set, Policies: store})

	// The score is 10, which is above the threshold, so the zone acts.
	d := e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   51000,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("crown-jewels.example", []uint16{tlsinspect.GroupX25519}),
	})
	if d.Action != policy.ActionEnforce {
		t.Errorf("the action = %v, want enforce", d.Action)
	}
	if d.Verdict != VerdictDrop {
		t.Errorf("the verdict = %v, want drop", d.Verdict)
	}

	// A threshold above the score leaves the zone waiting and the global
	// mode in force.
	store.Set(&policy.Compiled{
		Mode: policy.ActionAudit,
		Zones: []policy.Zone{{
			Name:       "crown-jewels",
			Action:     policy.ActionEnforce,
			SNI:        []string{"crown-jewels.example"},
			Thresholds: policy.Thresholds{Enforce: 50},
		}},
	})
	d = e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   51000,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("crown-jewels.example", []uint16{tlsinspect.GroupX25519}),
	})
	if d.Action != policy.ActionAudit {
		t.Errorf("the action = %v, want the global mode while the zone waits", d.Action)
	}
	if d.Verdict != VerdictAccept {
		t.Errorf("the verdict = %v, want accept", d.Verdict)
	}
	if d.Zone != "crown-jewels" {
		t.Errorf("the zone = %q, want the zone that matched", d.Zone)
	}
}

// TestAnExcludedRuleDoesNotScore checks that a rule the operator turned off
// does not contribute to the score.
func TestAnExcludedRuleDoesNotScore(t *testing.T) {
	set, err := rules.Compile([]byte(scoringRules), "test", rules.ScopeOperator)
	if err != nil {
		t.Fatalf("the rule set did not compile: %v", err)
	}
	exclusions, err := rules.CompileExclusions([]byte(`
[[exclusions]]
id = 200100
reason = "The supplier's appliance cannot do it yet"
owner = "platform@example.com"
review_by = "2027-01-01T00:00:00Z"
`), "test")
	if err != nil {
		t.Fatalf("the exclusions did not compile: %v", err)
	}
	exclusions.Apply(set, time.Now(), false)

	e := New(Options{Rules: set})
	d := e.Decide(Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.10"),
		SrcPort:   51000,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("example.com", []uint16{tlsinspect.GroupX25519}),
	})
	if d.Score != 0 {
		t.Errorf("the score = %d, want none: the rule is excluded", d.Score)
	}
}
