// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wantTools is the catalogue the server promises.
var wantTools = []struct {
	name        string
	destructive bool
}{
	{"pqc_status", false},
	{"pqc_stats", false},
	{"pqc_report", false},
	{"pqc_cbom_export", false},
	{"pqc_ratchet_list", false},
	{"pqc_ratchet_export", false},
	{"pqc_mode_get", false},
	{"pqc_policy_check", false},
	{"pqc_probe", false},
	{"pqc_doctor", false},
	{"pqc_version", false},
	{"pqc_mode_set", true},
	{"pqc_policy_reload", true},
	{"pqc_ratchet_clear", true},
}

// TestToolCatalogue checks that the table holds exactly the promised tools,
// with the promised safety annotations.
func TestToolCatalogue(t *testing.T) {
	s := testServer()
	if len(s.Tools()) != len(wantTools) {
		t.Fatalf("the table holds %d tools, want %d", len(s.Tools()), len(wantTools))
	}
	for _, want := range wantTools {
		tool := s.tool(want.name)
		if tool == nil {
			t.Errorf("the tool %s is missing", want.name)
			continue
		}
		if tool.Annotations.DestructiveHint != want.destructive {
			t.Errorf("%s: destructiveHint is %v, want %v", want.name, tool.Annotations.DestructiveHint, want.destructive)
		}
		if want.destructive && tool.Annotations.ReadOnlyHint {
			t.Errorf("%s: a tool that changes state may not claim to be read-only", want.name)
		}
		if !want.destructive && !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s: a tool that only reads should say so", want.name)
		}
		if tool.Description == "" {
			t.Errorf("%s: the tool has no description", want.name)
		}
	}
}

// TestToolNamesAreUnique checks that no tool has two names.
func TestToolNamesAreUnique(t *testing.T) {
	s := testServer()
	seen := map[string]bool{}
	for _, tool := range s.Tools() {
		if seen[tool.Name] {
			t.Errorf("the tool %s appears twice", tool.Name)
		}
		seen[tool.Name] = true
	}
}

// TestToolSchemasAreUsable checks that every tool has a schema the protocol
// can carry.
func TestToolSchemasAreUsable(t *testing.T) {
	s := testServer()
	for _, tool := range s.Tools() {
		if tool.InputSchema["type"] != "object" {
			t.Errorf("%s: the schema is not an object schema", tool.Name)
		}
		properties, ok := tool.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Errorf("%s: the schema has no properties", tool.Name)
			continue
		}
		for name, property := range properties {
			described, ok := property.(map[string]any)
			if !ok {
				t.Errorf("%s: the property %s is not described", tool.Name, name)
				continue
			}
			if described["type"] == "" {
				t.Errorf("%s: the property %s has no type", tool.Name, name)
			}
			if described["description"] == "" {
				t.Errorf("%s: the property %s has no description", tool.Name, name)
			}
		}
		encoded, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Errorf("%s: the schema cannot be encoded: %v", tool.Name, err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Errorf("%s: the schema does not survive a round trip: %v", tool.Name, err)
		}
	}
}

// TestToolsDoNotChangeTheHost checks that no tool reaches past the daemon.
func TestToolsDoNotChangeTheHost(t *testing.T) {
	s := testServer()
	for _, tool := range s.Tools() {
		switch tool.Name {
		case "pqc_mode_set", "pqc_policy_reload", "pqc_ratchet_clear":
			continue
		}
		if tool.Annotations.DestructiveHint {
			t.Errorf("%s: a tool that only reads may not be destructive", tool.Name)
		}
	}
}

// TestPolicyCheckWithAFile checks that a policy file is compiled and
// described.
func TestPolicyCheckWithAFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "policy.toml")
	if err := os.WriteFile(path, []byte("mode = \"audit\"\n[[zones]]\nname = \"gov\"\naction = \"enforce\"\nsni = [\"*.gov\"]\n"), 0o600); err != nil {
		t.Fatalf("cannot write the policy: %v", err)
	}
	s := testServer()
	s.cfg.PolicyFile = path
	answer, err := policyCheckHandler(context.Background(), s, map[string]any{"path": path})
	if err != nil {
		t.Fatalf("the policy was refused: %v", err)
	}
	result := answer.(map[string]any)
	if result["valid"] != true {
		t.Errorf("valid: got %v, want true", result["valid"])
	}
	if result["mode"] != "audit" {
		t.Errorf("mode: got %v, want audit", result["mode"])
	}
	if result["zone_count"] != 1 {
		t.Errorf("zone_count: got %v, want 1", result["zone_count"])
	}
}

// TestPolicyCheckWithABrokenPolicy checks that a policy that cannot be
// compiled is reported.
func TestPolicyCheckWithABrokenPolicy(t *testing.T) {
	s := testServer()
	if _, err := policyCheckHandler(context.Background(), s, map[string]any{"text": "mode = \"wobble\"\n"}); err == nil {
		t.Fatal("the policy should have been refused")
	}
}

// TestPolicyCheckWithoutASource checks that the policy check asks for a
// policy.
func TestPolicyCheckWithoutASource(t *testing.T) {
	s := testServer()
	_, err := policyCheckHandler(context.Background(), s, map[string]any{})
	if err == nil {
		t.Fatal("the call should have failed")
	}
	if !strings.Contains(err.Error(), "path") {
		t.Errorf("error: got %q, want it to ask for a policy", err.Error())
	}
}

// TestDoctorWithoutADaemon checks that the host is described even when no
// daemon is running.
func TestDoctorWithoutADaemon(t *testing.T) {
	s := testServer()
	answer, err := doctorHandler(context.Background(), s, map[string]any{})
	if err != nil {
		t.Fatalf("the host was not described: %v", err)
	}
	result := answer.(map[string]any)
	if result["platform"] == "" {
		t.Error("the platform was not described")
	}
	if result["control_socket"] != s.cfg.ControlSocket {
		t.Errorf("control_socket: got %v, want %s", result["control_socket"], s.cfg.ControlSocket)
	}
	if result["daemon"] != false {
		t.Errorf("daemon: got %v, want false", result["daemon"])
	}
}

// TestProbeWithAnEndpointThatIsNotThere checks that a probe that cannot
// reach its endpoint says so.
func TestProbeWithAnEndpointThatIsNotThere(t *testing.T) {
	s := testServer()
	s.cfg.AllowPrivateProbe = true
	answer, err := probeHandler(context.Background(), s, map[string]any{"host": "127.0.0.1:1", "timeout": "1s"})
	if err != nil {
		t.Fatalf("the probe failed: %v", err)
	}
	result := answer.(map[string]any)
	if result["trust"] != "untrusted" {
		t.Errorf("the answer is not marked as untrusted: %v", result)
	}
	inner := result["data"].(map[string]any)
	if inner["error"] == nil {
		t.Errorf("the failure was not reported: %v", inner)
	}
}

// TestProbeWithABadTimeout checks that a timeout that is not a duration is
// refused.
func TestProbeWithABadTimeout(t *testing.T) {
	s := testServer()
	_, err := probeHandler(context.Background(), s, map[string]any{"host": "127.0.0.1:443", "timeout": "soon"})
	if err == nil {
		t.Fatal("the call should have failed")
	}
}

// TestPolicyCheckReportsAStrictZone checks that a zone that refuses what the
// daemon cannot judge is reported as such, with the warning about restarts,
// and that a zone that cannot be strict is refused.
func TestPolicyCheckReportsAStrictZone(t *testing.T) {
	s := testServer()
	text := "[[zones]]\nname = \"vault\"\naction = \"enforce\"\ncidrs = [\"10.1.0.0/16\"]\non_failure = \"block\"\n"
	answer, err := policyCheckHandler(context.Background(), s, map[string]any{"text": text})
	if err != nil {
		t.Fatalf("the policy was refused: %v", err)
	}
	result := answer.(map[string]any)
	zones := result["zones"].([]map[string]any)
	if zones[0]["on_failure"] != "block" {
		t.Errorf("the zone does not say it refuses what the daemon cannot judge: %v", zones[0])
	}
	if warnings, _ := result["warnings"].([]string); len(warnings) == 0 {
		t.Error("the answer carries no warning about the daemon being down")
	}
	bad := "[[zones]]\nname = \"vault\"\naction = \"enforce\"\nsni = [\"a.example\"]\non_failure = \"block\"\n"
	if _, err := policyCheckHandler(context.Background(), s, map[string]any{"text": bad}); err == nil {
		t.Error("a strict zone that matches by name was accepted")
	}
}
