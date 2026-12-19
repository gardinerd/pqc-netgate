// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/daemon"
)

// runCLIWithCode runs the command line and returns what it printed, the
// error it ended with and the status the program would stop with.
func runCLIWithCode(t *testing.T, args ...string) (string, error, int) {
	t.Helper()
	var err error
	out := captureOutput(t, func() {
		err = runApp(append([]string{"pqc-netgate"}, args...))
	})
	return out, err, exitCodeOf(err)
}

// answerData is the data the fake daemon answers with.
func answerData(req control.Request) any {
	switch req.Command {
	case "report":
		return []any{map[string]any{"key": "curl", "flows": 3, "blocked": 0, "pqc": 3}}
	case "report.summary":
		summary := daemon.Summary{
			Window: daemon.Window{
				Start: time.Now().UTC().Add(-time.Hour),
				End:   time.Now().UTC(),
				Label: "1h",
			},
			FlowsSeen:          3,
			FlowsAllowed:       3,
			ClassicalOnlyFlows: 1,
			TopPrograms:        []daemon.ProgramFigure{{Process: "curl", Flows: 3, ClassicalFlows: 1}},
			BlastRadius:        []daemon.BlastRadius{{Process: "curl", Flows: 3, Destinations: 2}},
			Coverage:           daemon.Coverage{Surface: daemon.SurfaceCovered},
			PolicyLoadedAt:     time.Now().UTC(),
			PolicyAge:          "1h0m0s",
		}
		encoded, err := json.Marshal(summary)
		if err != nil {
			return map[string]any{}
		}
		var data map[string]any
		if err := json.Unmarshal(encoded, &data); err != nil {
			return map[string]any{}
		}
		return data
	case "ratchet.clear":
		return nil
	case "mode.set":
		return map[string]any{"mode": req.Mode}
	case "ratchet.list", "ratchet.export":
		return []any{map[string]any{
			"sni":                     "payments.example",
			"dst_ip":                  "203.0.113.10",
			"key_exchange_group_name": "X25519MLKEM768",
			"last_seen":               "2026-12-11T17:41:55Z",
		}}
	case "stats":
		return map[string]any{
			"flows_seen":     3,
			"flows_allowed":  3,
			"flows_blocked":  0,
			"flows_shed":     0,
			"pqc_flows":      2,
			"events_written": 3,
			"events_dropped": 0,
			"parse_errors":   0,
			"policy_reloads": 1,
		}
	case "cbom.export":
		return map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.6",
			"metadata": map[string]any{
				"timestamp": "2026-12-11T18:11:24Z",
				"component": map[string]any{
					"name": "pqc-netgate",
					"properties": []any{
						map[string]any{"name": "pqc-netgate:surface", "value": daemon.SurfaceCovered},
					},
				},
			},
		}
	default:
		return map[string]any{"mode": "audit", "zones": 1}
	}
}

// fakeDaemon starts a control plane that answers every question.
func fakeDaemon(t *testing.T) string {
	t.Helper()
	return startControlServer(t, func(req control.Request) control.Response {
		return control.Response{OK: true, Data: answerData(req)}
	})
}

// decodeAnswer reads the answer the command line printed.
func decodeAnswer(t *testing.T, out string) map[string]any {
	t.Helper()
	var answer map[string]any
	if err := json.Unmarshal([]byte(out), &answer); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%s", err, out)
	}
	return answer
}

// TestEveryCommandAnswersInJSON checks the machine form of each command's
// answer.
func TestEveryCommandAnswersInJSON(t *testing.T) {
	socket := fakeDaemon(t)
	policy := filepath.Join("..", "..", "internal", "policy", "testdata", "valid_zones.toml")

	cases := []struct {
		name string
		args []string
		// socket says that the command takes the control socket.
		socket bool
		// data says that the answer carries data.
		data bool
	}{
		{"policy check", []string{"policy", "check", "--config", policy}, false, true},
		{"policy reload", []string{"policy", "reload"}, true, true},
		{"mode get", []string{"mode", "get"}, true, true},
		{"mode set", []string{"mode", "set", "enforce"}, true, true},
		{"ratchet list", []string{"ratchet", "list"}, true, true},
		{"ratchet export", []string{"ratchet", "export"}, true, true},
		{"ratchet clear", []string{"ratchet", "clear"}, true, false},
		{"report", []string{"report"}, true, true},
		{"cbom export", []string{"cbom", "export"}, true, true},
		{"stats", []string{"stats"}, true, true},
		{"doctor", []string{"doctor"}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{}, tc.args...)
			if tc.socket {
				args = append(args, "--control-socket", socket)
			}
			args = append(args, "--format", "json")
			out, _, code := runCLIWithCode(t, args...)
			if code != ExitOK {
				t.Fatalf("the command failed with %d:\n%s", code, out)
			}
			answer := decodeAnswer(t, out)
			if ok, _ := answer["ok"].(bool); !ok {
				t.Errorf("the answer is not marked good:\n%s", out)
			}
			if _, ok := answer["data"]; ok != tc.data {
				t.Errorf("the answer carries data: got %t, want %t:\n%s", ok, tc.data, out)
			}
		})
	}
}

// TestTheReportAnswersInTheSummaryForm checks the one screen form of the
// report.
func TestTheReportAnswersInTheSummaryForm(t *testing.T) {
	socket := fakeDaemon(t)
	out, _, code := runCLIWithCode(t, "report", "--control-socket", socket, "--format", "summary")
	if code != ExitOK {
		t.Fatalf("the command failed with %d:\n%s", code, out)
	}
	for _, want := range []string{
		"flows seen:", "flows allowed:", "flows blocked:", "flows shed:",
		"classical only flows:", "pinned endpoints:", "parse errors:",
		"events dropped:", "policy age:", "top programs by classical flows",
		"blast radius", "coverage",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the summary does not carry %q:\n%s", want, out)
		}
	}
}

// TestTheExitCodesAreTheOnesTheTableSays checks each of the four codes.
func TestTheExitCodesAreTheOnesTheTableSays(t *testing.T) {
	socket := fakeDaemon(t)
	absent := filepath.Join(t.TempDir(), "absent.sock")

	t.Run("the answer is good", func(t *testing.T) {
		_, _, code := runCLIWithCode(t, "stats", "--control-socket", socket)
		if code != ExitOK {
			t.Errorf("exit code: got %d, want %d", code, ExitOK)
		}
	})

	t.Run("the answer is negative", func(t *testing.T) {
		broken := filepath.Join("..", "..", "internal", "policy", "testdata", "invalid_action.toml")
		_, _, code := runCLIWithCode(t, "policy", "check", "--config", broken)
		if code != ExitNegative {
			t.Errorf("exit code: got %d, want %d", code, ExitNegative)
		}
	})

	t.Run("the daemon says no", func(t *testing.T) {
		refusing := startControlServer(t, func(req control.Request) control.Response {
			return control.Response{OK: false, Error: "the policy is invalid"}
		})
		_, err, code := runCLIWithCode(t, "policy", "reload", "--control-socket", refusing)
		if code != ExitNegative {
			t.Errorf("exit code: got %d, want %d", code, ExitNegative)
		}
		if err == nil || !strings.Contains(err.Error(), "the policy is invalid") {
			t.Errorf("the reason was not given: %v", err)
		}
	})

	t.Run("the command was used wrongly", func(t *testing.T) {
		_, _, code := runCLIWithCode(t, "mode", "set")
		if code != ExitUsage {
			t.Errorf("exit code: got %d, want %d", code, ExitUsage)
		}
	})

	t.Run("the flag is not known", func(t *testing.T) {
		_, _, code := runCLIWithCode(t, "stats", "--wobble")
		if code != ExitUsage {
			t.Errorf("exit code: got %d, want %d", code, ExitUsage)
		}
	})

	t.Run("the format is not known", func(t *testing.T) {
		_, _, code := runCLIWithCode(t, "stats", "--control-socket", socket, "--format", "wobble")
		if code != ExitUsage {
			t.Errorf("exit code: got %d, want %d", code, ExitUsage)
		}
	})

	t.Run("the daemon cannot be reached", func(t *testing.T) {
		_, err, code := runCLIWithCode(t, "stats", "--control-socket", absent)
		if code != ExitUnavailable {
			t.Errorf("exit code: got %d, want %d", code, ExitUnavailable)
		}
		if err == nil || !strings.Contains(err.Error(), "cannot reach the daemon") {
			t.Errorf("the reason was not given: %v", err)
		}
	})
}

// TestTheTableFormStillWorks checks that the human form of each command
// still says what it says.
func TestTheTableFormStillWorks(t *testing.T) {
	socket := fakeDaemon(t)
	policy := filepath.Join("..", "..", "internal", "policy", "testdata", "valid_zones.toml")

	cases := []struct {
		name   string
		args   []string
		socket bool
		want   []string
	}{
		{"policy check", []string{"policy", "check", "--config", policy}, false, []string{"the policy is valid", "mode: audit"}},
		{"policy reload", []string{"policy", "reload"}, true, []string{"mode: audit"}},
		{"mode get", []string{"mode", "get"}, true, []string{"mode: audit"}},
		{"mode set", []string{"mode", "set", "enforce"}, true, []string{"mode: enforce"}},
		{"ratchet list", []string{"ratchet", "list"}, true, []string{"SERVER NAME", "payments.example", "X25519MLKEM768"}},
		{"ratchet export", []string{"ratchet", "export"}, true, []string{"SERVER NAME", "payments.example"}},
		{"ratchet clear", []string{"ratchet", "clear"}, true, []string{"the pinned endpoints were forgotten"}},
		{"report", []string{"report"}, true, []string{"GROUP", "FLOWS", "curl"}},
		{"cbom export", []string{"cbom", "export"}, true, []string{"bomFormat"}},
		{"stats", []string{"stats"}, true, []string{"flows_seen", "flows_allowed"}},
		{"doctor", []string{"doctor"}, true, []string{"platform:", "daemon:", "The exit codes are:"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{}, tc.args...)
			if tc.socket {
				args = append(args, "--control-socket", socket)
			}
			out, _, code := runCLIWithCode(t, args...)
			if code != ExitOK {
				t.Fatalf("the command failed with %d:\n%s", code, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("the answer does not carry %q:\n%s", want, out)
				}
			}
		})
	}
}

// TestTheProbeAnswersInJSON checks the machine form of a probe.
func TestTheProbeAnswersInJSON(t *testing.T) {
	address := startTLSServer(t)
	out, _, code := runCLIWithCode(t, "probe", "--insecure", "--format", "json", address)
	if code != ExitOK {
		t.Fatalf("the command failed with %d:\n%s", code, out)
	}
	answer := decodeAnswer(t, out)
	data, ok := answer["data"].(map[string]any)
	if !ok {
		t.Fatalf("the answer carries no data:\n%s", out)
	}
	if data["endpoint"] != address {
		t.Errorf("endpoint: got %v, want %v", data["endpoint"], address)
	}
	if _, ok := data["post_quantum"]; !ok {
		t.Errorf("the answer does not say whether the endpoint was post-quantum:\n%s", out)
	}
	if _, ok := data["reachable"]; !ok {
		t.Errorf("the answer does not say whether the endpoint was reached:\n%s", out)
	}
}

// TestTheProbeFailsOnAnEndpointThatIsNotThere checks the code for an
// endpoint that could not be reached.
func TestTheProbeFailsOnAnEndpointThatIsNotThere(t *testing.T) {
	closed := closedAddress(t)
	_, _, code := runCLIWithCode(t, "probe", "--insecure", "--expect-pqc", "--timeout", "2s", closed)
	if code != ExitUnavailable {
		t.Errorf("exit code: got %d, want %d", code, ExitUnavailable)
	}
}

// TestTheProbeFailsOnAnEndpointThatIsClassical checks the code for an
// endpoint that answered without a post-quantum key exchange.
func TestTheProbeFailsOnAnEndpointThatIsClassical(t *testing.T) {
	address := startTLSServer(t)
	_, err, code := runCLIWithCode(t, "probe", "--insecure", "--expect-pqc", "--timeout", "5s", address)
	if code != ExitNegative {
		t.Errorf("exit code: got %d, want %d", code, ExitNegative)
	}
	if err == nil || !strings.Contains(err.Error(), "post-quantum") {
		t.Errorf("the reason was not given: %v", err)
	}
}

// TestTheExitCodeTableIsInOnePlace checks that the codes the program uses
// are the ones it publishes.
func TestTheExitCodeTableIsInOnePlace(t *testing.T) {
	want := map[int]string{
		ExitOK:          "the command ran and the answer is good",
		ExitNegative:    "the command ran and the answer is negative",
		ExitUsage:       "the command was used wrongly",
		ExitUnavailable: "the daemon or the endpoint could not be reached",
	}
	if len(exitCodes) != len(want) {
		t.Fatalf("the table has %d rows, want %d", len(exitCodes), len(want))
	}
	for _, e := range exitCodes {
		meaning, ok := want[e.Code]
		if !ok {
			t.Errorf("the table has a code that is not one of the four: %d", e.Code)
			continue
		}
		if e.What != meaning {
			t.Errorf("code %d: got %q, want %q", e.Code, e.What, meaning)
		}
	}
}

// TestTheBillOfMaterialsIsStillWrittenToAFile checks that the export keeps
// its file form.
func TestTheBillOfMaterialsIsStillWrittenToAFile(t *testing.T) {
	socket := fakeDaemon(t)
	path := filepath.Join(t.TempDir(), "cbom.json")
	_, _, code := runCLIWithCode(t, "cbom", "export", "--control-socket", socket, "--out", path)
	if code != ExitOK {
		t.Fatalf("the command failed with %d", code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the document was not written: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("the file is not JSON: %v", err)
	}
	if document["bomFormat"] != "CycloneDX" {
		t.Errorf("bomFormat: got %v, want CycloneDX", document["bomFormat"])
	}
}
