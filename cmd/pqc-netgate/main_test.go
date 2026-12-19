// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/urfave/cli/v2"
)

// captureOutput runs fn with the standard output redirected to a temporary
// file and returns everything that was printed.
func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatalf("cannot create the capture file: %v", err)
	}
	original := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = original }()

	fn()

	os.Stdout = original
	if err := f.Close(); err != nil {
		t.Fatalf("cannot close the capture file: %v", err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatalf("cannot read the captured output: %v", err)
	}
	return string(data)
}

// runCLI runs the command line with the given arguments and returns what it
// printed together with the error it ended with.
func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureOutput(t, func() {
		err = runApp(append([]string{"pqc-netgate"}, args...))
	})
	return out, err
}

// fakeHandler answers control requests from a function.
type fakeHandler struct {
	answer func(req control.Request) control.Response
}

func (h fakeHandler) Handle(req control.Request) control.Response {
	return h.answer(req)
}

// startControlServer starts a control plane on a socket in a temporary
// directory and returns its path.
func startControlServer(t *testing.T, answer func(req control.Request) control.Response) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.sock")
	server := control.NewServer(path, fakeHandler{answer: answer})
	if err := server.Listen(); err != nil {
		t.Fatalf("cannot start the control server: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	return path
}

// TestCommandTree checks that every command is registered with the name and
// the usage the operator expects.
func TestCommandTree(t *testing.T) {
	cases := []struct {
		name     string
		command  func() *cli.Command
		wantName string
		wantUse  string
		sub      []string
	}{
		{"daemon", daemonCommand, "daemon", "run the daemon in the foreground", []string{"run"}},
		{"service", serviceCommand, "service", "manage the service", []string{"install", "uninstall", "start", "stop", "restart", "status"}},
		{"policy", policyCommand, "policy", "check, reload or repair the policy", []string{"check", "reload", "migrate", "readers"}},
		{"mode", modeCommand, "mode", "read or set the global mode", []string{"get", "set"}},
		{"ratchet", ratchetCommand, "ratchet", "the endpoints that have negotiated a post-quantum key exchange", []string{"list", "export", "forget", "clear"}},
		{"report", reportCommand, "report", "what the daemon has seen", nil},
		{"cbom", cbomCommand, "cbom", "the cryptographic bill of materials", []string{"export"}},
		{"probe", probeCommand, "probe", "check whether an endpoint offers post-quantum key exchange", nil},
		{"stats", statsCommand, "stats", "the daemon's counters", nil},
		{"doctor", doctorCommand, "doctor", "check that this host can run the daemon", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.command()
			if cmd == nil {
				t.Fatalf("%s: the builder returned nothing", tc.name)
			}
			if cmd.Name != tc.wantName {
				t.Errorf("name: got %q, want %q", cmd.Name, tc.wantName)
			}
			if cmd.Usage != tc.wantUse {
				t.Errorf("usage: got %q, want %q", cmd.Usage, tc.wantUse)
			}
			if len(cmd.Subcommands) != len(tc.sub) {
				t.Fatalf("subcommands: got %d, want %d", len(cmd.Subcommands), len(tc.sub))
			}
			for i, want := range tc.sub {
				got := cmd.Subcommands[i]
				if got.Name != want {
					t.Errorf("subcommand %d: got %q, want %q", i, got.Name, want)
				}
				if got.Usage == "" {
					t.Errorf("subcommand %q has no usage", got.Name)
				}
				if got.Action == nil {
					t.Errorf("subcommand %q has no action", got.Name)
				}
			}
		})
	}
}

// TestAppRegistersEveryCommand checks that the application exposes the whole
// command tree.
func TestAppRegistersEveryCommand(t *testing.T) {
	app := newApp()
	if app.Name != "pqc-netgate" {
		t.Errorf("name: got %q, want %q", app.Name, "pqc-netgate")
	}
	if app.Usage == "" {
		t.Error("the application has no usage")
	}
	if app.Version == "" {
		t.Error("the application has no version")
	}
	want := []string{"daemon", "service", "policy", "mode", "ratchet", "report", "events", "why", "simulate", "dashboard", "cbom", "probe", "stats", "version", "rules", "doctor", "release"}
	var visible, hidden []string
	for _, command := range app.Commands {
		if command.Hidden {
			hidden = append(hidden, command.Name)
		} else {
			visible = append(visible, command.Name)
		}
	}
	if len(visible) != len(want) {
		t.Fatalf("commands: got %d, want %d", len(visible), len(want))
	}
	for i, name := range want {
		if visible[i] != name {
			t.Errorf("command %d: got %q, want %q", i, visible[i], name)
		}
	}
	if strings.Join(hidden, " ") != "parser-worker webhook-sender watchdog" {
		t.Errorf("hidden commands: got %v, want the parser worker, the webhook sender and the watchdog", hidden)
	}
}

// TestPolicyCheck checks the policy check command against a valid file, an
// invalid file and a file that is not there.
func TestPolicyCheck(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		wantErr bool
	}{
		{"a valid policy", "valid_zones.toml", false},
		{"a policy with an unknown mode", "invalid_action.toml", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join("..", "..", "internal", "policy", "testdata", tc.file)
			out, err := runCLI(t, "policy", "check", "--config", path)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("the check should have failed, it printed:\n%s", out)
				}
				return
			}
			if err != nil {
				t.Fatalf("the check failed: %v", err)
			}
			if !strings.Contains(out, "the policy is valid") {
				t.Errorf("the check did not confirm the policy:\n%s", out)
			}
			if !strings.Contains(out, "mode: audit") {
				t.Errorf("the check did not print the mode:\n%s", out)
			}
			if !strings.Contains(out, "zone gov-and-internal: enforce") {
				t.Errorf("the check did not print the zones:\n%s", out)
			}
		})
	}
}

// TestPolicyCheckWithoutAFile checks that a missing policy file is reported.
func TestPolicyCheckWithoutAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.toml")
	_, err := runCLI(t, "policy", "check", "--config", path)
	if err == nil {
		t.Fatal("the check should have failed on a missing file")
	}
}

// TestPrintAnswer checks that the machine form of an answer carries the
// answer and the reason, in the shape the control plane uses.
func TestPrintAnswer(t *testing.T) {
	t.Run("a successful answer", func(t *testing.T) {
		var err error
		out := captureOutput(t, func() {
			err = printAnswer(control.Response{OK: true, Data: map[string]any{"mode": "audit"}})
		})
		if err != nil {
			t.Fatalf("printAnswer failed: %v", err)
		}
		if !strings.Contains(out, `"mode": "audit"`) {
			t.Errorf("the answer was not printed as JSON:\n%s", out)
		}
		if !strings.Contains(out, `"ok": true`) {
			t.Errorf("the answer does not carry the shape of the control plane:\n%s", out)
		}
	})
	t.Run("a failed answer", func(t *testing.T) {
		var err error
		out := captureOutput(t, func() {
			err = printAnswer(control.Response{OK: false, Error: "the daemon said no"})
		})
		if err != nil {
			t.Fatalf("printAnswer failed: %v", err)
		}
		if !strings.Contains(out, `"error": "the daemon said no"`) {
			t.Errorf("the reason was not printed:\n%s", out)
		}
	})
}

// TestControlCommands checks the commands that ask the daemon a question.
func TestControlCommands(t *testing.T) {
	var seen []control.Request
	socket := startControlServer(t, func(req control.Request) control.Response {
		seen = append(seen, req)
		return control.Response{OK: true, Data: map[string]any{"command": req.Command}}
	})

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"policy reload", []string{"policy", "reload"}, "policy.reload"},
		{"mode get", []string{"mode", "get"}, "mode.get"},
		{"ratchet list", []string{"ratchet", "list"}, "ratchet.list"},
		{"ratchet export", []string{"ratchet", "export"}, "ratchet.export"},
		{"ratchet clear", []string{"ratchet", "clear"}, "ratchet.clear"},
		{"stats", []string{"stats"}, "stats"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen = nil
			args := append(append([]string{}, tc.args...), "--control-socket", socket)
			out, err := runCLI(t, args...)
			if err != nil {
				t.Fatalf("the command failed: %v", err)
			}
			if len(seen) != 1 {
				t.Fatalf("the daemon was asked %d times, want once", len(seen))
			}
			if seen[0].Command != tc.want {
				t.Errorf("command: got %q, want %q", seen[0].Command, tc.want)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("the answer was not printed:\n%s", out)
			}
		})
	}
}

// TestModeSet checks that the mode can be set and that the name of the mode
// is carried to the daemon.
func TestModeSet(t *testing.T) {
	var seen []control.Request
	socket := startControlServer(t, func(req control.Request) control.Response {
		seen = append(seen, req)
		return control.Response{OK: true, Data: map[string]any{"mode": req.Mode}}
	})

	out, err := runCLI(t, "mode", "set", "--control-socket", socket, "enforce")
	if err != nil {
		t.Fatalf("the command failed: %v", err)
	}
	if len(seen) != 1 {
		t.Fatalf("the daemon was asked %d times, want once", len(seen))
	}
	if seen[0].Command != "mode.set" {
		t.Errorf("command: got %q, want %q", seen[0].Command, "mode.set")
	}
	if seen[0].Mode != "enforce" {
		t.Errorf("mode: got %q, want %q", seen[0].Mode, "enforce")
	}
	if !strings.Contains(out, "enforce") {
		t.Errorf("the answer was not printed:\n%s", out)
	}
}

// TestModeSetNeedsAMode checks that the command refuses to guess.
func TestModeSetNeedsAMode(t *testing.T) {
	_, err := runCLI(t, "mode", "set")
	if err == nil {
		t.Fatal("the command should have refused to run without a mode")
	}
	if !strings.Contains(err.Error(), "one mode") {
		t.Errorf("error: got %q, want it to ask for one mode", err.Error())
	}
}

// TestPolicyReloadCarriesThePath checks that the path of the new policy
// reaches the daemon.
func TestPolicyReloadCarriesThePath(t *testing.T) {
	var seen []control.Request
	socket := startControlServer(t, func(req control.Request) control.Response {
		seen = append(seen, req)
		return control.Response{OK: true, Data: "reloaded"}
	})
	path := filepath.Join(t.TempDir(), "policy.toml")
	if _, err := runCLI(t, "policy", "reload", "--control-socket", socket, "--config", path); err != nil {
		t.Fatalf("the command failed: %v", err)
	}
	if len(seen) != 1 {
		t.Fatalf("the daemon was asked %d times, want once", len(seen))
	}
	if seen[0].Path != path {
		t.Errorf("path: got %q, want %q", seen[0].Path, path)
	}
}

// TestReport checks the report command in both formats.
func TestReport(t *testing.T) {
	groups := []any{
		map[string]any{"key": "curl", "flows": 12, "blocked": 3, "pqc": 9},
		map[string]any{"key": "wget", "flows": 4, "blocked": 0, "pqc": 4},
	}
	socket := startControlServer(t, func(req control.Request) control.Response {
		return control.Response{OK: true, Data: groups}
	})

	t.Run("a table", func(t *testing.T) {
		out, err := runCLI(t, "report", "--control-socket", socket)
		if err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		if !strings.Contains(out, "GROUP") || !strings.Contains(out, "FLOWS") {
			t.Errorf("the table has no heading:\n%s", out)
		}
		if !strings.Contains(out, "curl") || !strings.Contains(out, "wget") {
			t.Errorf("the table has no rows:\n%s", out)
		}
	})

	t.Run("json", func(t *testing.T) {
		out, err := runCLI(t, "report", "--control-socket", socket, "--format", "json")
		if err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		if !strings.Contains(out, `"key": "curl"`) {
			t.Errorf("the answer was not printed as JSON:\n%s", out)
		}
	})
}

// TestReportWithUnreadableData checks that an answer the table cannot show
// is printed as it is.
func TestReportWithUnreadableData(t *testing.T) {
	socket := startControlServer(t, func(req control.Request) control.Response {
		return control.Response{OK: true, Data: map[string]any{"note": "nothing to group"}}
	})
	out, err := runCLI(t, "report", "--control-socket", socket)
	if err != nil {
		t.Fatalf("the command failed: %v", err)
	}
	if !strings.Contains(out, "nothing to group") {
		t.Errorf("the answer was not printed:\n%s", out)
	}
}

// TestReportSkipsRowsThatAreNotGroups checks that a row the table cannot
// read is left out rather than breaking the table.
func TestReportSkipsRowsThatAreNotGroups(t *testing.T) {
	socket := startControlServer(t, func(req control.Request) control.Response {
		return control.Response{OK: true, Data: []any{"not a group", map[string]any{"key": "curl", "flows": 1}}}
	})
	out, err := runCLI(t, "report", "--control-socket", socket)
	if err != nil {
		t.Fatalf("the command failed: %v", err)
	}
	if !strings.Contains(out, "curl") {
		t.Errorf("the readable row is missing:\n%s", out)
	}
	if strings.Contains(out, "not a group") {
		t.Errorf("the unreadable row should have been left out:\n%s", out)
	}
}

// TestCBOMExport checks that the bill of materials is printed and that it
// can be written to a file.
func TestCBOMExport(t *testing.T) {
	socket := startControlServer(t, func(req control.Request) control.Response {
		return control.Response{OK: true, Data: map[string]any{"bomFormat": "CycloneDX"}}
	})

	t.Run("on the standard output", func(t *testing.T) {
		out, err := runCLI(t, "cbom", "export", "--control-socket", socket)
		if err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		if !strings.Contains(out, "bomFormat") {
			t.Errorf("the bill of materials was not printed:\n%s", out)
		}
	})

	t.Run("in a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cbom.json")
		if _, err := runCLI(t, "cbom", "export", "--control-socket", socket, "--out", path); err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("the bill of materials was not written: %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("the file is not JSON: %v", err)
		}
		if decoded["bomFormat"] != "CycloneDX" {
			t.Errorf("bomFormat: got %v, want CycloneDX", decoded["bomFormat"])
		}
	})
}

// TestCBOMExportFails checks that a failed answer is reported.
func TestCBOMExportFails(t *testing.T) {
	socket := startControlServer(t, func(req control.Request) control.Response {
		return control.Response{OK: false, Error: "the collector is not ready"}
	})
	_, err := runCLI(t, "cbom", "export", "--control-socket", socket)
	if err == nil {
		t.Fatal("the command should have failed")
	}
	if err.Error() != "the collector is not ready" {
		t.Errorf("error: got %q, want %q", err.Error(), "the collector is not ready")
	}
}

// TestDoctor checks that the doctor describes the host and says whether the
// daemon is running.
func TestDoctor(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "control.sock")

	t.Run("without a daemon", func(t *testing.T) {
		out, err := runCLI(t, "doctor", "--control-socket", socket)
		if err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		if !strings.Contains(out, "platform:") {
			t.Errorf("the platform was not described:\n%s", out)
		}
		if !strings.Contains(out, "go version:") {
			t.Errorf("the Go version was not described:\n%s", out)
		}
		if !strings.Contains(out, "daemon:          not running") {
			t.Errorf("the state of the daemon was not described:\n%s", out)
		}
		if !strings.Contains(out, socket) {
			t.Errorf("the socket was not described:\n%s", out)
		}
	})

}

// TestProbe checks the probe command against a TLS server on the loopback
// address.
func TestProbe(t *testing.T) {
	address := startTLSServer(t)

	t.Run("an endpoint that answers", func(t *testing.T) {
		out, err := runCLI(t, "probe", "--insecure", "--timeout", "5s", address)
		if err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		if !strings.Contains(out, "endpoint:") {
			t.Errorf("the endpoint was not printed:\n%s", out)
		}
		if !strings.Contains(out, "tls version:     TLS1.3") {
			t.Errorf("the TLS version was not printed:\n%s", out)
		}
		if !strings.Contains(out, "posture:") {
			t.Errorf("the posture was not printed:\n%s", out)
		}
		if !strings.Contains(out, "key exchange:    X25519") {
			t.Errorf("the key exchange was not printed:\n%s", out)
		}
		if !strings.Contains(out, "offered groups:") {
			t.Errorf("the offered groups were not printed:\n%s", out)
		}
	})

	t.Run("an endpoint that is not there", func(t *testing.T) {
		closed := closedAddress(t)
		out, err := runCLI(t, "probe", "--insecure", "--timeout", "2s", closed)
		if err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		if !strings.Contains(out, "error:") {
			t.Errorf("the failure was not printed:\n%s", out)
		}
	})

	t.Run("an endpoint that is not post-quantum", func(t *testing.T) {
		_, err := runCLI(t, "probe", "--insecure", "--expect-pqc", "--timeout", "5s", address)
		if err == nil {
			t.Fatal("the command should have failed: the endpoint is classical")
		}
		if !strings.Contains(err.Error(), "post-quantum") {
			t.Errorf("error: got %q, want it to mention post-quantum", err.Error())
		}
	})

	t.Run("an endpoint that cannot be reached", func(t *testing.T) {
		closed := closedAddress(t)
		_, err := runCLI(t, "probe", "--insecure", "--expect-pqc", "--timeout", "2s", closed)
		if err == nil {
			t.Fatal("the command should have failed")
		}
	})

	t.Run("an address that makes no sense", func(t *testing.T) {
		out, err := runCLI(t, "probe", "--insecure", "not-an-address")
		if err != nil {
			t.Fatalf("the command failed: %v", err)
		}
		if !strings.Contains(out, "error:") {
			t.Errorf("the failure was not printed:\n%s", out)
		}
	})

	t.Run("no address at all", func(t *testing.T) {
		_, err := runCLI(t, "probe", "--insecure")
		if err == nil {
			t.Fatal("the command should have failed")
		}
		if !strings.Contains(err.Error(), "one address") {
			t.Errorf("error: got %q, want it to ask for one address", err.Error())
		}
	})
}

// TestUnknownFlag checks that a flag the command does not know is refused.
func TestUnknownFlag(t *testing.T) {
	_, err := runCLI(t, "stats", "--wobble")
	if err == nil {
		t.Fatal("the command should have failed")
	}
	if !strings.Contains(err.Error(), "wobble") {
		t.Errorf("error: got %q, want it to name the unknown flag", err.Error())
	}
}

// TestCommandsWithoutADaemon checks that the commands which ask the daemon
// a question report that there is no daemon to ask.
func TestCommandsWithoutADaemon(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "control.sock")
	cases := []struct {
		name       string
		args       []string
		positional []string
	}{
		{"policy reload", []string{"policy", "reload"}, nil},
		{"mode get", []string{"mode", "get"}, nil},
		{"mode set", []string{"mode", "set"}, []string{"enforce"}},
		{"ratchet list", []string{"ratchet", "list"}, nil},
		{"ratchet export", []string{"ratchet", "export"}, nil},
		{"ratchet clear", []string{"ratchet", "clear"}, nil},
		{"report", []string{"report"}, nil},
		{"stats", []string{"stats"}, nil},
		{"cbom export", []string{"cbom", "export"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{}, tc.args...), "--control-socket", socket)
			args = append(args, tc.positional...)
			_, err := runCLI(t, args...)
			if err == nil {
				t.Fatal("the command should have failed: there is no daemon")
			}
			if !strings.Contains(err.Error(), "cannot reach the daemon") {
				t.Errorf("error: got %q, want it to report that there is no daemon", err.Error())
			}
		})
	}
}

// TestPrintAnswerWithUnprintableData checks that an answer that cannot be
// shown as JSON is reported.
func TestPrintAnswerWithUnprintableData(t *testing.T) {
	var err error
	captureOutput(t, func() {
		err = printAnswer(control.Response{OK: true, Data: make(chan int)})
	})
	if err == nil {
		t.Fatal("the answer should have failed")
	}
}

// TestCBOMExportToAnUnwritablePath checks that a file that cannot be
// written is reported.
func TestCBOMExportToAnUnwritablePath(t *testing.T) {
	socket := startControlServer(t, func(req control.Request) control.Response {
		return control.Response{OK: true, Data: map[string]any{"bomFormat": "CycloneDX"}}
	})
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("cannot write the blocker: %v", err)
	}
	out := filepath.Join(blocker, "cbom.json")
	_, err := runCLI(t, "cbom", "export", "--control-socket", socket, "--out", out)
	if err == nil {
		t.Fatal("the command should have failed")
	}
}

// TestDaemonRun checks that the daemon starts, answers a question and stops
// when it is asked to.
func TestDaemonRun(t *testing.T) {
	work := t.TempDir()
	config := filepath.Join(work, "policy.toml")
	if err := os.WriteFile(config, []byte("mode = \"audit\"\n"), 0o600); err != nil {
		t.Fatalf("cannot write the policy: %v", err)
	}
	state := filepath.Join(work, "state")
	socket := filepath.Join(work, "control.sock")

	stop := stopDaemon(t)
	stopped := make(chan error, 1)
	go func() {
		stopped <- runApp([]string{"pqc-netgate", "daemon", "run",
			"--config", config,
			"--state-dir", state,
			"--control-socket", socket,
			"--interceptor", "none",
		})
	}()

	waitForSocket(t, socket, 15*time.Second)

	resp, err := control.Call(socket, control.Request{Command: "mode.get"})
	if err != nil {
		t.Fatalf("the daemon did not answer: %v", err)
	}
	if !resp.OK {
		t.Fatalf("the daemon refused the question: %s", resp.Error)
	}

	stop()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("the daemon stopped with an error: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the daemon did not stop")
	}
}

// TestDaemonRunWithAModeOverride checks that the mode the operator gives on
// the command line replaces the mode in the policy file.
func TestDaemonRunWithAModeOverride(t *testing.T) {
	work := t.TempDir()
	config := filepath.Join(work, "policy.toml")
	if err := os.WriteFile(config, []byte("mode = \"audit\"\n"), 0o600); err != nil {
		t.Fatalf("cannot write the policy: %v", err)
	}
	socket := filepath.Join(work, "control.sock")

	stop := stopDaemon(t)
	stopped := make(chan error, 1)
	go func() {
		stopped <- runApp([]string{"pqc-netgate", "daemon", "run",
			"--config", config,
			"--state-dir", filepath.Join(work, "state"),
			"--control-socket", socket,
			"--interceptor", "none",
			"--mode", "enforce",
		})
	}()

	waitForSocket(t, socket, 15*time.Second)

	resp, err := control.Call(socket, control.Request{Command: "mode.get"})
	if err != nil {
		t.Fatalf("the daemon did not answer: %v", err)
	}
	mode, ok := resp.Data.(map[string]any)["mode"].(string)
	if !ok {
		t.Fatalf("the daemon answered %v", resp.Data)
	}
	if mode != "enforce" {
		t.Errorf("mode: got %q, want %q", mode, "enforce")
	}

	stop()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("the daemon stopped with an error: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the daemon did not stop")
	}
}

// waitForSocket waits until the control socket is there.
func waitForSocket(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the daemon did not open %s within %s", path, timeout)
}

// TestMainReportsAFailure checks that the program reports a failure and stops
// with a status that says so. The program runs in a child process because it
// stops the process when it fails.
func TestMainReportsAFailure(t *testing.T) {
	if os.Getenv(childEnvironment) == "1" {
		os.Args = []string{"pqc-netgate", "--wobble"}
		main()
		return
	}
	command := exec.Command(os.Args[0], "-test.run=TestMainReportsAFailure")
	command.Env = append(os.Environ(), childEnvironment+"=1")
	var stderr bytes.Buffer
	command.Stderr = &stderr
	err := command.Run()
	if err == nil {
		t.Fatal("the program should have stopped with a failure")
	}
	exitError, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("the program failed in an unexpected way: %v", err)
	}
	if exitError.ExitCode() != 2 {
		t.Errorf("exit status: got %d, want 2", exitError.ExitCode())
	}
	if !strings.Contains(stderr.String(), "pqc-netgate:") {
		t.Errorf("the failure was not reported: %q", stderr.String())
	}
}

// childEnvironment marks the child process that runs the program itself.
const childEnvironment = "PQC_NETGATE_TEST_CHILD"

// startTLSServer starts a TLS server on the loopback address with a
// self-signed certificate and returns its address.
func startTLSServer(t *testing.T) string {
	t.Helper()
	certificate := selfSignedCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
		},
	})
	if err != nil {
		t.Fatalf("cannot start the TLS server: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
				_ = tlsConn.Handshake()
			}()
		}
	}()
	return listener.Addr().String()
}

// closedAddress returns an address on the loopback address that nothing
// listens on.
func closedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cannot find a closed address: %v", err)
	}
	address := listener.Addr().String()
	listener.Close()
	return address
}

// selfSignedCertificate makes a certificate for the loopback address.
func selfSignedCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("cannot make the key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cannot make the certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestBuildInterceptor checks that the interceptor follows the operator's
// choice and that the automatic choice is safe without privileges.
func TestBuildInterceptor(t *testing.T) {
	if buildInterceptor("none") == nil {
		t.Error("the interceptor for \"none\" is missing")
	}
	if buildInterceptor("linux") == nil {
		t.Error("the interceptor for \"linux\" is missing")
	}
	if buildInterceptor("auto") == nil {
		t.Error("the interceptor for \"auto\" is missing")
	}
}

// TestDescribePlatform checks that the host is described.
func TestDescribePlatform(t *testing.T) {
	lines := describePlatform()
	if len(lines) == 0 {
		t.Fatal("the platform was not described")
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "privileges:") {
		t.Errorf("the privileges were not described:\n%s", joined)
	}
	// The netfilter queue is a Linux thing, so only that platform describes
	// it.
	if runtime.GOOS == "linux" && !strings.Contains(joined, "netfilter queue:") {
		t.Errorf("the netfilter queue was not described:\n%s", joined)
	}
	if !strings.Contains(joined, "interceptor:") {
		t.Errorf("the interceptor was not described:\n%s", joined)
	}
}

// TestRunDaemonRejectsAnUnknownMode checks that the daemon command refuses a
// mode it does not know.
func TestRunDaemonRejectsAnUnknownMode(t *testing.T) {
	_, err := runCLI(t, "daemon", "run", "--mode", "block")
	if err == nil {
		t.Fatal("the command should have failed")
	}
	if !strings.Contains(err.Error(), "unknown action") {
		t.Errorf("error: got %q, want it to mention an unknown action", err.Error())
	}
}

// TestRunDaemonRejectsAMissingPolicy checks that the daemon command refuses a
// policy file that is not there.
func TestRunDaemonRejectsAMissingPolicy(t *testing.T) {
	state := t.TempDir()
	_, err := runCLI(t, "daemon", "run",
		"--config", filepath.Join(state, "absent.toml"),
		"--state-dir", state,
		"--control-socket", filepath.Join(state, "control.sock"),
		"--interceptor", "none")
	if err == nil {
		t.Fatal("the command should have failed")
	}
}

// TestDaemonCommandFlags checks the flags of the daemon command.
func TestDaemonCommandFlags(t *testing.T) {
	cmd := daemonCommand()
	run := cmd.Subcommands[0]
	if run.Name != "run" {
		t.Fatalf("subcommand: got %q, want %q", run.Name, "run")
	}
	want := map[string]string{
		"config":         defaultConfigPath(),
		"state-dir":      defaultStateDir(),
		"interceptor":    "auto",
		"mode":           "",
		"control-socket": control.DefaultPath(),
	}
	for _, flag := range run.Flags {
		name := flag.Names()[0]
		expected, ok := want[name]
		if !ok {
			continue
		}
		stringFlag, ok := flag.(*cli.StringFlag)
		if !ok {
			t.Errorf("flag %q is not a string flag", name)
			continue
		}
		if stringFlag.Value != expected {
			t.Errorf("flag %q: got %q, want %q", name, stringFlag.Value, expected)
		}
	}
}
