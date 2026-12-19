// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

// Package e2e drives the whole product: this file walks a Model Context
// Protocol session against the built server, over the standard transport.
//
// The file carries the "mcp" and "e2e" build tags, so that it belongs to the
// end-to-end suite and is compiled only where the Model Context Protocol
// server is present.
package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
)

// TestMCPSession walks a session against the built server: the handshake,
// the tool table, a tool that only reads, a tool that changes the daemon's
// behaviour, and a call that is refused because the server is read-only.
func TestMCPSession(t *testing.T) {
	binary := serverBinary(t)
	socket := startControlServer(t)
	root := repositoryRoot(t)

	// The server refuses the state changing tools until the operator
	// allows them, so this one is started with the allowance.
	normal := startServer(t, binary, root, socket, map[string]string{"PQC_MCP_READ_ONLY": "false"})
	defer normal.close(t)

	var initialize struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Result  struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    struct {
				Tools map[string]any `json:"tools"`
			} `json:"capabilities"`
			ServerInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	normal.call(t, 1, "initialize", map[string]any{}, &initialize)
	if initialize.JSONRPC != "2.0" {
		t.Errorf("protocol: got %q, want 2.0", initialize.JSONRPC)
	}
	if initialize.Result.ProtocolVersion == "" {
		t.Error("the handshake did not name a protocol version")
	}
	if initialize.Result.ServerInfo.Name == "" {
		t.Error("the handshake did not name the server")
	}
	if initialize.Result.Capabilities.Tools == nil {
		t.Error("the handshake did not offer the tools")
	}

	var listed struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Description string         `json:"description"`
				InputSchema map[string]any `json:"inputSchema"`
				Annotations struct {
					DestructiveHint bool `json:"destructiveHint"`
					ReadOnlyHint    bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	normal.call(t, 2, "tools/list", map[string]any{}, &listed)
	if len(listed.Result.Tools) != 14 {
		t.Fatalf("the tool table holds %d tools, want 14", len(listed.Result.Tools))
	}
	names := map[string]bool{}
	destructive := map[string]bool{}
	for _, tool := range listed.Result.Tools {
		names[tool.Name] = true
		if tool.Annotations.DestructiveHint {
			destructive[tool.Name] = true
		}
		if tool.Description == "" {
			t.Errorf("%s: the tool has no description", tool.Name)
		}
		if tool.InputSchema == nil {
			t.Errorf("%s: the tool has no schema", tool.Name)
		}
	}
	for _, want := range []string{"pqc_status", "pqc_stats", "pqc_report", "pqc_mode_set", "pqc_doctor"} {
		if !names[want] {
			t.Errorf("the tool %s is missing", want)
		}
	}
	for _, want := range []string{"pqc_mode_set", "pqc_policy_reload", "pqc_ratchet_clear"} {
		if !destructive[want] {
			t.Errorf("%s: the tool should be marked as changing state", want)
		}
	}

	var status struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	normal.call(t, 3, "tools/call", map[string]any{
		"name":      "pqc_status",
		"arguments": map[string]any{},
	}, &status)
	if status.Result.IsError {
		t.Fatalf("the read-only tool failed: %v", status.Result)
	}
	if len(status.Result.Content) == 0 {
		t.Fatal("the read-only tool answered nothing")
	}
	if !strings.Contains(status.Result.Content[0].Text, "audit") {
		t.Errorf("the answer does not carry the status: %s", status.Result.Content[0].Text)
	}

	var changed struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	normal.call(t, 4, "tools/call", map[string]any{
		"name":      "pqc_mode_set",
		"arguments": map[string]any{"mode": "enforce"},
	}, &changed)
	if len(changed.Result.Content) == 0 {
		t.Fatal("the tool that changes state answered nothing")
	}
	if !strings.Contains(changed.Result.Content[0].Text, "enforce") {
		t.Errorf("the answer does not carry the mode: %s", changed.Result.Content[0].Text)
	}

	// The server that may change the daemon has to be told so: the server
	// refuses the state changing tools until the operator allows them.
	readOnly := startServer(t, binary, root, socket, map[string]string{"PQC_MCP_READ_ONLY": "true"})
	defer readOnly.close(t)

	var refused struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	readOnly.call(t, 1, "tools/call", map[string]any{
		"name":      "pqc_mode_set",
		"arguments": map[string]any{"mode": "enforce"},
	}, &refused)
	if refused.Error == nil {
		t.Fatal("the call should have been refused")
	}
	if !strings.Contains(refused.Error.Message, "read-only") {
		t.Errorf("error: got %q, want it to say the server is read-only", refused.Error.Message)
	}
}

// serverProcess is a running Model Context Protocol server.
type serverProcess struct {
	command *exec.Cmd
	input   io.WriteCloser
	output  *bufio.Reader
	logs    *strings.Builder
}

// startServer starts the built server over the standard transport.
func startServer(t *testing.T, binary, root, socket string, environment map[string]string) *serverProcess {
	t.Helper()
	command := exec.Command(binary, "mcp")
	command.Dir = root
	command.Env = append(os.Environ(),
		"PQC_MCP_CONTROL_SOCKET="+socket,
	)
	for name, value := range environment {
		command.Env = append(command.Env, name+"="+value)
	}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatalf("cannot open the input of the server: %v", err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatalf("cannot open the output of the server: %v", err)
	}
	logs := &strings.Builder{}
	command.Stderr = logs
	if err := command.Start(); err != nil {
		t.Fatalf("cannot start the server: %v", err)
	}
	return &serverProcess{
		command: command,
		input:   input,
		output:  bufio.NewReader(output),
		logs:    logs,
	}
}

// call sends one request and reads the answer.
func (p *serverProcess) call(t *testing.T, id int, method string, params map[string]any, answer any) {
	t.Helper()
	request := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		request["params"] = params
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("cannot write the request: %v", err)
	}
	if _, err := p.input.Write(append(encoded, '\n')); err != nil {
		t.Fatalf("cannot send the request: %v", err)
	}
	type answerLine struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   json.RawMessage `json:"error"`
	}
	lines := make(chan string, 1)
	go func() {
		line, err := p.output.ReadString('\n')
		if err != nil && line == "" {
			lines <- ""
			return
		}
		lines <- strings.TrimSpace(line)
	}()
	var line string
	select {
	case line = <-lines:
	case <-time.After(30 * time.Second):
		t.Fatalf("the server did not answer the call to %s:\n%s", method, p.logs.String())
	}
	if line == "" {
		t.Fatalf("the server closed the connection during the call to %s:\n%s", method, p.logs.String())
	}
	if err := json.Unmarshal([]byte(line), answer); err != nil {
		t.Fatalf("the answer to %s is not JSON: %v\n%s", method, err, line)
	}
}

// close stops the server.
func (p *serverProcess) close(t *testing.T) {
	t.Helper()
	p.input.Close()
	p.command.Process.Kill()
	p.command.Wait()
}

// startControlServer starts a control plane on a socket in a temporary
// directory and returns its path.
func startControlServer(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.sock")
	server := control.NewServer(path, controlHandler{})
	if err := server.Listen(); err != nil {
		t.Fatalf("cannot start the control server: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	return path
}

// controlHandler answers the questions the server asks.
type controlHandler struct{}

// Handle answers one control request.
func (controlHandler) Handle(request control.Request) control.Response {
	switch request.Command {
	case "status":
		return control.Response{OK: true, Data: map[string]any{
			"version": "1.0.0",
			"mode":    "audit",
			"zones":   2,
			"uptime":  "1m",
		}}
	case "mode.get":
		return control.Response{OK: true, Data: map[string]any{"mode": "audit"}}
	case "mode.set":
		return control.Response{OK: true, Data: map[string]any{"mode": request.Mode}}
	case "stats":
		return control.Response{OK: true, Data: map[string]any{"flows_seen": 12}}
	case "report":
		return control.Response{OK: true, Data: []map[string]any{{"key": "curl", "flows": 12}}}
	case "ratchet.list", "ratchet.export":
		return control.Response{OK: true, Data: []map[string]any{{"sni": "example.com"}}}
	case "ratchet.clear":
		return control.Response{OK: true}
	case "policy.reload":
		return control.Response{OK: true, Data: map[string]any{"mode": "audit", "zones": 2}}
	case "cbom.export":
		return control.Response{OK: true, Data: map[string]any{"bomFormat": "CycloneDX"}}
	default:
		return control.Response{OK: false, Error: fmt.Sprintf("unknown command %q", request.Command)}
	}
}

// repositoryRoot returns the root of the checkout.
func repositoryRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("cannot find the root of the checkout: %v", err)
	}
	return root
}

// binaryName gives a program the name it is run under on this platform.
//
// Windows will not run a program whose name carries no extension, so the
// extension is added there.
func binaryName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// serverBinary returns the built server, and builds it when the build
// script has not done it already.
func serverBinary(t *testing.T) string {
	t.Helper()
	if path := os.Getenv("PQC_NETGATE_MCP_BIN"); path != "" {
		return path
	}
	root := repositoryRoot(t)
	candidate := filepath.Join(root, "dist", "pqc-netgate")
	if carriesMCPServer(t, candidate) {
		return candidate
	}
	built := filepath.Join(t.TempDir(), binaryName("pqc-netgate"))
	command := exec.Command("go", "build", "-tags", "mcp", "-o", built, "./cmd/pqc-netgate")
	command.Dir = root
	command.Env = append(os.Environ(), "GOMAXPROCS=2")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("cannot build the server: %v\n%s", err, output)
	}
	return built
}

// carriesMCPServer says whether a binary was built with the Model Context
// Protocol server in it.
func carriesMCPServer(t *testing.T, path string) bool {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		return false
	}
	command := exec.Command(path, "mcp", "--list-tools")
	output, err := command.CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(output), "pqc_status")
}
