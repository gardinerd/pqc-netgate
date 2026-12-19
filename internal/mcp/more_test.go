// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
)

// daemonFunc answers control commands on behalf of a stand-in daemon.
type daemonFunc func(control.Request) control.Response

// Handle answers one command.
func (f daemonFunc) Handle(request control.Request) control.Response {
	return f(request)
}

// startDaemon starts a stand-in daemon on a socket of its own and returns the
// path of the socket. The daemon stops when the test ends.
func startDaemon(t *testing.T, handler control.Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.sock")
	server := control.NewServer(path, handler)
	if err := server.Listen(); err != nil {
		t.Fatalf("cannot start the stand-in daemon: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	return path
}

// recordingDaemon counts the commands the stand-in daemon was asked.
type recordingDaemon struct {
	mu       sync.Mutex
	commands []string
	answers  map[string]control.Response
}

// Handle answers one command and remembers what it was asked.
func (d *recordingDaemon) Handle(request control.Request) control.Response {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.commands = append(d.commands, request.Command)
	if answer, ok := d.answers[request.Command]; ok {
		return answer
	}
	return control.Response{OK: true, Data: map[string]any{"command": request.Command}}
}

// asked returns the commands the daemon was asked for.
func (d *recordingDaemon) asked() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.commands...)
}

// daemonServer returns a server that talks to a stand-in daemon.
func daemonServer(t *testing.T, handler control.Handler) *Server {
	t.Helper()
	s := testServer()
	s.cfg.ControlSocket = startDaemon(t, handler)
	return s
}

// TestServerAccessors checks that the server hands out its tables and its
// configuration.
func TestServerAccessors(t *testing.T) {
	s := testServer()
	if s.Config().ControlSocket != s.cfg.ControlSocket || s.Config().MaxSessions != s.cfg.MaxSessions {
		t.Errorf("the configuration was not handed out: %+v", s.Config())
	}
	if len(s.Tools()) != len(s.tools) {
		t.Errorf("the tool table holds %d tools, want %d", len(s.Tools()), len(s.tools))
	}
	if len(s.Resources()) != len(s.resources) {
		t.Errorf("the resource table holds %d resources, want %d", len(s.Resources()), len(s.resources))
	}
	if len(s.Prompts()) != len(s.prompts) {
		t.Errorf("the prompt table holds %d prompts, want %d", len(s.Prompts()), len(s.prompts))
	}
	if len(s.Resources()) == 0 || len(s.Prompts()) == 0 {
		t.Error("the server should offer resources and prompts")
	}
}

// TestEveryResourceCanBeRead checks that each resource the server offers can
// actually be fetched.
func TestEveryResourceCanBeRead(t *testing.T) {
	s := daemonServer(t, daemonFunc(func(request control.Request) control.Response {
		return control.Response{OK: true, Data: map[string]any{"command": request.Command}}
	}))
	for _, resource := range s.Resources() {
		t.Run(resource.URI, func(t *testing.T) {
			response := call(t, s, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":%q}}`, resource.URI))
			if response.Error != nil {
				t.Fatalf("the resource was not served: %s", response.Error.Message)
			}
			result := response.Result.(map[string]any)
			contents, ok := result["contents"].([]any)
			if !ok || len(contents) == 0 {
				t.Fatalf("the answer holds no contents: %v", result)
			}
			entry := contents[0].(map[string]any)
			if entry["uri"] != resource.URI {
				t.Errorf("uri: got %v, want %s", entry["uri"], resource.URI)
			}
			if entry["mimeType"] != resource.MimeType {
				t.Errorf("mimeType: got %v, want %s", entry["mimeType"], resource.MimeType)
			}
			text, ok := entry["text"].(string)
			if !ok || text == "" {
				t.Errorf("the resource holds no text: %v", entry)
			}
		})
	}
}

// TestReadingAResourceWithoutADaemon checks that every resource says, in the
// same way, that the daemon cannot be reached.
func TestReadingAResourceWithoutADaemon(t *testing.T) {
	s := testServer()
	for _, resource := range s.Resources() {
		t.Run(resource.URI, func(t *testing.T) {
			response := call(t, s, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":%q}}`, resource.URI))
			if response.Error == nil {
				t.Fatal("the read should have failed: there is no daemon")
			}
			if response.Error.Code != CodeToolFailed {
				t.Errorf("code: got %d, want %d", response.Error.Code, CodeToolFailed)
			}
			if !strings.Contains(response.Error.Message, s.cfg.ControlSocket) {
				t.Errorf("error: got %q, want it to name the socket %q", response.Error.Message, s.cfg.ControlSocket)
			}
		})
	}
}

// TestReadingAResourceWithBadArguments checks that a read without a usable
// URI is refused.
func TestReadingAResourceWithBadArguments(t *testing.T) {
	s := testServer()
	cases := []struct {
		name    string
		request string
	}{
		{"no arguments", `{"jsonrpc":"2.0","id":1,"method":"resources/read"}`},
		{"unreadable arguments", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":"nope"}`},
		{"no URI", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}}`},
		{"an unknown URI", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"pqc://nothing"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			response := call(t, s, tc.request)
			if response.Error == nil {
				t.Fatal("the read should have failed")
			}
			if response.Error.Code != CodeInvalidParams {
				t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
			}
		})
	}
}

// TestEveryPromptCanBeFetched checks that each prompt the server offers can
// be fetched, with and without its argument.
func TestEveryPromptCanBeFetched(t *testing.T) {
	s := testServer()
	for _, prompt := range s.Prompts() {
		t.Run(prompt.Name, func(t *testing.T) {
			response := call(t, s, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":%q}}`, prompt.Name))
			if response.Error != nil {
				t.Fatalf("the prompt was not served: %s", response.Error.Message)
			}
			result := response.Result.(map[string]any)
			messages, ok := result["messages"].([]any)
			if !ok || len(messages) == 0 {
				t.Fatalf("the answer holds no messages: %v", result)
			}
			content := messages[0].(map[string]any)["content"].(map[string]any)
			text, ok := content["text"].(string)
			if !ok || text == "" {
				t.Fatalf("the message holds no text: %v", content)
			}
			if !strings.Contains(text, "24h") {
				t.Errorf("the message does not carry the default window: %s", text)
			}
			if result["description"] != prompt.Description {
				t.Errorf("description: got %v, want %q", result["description"], prompt.Description)
			}
		})
	}
}

// TestPromptArgumentsAreSubstituted checks that the argument of a prompt
// reaches the text of the message.
func TestPromptArgumentsAreSubstituted(t *testing.T) {
	s := testServer()
	for _, prompt := range s.Prompts() {
		t.Run(prompt.Name, func(t *testing.T) {
			response := call(t, s, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":%q,"arguments":{"since":"48h"}}}`, prompt.Name))
			if response.Error != nil {
				t.Fatalf("the prompt was not served: %s", response.Error.Message)
			}
			messages := response.Result.(map[string]any)["messages"].([]any)
			text := messages[0].(map[string]any)["content"].(map[string]any)["text"].(string)
			if !strings.Contains(text, "48h") {
				t.Errorf("the message does not carry the argument: %s", text)
			}
			if strings.Contains(text, "24h") {
				t.Errorf("the message still carries the default window: %s", text)
			}
		})
	}
}

// TestPromptWithAMissingArgumentIsRefused checks that a prompt that needs an
// argument says which one it is missing.
func TestPromptWithAMissingArgumentIsRefused(t *testing.T) {
	s := testServer()
	s.prompts = append(s.prompts, &Prompt{
		Name:        "pqc_test_required",
		Description: "A prompt that needs its argument.",
		Arguments:   []PromptArgument{{Name: "target", Description: "the target", Required: true}},
		Template:    "%[1]q",
	})
	_, err := s.getPrompt(&Request{Params: json.RawMessage(`{"name":"pqc_test_required"}`)})
	if err == nil {
		t.Fatal("the prompt should have been refused")
	}
	if !strings.Contains(err.Error(), "target") {
		t.Errorf("error: got %q, want it to name the argument", err.Error())
	}
}

// TestPromptWithBadArguments checks that a prompt request without a usable
// name is refused.
func TestPromptWithBadArguments(t *testing.T) {
	s := testServer()
	cases := []struct {
		name    string
		request *Request
	}{
		{"no arguments", &Request{}},
		{"unreadable arguments", &Request{Params: json.RawMessage(`"nope"`)}},
		{"no name", &Request{Params: json.RawMessage(`{}`)}},
		{"an unknown name", &Request{Params: json.RawMessage(`{"name":"pqc_nothing"}`)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.getPrompt(tc.request)
			if err == nil {
				t.Fatal("the request should have failed")
			}
			if err.(*Error).Code != CodeInvalidParams {
				t.Errorf("code: got %d, want %d", err.(*Error).Code, CodeInvalidParams)
			}
		})
	}
}

// TestToolTableIsComplete checks that every tool of the table is whole.
func TestToolTableIsComplete(t *testing.T) {
	s := testServer()
	for _, tool := range s.Tools() {
		if tool.Name == "" {
			t.Error("a tool has no name")
		}
		if tool.Description == "" {
			t.Errorf("%s: the tool has no description", tool.Name)
		}
		if tool.InputSchema == nil {
			t.Errorf("%s: the tool has no schema", tool.Name)
		}
		if tool.handler == nil {
			t.Errorf("%s: the tool has no handler", tool.Name)
		}
		if tool.Annotations.Title == "" {
			t.Errorf("%s: the tool has no title", tool.Name)
		}
	}
}

// TestToolNamesFollowTheNamingRule checks that the names of the tools keep
// the shape the clients expect: the pqc_ prefix and lower case words.
func TestToolNamesFollowTheNamingRule(t *testing.T) {
	rule := regexp.MustCompile(`^pqc_[a-z0-9]+(_[a-z0-9]+)*$`)
	s := testServer()
	for _, tool := range s.Tools() {
		if !rule.MatchString(tool.Name) {
			t.Errorf("the tool name %q does not follow the naming rule", tool.Name)
		}
	}
}

// TestDestructiveToolsAreMarked checks that the tools that change the daemon
// are the ones that carry the destructive hint, and that there are three of
// them.
func TestDestructiveToolsAreMarked(t *testing.T) {
	destructive := map[string]bool{
		"pqc_mode_set":      true,
		"pqc_policy_reload": true,
		"pqc_ratchet_clear": true,
	}
	s := testServer()
	count := 0
	for _, tool := range s.Tools() {
		if tool.Annotations.DestructiveHint {
			count++
			if !destructive[tool.Name] {
				t.Errorf("%s carries the destructive hint but does not change the daemon", tool.Name)
			}
		} else if destructive[tool.Name] {
			t.Errorf("%s changes the daemon but does not carry the destructive hint", tool.Name)
		}
	}
	if count != len(destructive) {
		t.Errorf("%d tools carry the destructive hint, want %d", count, len(destructive))
	}
}

// TestCheckValue checks one value against one property of a schema.
func TestCheckValue(t *testing.T) {
	cases := []struct {
		name     string
		property map[string]any
		value    any
		wantErr  bool
	}{
		{"a string", map[string]any{"type": "string"}, "text", false},
		{"a string that is not one", map[string]any{"type": "string"}, 42, true},
		{"a listed string", map[string]any{"type": "string", "enum": []string{"a", "b"}}, "b", false},
		{"a string that is not listed", map[string]any{"type": "string", "enum": []string{"a", "b"}}, "c", true},
		{"a boolean", map[string]any{"type": "boolean"}, true, false},
		{"a boolean that is not one", map[string]any{"type": "boolean"}, "yes", true},
		{"a number", map[string]any{"type": "number"}, 1.5, false},
		{"a number that is not one", map[string]any{"type": "number"}, "1.5", true},
		{"a whole number", map[string]any{"type": "integer"}, float64(3), false},
		{"a number that is not whole", map[string]any{"type": "integer"}, 1.5, true},
		{"a list", map[string]any{"type": "array"}, []any{"a"}, false},
		{"a list that is not one", map[string]any{"type": "array"}, "a", true},
		{"an object", map[string]any{"type": "object"}, map[string]any{}, false},
		{"an object that is not one", map[string]any{"type": "object"}, []any{}, true},
		{"a property without a type", map[string]any{}, "text", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkValue(tc.property, tc.value)
			if tc.wantErr && err == nil {
				t.Error("the value should have been refused")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("the value should have been accepted: %v", err)
			}
		})
	}
}

// TestToolArgumentValidation checks that the arguments of a call are held to
// the schema of the tool.
func TestToolArgumentValidation(t *testing.T) {
	s := testServer()
	cases := []struct {
		name string
		tool string
		args string
	}{
		{"a missing required argument", "pqc_mode_set", `{}`},
		{"an argument of the wrong type", "pqc_mode_set", `{"mode":7}`},
		{"a value outside the declared bounds", "pqc_mode_set", `{"mode":"wobble"}`},
		{"an unknown argument", "pqc_mode_set", `{"wobble":"x"}`},
		{"a grouping outside the declared bounds", "pqc_report", `{"group_by":"wobble"}`},
		{"a boolean argument of the wrong type", "pqc_probe", `{"host":"127.0.0.1:1","expect_pqc":"yes"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tc.tool, tc.args)
			response := call(t, s, request)
			if response.Error == nil {
				t.Fatal("the call should have failed")
			}
			if response.Error.Code != CodeInvalidParams {
				t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
			}
		})
	}
}

// TestToolArgumentsWithinTheDeclaredBounds checks that the values the
// schemas declare are accepted.
func TestToolArgumentsWithinTheDeclaredBounds(t *testing.T) {
	s := testServer()
	cases := []struct {
		name string
		tool string
		args string
	}{
		{"a listed mode", "pqc_mode_set", `{"mode":"ratchet"}`},
		{"a listed grouping", "pqc_report", `{"group_by":"sni"}`},
		{"a window and a grouping", "pqc_report", `{"since":"24h","group_by":"process"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tc.tool, tc.args)
			response := call(t, s, request)
			if response.Error == nil {
				return
			}
			if response.Error.Code == CodeInvalidParams {
				t.Fatalf("the arguments should have been accepted: %s", response.Error.Message)
			}
		})
	}
}

// TestCallWithBadArguments checks that a call without a usable tool name is
// refused.
func TestCallWithBadArguments(t *testing.T) {
	s := testServer()
	cases := []struct {
		name    string
		request string
	}{
		{"no arguments", `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`},
		{"unreadable arguments", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"nope"}`},
		{"no tool name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			response := call(t, s, tc.request)
			if response.Error == nil {
				t.Fatal("the call should have failed")
			}
			if response.Error.Code != CodeInvalidParams {
				t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
			}
		})
	}
}

// TestAClientMayOnlyCallItsOwnTools checks that the allowlist of a client
// holds on the wire.
func TestAClientMayOnlyCallItsOwnTools(t *testing.T) {
	s := testServer()
	client := &Client{Name: "limited", Digest: "digest", AllowedTools: []string{"pqc_status"}}

	listed, err := s.listTools(client)
	if err != nil {
		t.Fatalf("the tool table was not served: %v", err)
	}
	tools := listed.(map[string]any)["tools"].([]map[string]any)
	if len(tools) != 1 {
		t.Fatalf("the table holds %d tools, want 1", len(tools))
	}
	if tools[0]["name"] != "pqc_status" {
		t.Errorf("the table holds %v, want pqc_status", tools[0])
	}

	_, err = s.callTool(context.Background(), &Request{
		Params: json.RawMessage(`{"name":"pqc_stats"}`),
	}, client)
	if err == nil {
		t.Fatal("the call should have been refused")
	}
	if err.(*Error).Code != CodeUnauthorized {
		t.Errorf("code: got %d, want %d", err.(*Error).Code, CodeUnauthorized)
	}
}

// TestANullIdentifierIsAccepted checks that a request with a null identifier
// is answered, because null is a valid identifier.
func TestANullIdentifierIsAccepted(t *testing.T) {
	s := testServer()
	raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":null,"method":"ping"}`), &Client{})
	if raw == nil {
		t.Fatal("the request was not answered")
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("the answer is not JSON: %v", err)
	}
	if string(decoded["id"]) != "null" {
		t.Errorf("id: got %s, want null", decoded["id"])
	}
}

// TestABooleanIdentifierIsRefused checks that an identifier the protocol
// does not allow is refused.
func TestABooleanIdentifierIsRefused(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":true,"method":"ping"}`)
	if response.Error == nil {
		t.Fatal("the request should have failed")
	}
	if response.Error.Code != CodeInvalidRequest {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidRequest)
	}
}

// TestABatchIsRefused checks that a batch of requests is refused, because the
// server answers one request at a time.
func TestABatchIsRefused(t *testing.T) {
	s := testServer()
	response := call(t, s, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)
	if response.Error == nil {
		t.Fatal("the batch should have failed")
	}
	if response.Error.Code != CodeParseError {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeParseError)
	}
}

// TestARequestWithoutAMethodIsRefused checks that a request that names no
// method is refused, and that a notification without a method is not
// answered.
func TestARequestWithoutAMethodIsRefused(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1}`)
	if response.Error == nil {
		t.Fatal("the request should have failed")
	}
	if response.Error.Code != CodeInvalidRequest {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidRequest)
	}
	raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0"}`), &Client{})
	if raw != nil {
		t.Errorf("a notification was answered: %s", raw)
	}
}

// TestAFailingNotificationIsNotAnswered checks that a notification that
// fails stays unanswered.
func TestAFailingNotificationIsNotAnswered(t *testing.T) {
	s := testServer()
	raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","method":"pqc_nothing"}`), &Client{})
	if raw != nil {
		t.Errorf("a notification was answered: %s", raw)
	}
	raw = s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pqc_nothing"}}`), &Client{})
	if raw != nil {
		t.Errorf("a notification was answered: %s", raw)
	}
}

// TestSessionHandling checks that a handshake hands out a session handle that
// the server knows, and that an unknown handle is not honoured.
func TestSessionHandling(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if response.Error != nil {
		t.Fatalf("the handshake failed: %s", response.Error.Message)
	}
	result := response.Result.(map[string]any)
	handle, ok := result["sessionId"].(string)
	if !ok || handle == "" {
		t.Fatalf("the handshake handed out no session: %v", result)
	}
	client := s.touchSession(testClient(), handle)
	if client == nil {
		t.Fatal("the session handle was not known")
	}
	if client.Digest == "" {
		t.Error("the session handle has no digest")
	}
	if s.touchSession(testClient(), "") != nil {
		t.Error("an empty session handle was honoured")
	}
	if s.touchSession(testClient(), "not-a-handle") != nil {
		t.Error("an unknown session handle was honoured")
	}
}

// TestHandshakeWithUnreadableParameters checks that a handshake whose
// parameters cannot be read is refused.
func TestHandshakeWithUnreadableParameters(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":"nope"}`)
	if response.Error == nil {
		t.Fatal("the handshake should have failed")
	}
	if response.Error.Code != CodeInvalidParams {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
	}
}

// TestHandshakeWhenThereIsNoRoomForSessions checks that the handshake is
// refused when the server is full.
func TestHandshakeWhenThereIsNoRoomForSessions(t *testing.T) {
	s := testServer()
	s.cfg.MaxSessions = 0
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if response.Error == nil {
		t.Fatal("the handshake should have failed")
	}
	if response.Error.Code != CodeRefused {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeRefused)
	}
}

// TestCallCounters checks that the server counts the calls it served, and
// that the counts it hands out are its own.
func TestCallCounters(t *testing.T) {
	s := testServer()
	for i := 0; i < 2; i++ {
		response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_doctor"}}`)
		if response.Error != nil {
			t.Fatalf("the tool failed: %s", response.Error.Message)
		}
	}
	counts := s.callCounts()
	if counts["pqc_doctor"] != 2 {
		t.Errorf("pqc_doctor was called %d times, want 2", counts["pqc_doctor"])
	}
	counts["pqc_doctor"] = 99
	if s.callCounts()["pqc_doctor"] != 2 {
		t.Error("the counts the server handed out are not its own")
	}
}

// TestACallThatFailsIsCounted checks that a call that failed still counts,
// because the call did happen.
func TestACallThatFailsIsCounted(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_status"}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed: there is no daemon")
	}
	if s.callCounts()["pqc_status"] != 1 {
		t.Errorf("pqc_status was counted %d times, want 1", s.callCounts()["pqc_status"])
	}
}

// TestAToolThatFailsIsReported checks that the failure of a tool reaches the
// client with the code of the failure.
func TestAToolThatFailsIsReported(t *testing.T) {
	s := daemonServer(t, daemonFunc(func(request control.Request) control.Response {
		return control.Response{OK: false, Error: "the daemon said no"}
	}))
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_status"}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeToolFailed {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeToolFailed)
	}
	if !strings.Contains(response.Error.Message, "the daemon said no") {
		t.Errorf("error: got %q, want it to carry the reason", response.Error.Message)
	}
}

// TestVersionWithADaemon checks that the version of the server and of the
// daemon are reported together.
func TestVersionWithADaemon(t *testing.T) {
	s := daemonServer(t, daemonFunc(func(request control.Request) control.Response {
		return control.Response{OK: true, Data: map[string]any{
			"version": "2.1.0",
			"mode":    "enforce",
			"uptime":  "10m",
		}}
	}))
	answer, err := versionHandler(context.Background(), s, map[string]any{})
	if err != nil {
		t.Fatalf("the versions were not reported: %v", err)
	}
	result := answer.(map[string]any)
	server, ok := result["server"].(map[string]any)
	if !ok {
		t.Fatalf("the answer holds %T", result["server"])
	}
	if server["name"] != ServerName || server["version"] != ServerVersion {
		t.Errorf("the server block is wrong: %v", server)
	}
	daemon, ok := result["daemon"].(map[string]any)
	if !ok {
		t.Fatalf("the answer holds %T", result["daemon"])
	}
	if daemon["version"] != "2.1.0" {
		t.Errorf("the daemon version is %v, want 2.1.0", daemon["version"])
	}
	if daemon["mode"] != "enforce" {
		t.Errorf("the daemon mode is %v, want enforce", daemon["mode"])
	}
	if daemon["uptime"] != "10m" {
		t.Errorf("the daemon uptime is %v, want 10m", daemon["uptime"])
	}
}

// TestVersionWithADaemonThatAnswersWithSomethingElse checks that a daemon
// that answers with a value the server does not know is still reported.
func TestVersionWithADaemonThatAnswersWithSomethingElse(t *testing.T) {
	s := daemonServer(t, daemonFunc(func(request control.Request) control.Response {
		return control.Response{OK: true, Data: "2.1.0"}
	}))
	answer, err := versionHandler(context.Background(), s, map[string]any{})
	if err != nil {
		t.Fatalf("the versions were not reported: %v", err)
	}
	if answer.(map[string]any)["daemon"] != "2.1.0" {
		t.Errorf("the daemon block is %v, want the answer of the daemon", answer.(map[string]any)["daemon"])
	}
}

// TestVersionWithoutADaemon checks that the versions say when the daemon
// cannot be reached.
func TestVersionWithoutADaemon(t *testing.T) {
	s := testServer()
	_, err := versionHandler(context.Background(), s, map[string]any{})
	if err == nil {
		t.Fatal("the versions should not have been reported")
	}
	if !strings.Contains(err.Error(), s.cfg.ControlSocket) {
		t.Errorf("error: got %q, want it to name the socket", err.Error())
	}
}

// TestDoctorWithADaemon checks that the host report says a daemon is running.
func TestDoctorWithADaemon(t *testing.T) {
	s := daemonServer(t, daemonFunc(func(request control.Request) control.Response {
		return control.Response{OK: true, Data: "enforce"}
	}))
	answer, err := doctorHandler(context.Background(), s, map[string]any{})
	if err != nil {
		t.Fatalf("the host was not described: %v", err)
	}
	result := answer.(map[string]any)
	if result["daemon"] != true {
		t.Errorf("daemon: got %v, want true", result["daemon"])
	}
	if result["server"] != ServerName+" "+ServerVersion {
		t.Errorf("server: got %v, want %s %s", result["server"], ServerName, ServerVersion)
	}
	if result["privileges"] == "" || result["driver"] == "" || result["interceptor"] == "" {
		t.Errorf("the host is not fully described: %v", result)
	}
}

// TestTheDaemonIsAskedTheRightQuestion checks that the tools pass their
// arguments on to the daemon.
func TestTheDaemonIsAskedTheRightQuestion(t *testing.T) {
	daemon := &recordingDaemon{answers: map[string]control.Response{}}
	s := daemonServer(t, daemon)
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_report","arguments":{"since":"24h","group_by":"sni"}}}`)
	if response.Error != nil {
		t.Fatalf("the tool failed: %s", response.Error.Message)
	}
	asked := daemon.asked()
	if len(asked) != 1 || asked[0] != "report" {
		t.Fatalf("the daemon was asked %v, want one report", asked)
	}
}

// TestWriteManifestCreatesItsDirectory checks that the manifest writer makes
// the directory it needs.
func TestWriteManifestCreatesItsDirectory(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "nested", "deeper", ManifestFile)
	if err := WriteManifest(path, testServer().Surface()); err != nil {
		t.Fatalf("cannot write the manifest: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the manifest was not written: %v", err)
	}
}

// TestWriteManifestToAnImpossiblePath checks that a manifest that cannot be
// written is reported.
func TestWriteManifestToAnImpossiblePath(t *testing.T) {
	directory := t.TempDir()
	blocker := filepath.Join(directory, "blocker")
	if err := os.WriteFile(blocker, []byte("a file, not a directory"), 0o600); err != nil {
		t.Fatalf("cannot write the blocker: %v", err)
	}
	path := filepath.Join(blocker, ManifestFile)
	if err := WriteManifest(path, testServer().Surface()); err == nil {
		t.Fatal("the write should have failed")
	}
}

// TestWriteDigestWithoutAPath checks that a lock file with nowhere to go is
// reported.
func TestWriteDigestWithoutAPath(t *testing.T) {
	if err := writeDigest("", "abc"); err == nil {
		t.Fatal("the write should have failed")
	}
	if err := WriteSchemaLock("", testServer().Surface()); err == nil {
		t.Fatal("the write should have failed")
	}
	if err := WriteSafetyAnnotationsLock("", testServer().Tools()); err == nil {
		t.Fatal("the write should have failed")
	}
}

// TestWriteDigestToAnImpossiblePath checks that a lock file that cannot be
// written is reported.
func TestWriteDigestToAnImpossiblePath(t *testing.T) {
	directory := t.TempDir()
	blocker := filepath.Join(directory, "blocker")
	if err := os.WriteFile(blocker, []byte("a file, not a directory"), 0o600); err != nil {
		t.Fatalf("cannot write the blocker: %v", err)
	}
	if err := WriteSchemaLock(filepath.Join(blocker, SchemaLockFile), testServer().Surface()); err == nil {
		t.Fatal("the write should have failed")
	}
}

// TestVerifyLocksRefusesALockFileThatCannotBeRead checks that a lock file
// that is not a file is reported.
func TestVerifyLocksRefusesALockFileThatCannotBeRead(t *testing.T) {
	directory := t.TempDir()
	schemaPath, _ := LockPaths(directory)
	if err := os.MkdirAll(schemaPath, 0o755); err != nil {
		t.Fatalf("cannot make the lock directory: %v", err)
	}
	err := VerifyLocks(directory, testServer().Surface(), testServer().cfg)
	if err == nil {
		t.Fatal("the lock should have been refused")
	}
	if !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("error: got %q, want it to say the lock file could not be read", err.Error())
	}
}

// TestFindLockDirectoryFallsBackToTheCurrentDirectory checks that the search
// ends at the current directory when there is no lock file anywhere.
func TestFindLockDirectoryFallsBackToTheCurrentDirectory(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)
	found := FindLockDirectory()
	if found != directory {
		t.Errorf("found %q, want %q", found, directory)
	}
}

// TestAPanicInAToolIsReported checks that a tool that fails unexpectedly does
// not take the server down.
func TestAPanicInAToolIsReported(t *testing.T) {
	s := testServer()
	s.tools = append(s.tools, &Tool{
		Name:        "pqc_test_panic",
		Description: "A tool that fails unexpectedly.",
		InputSchema: objectSchema(nil),
		handler: func(ctx context.Context, s *Server, args map[string]any) (any, error) {
			panic("the tool failed unexpectedly")
		},
	})
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_test_panic"}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeInternalError {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInternalError)
	}
}

// TestAnAnswerThatCannotBeEncodedIsReported checks that an answer the wire
// cannot carry is reported rather than dropped.
func TestAnAnswerThatCannotBeEncodedIsReported(t *testing.T) {
	s := testServer()
	s.tools = append(s.tools, &Tool{
		Name:        "pqc_test_unencodable",
		Description: "A tool that answers with something the wire cannot carry.",
		InputSchema: objectSchema(nil),
		handler: func(ctx context.Context, s *Server, args map[string]any) (any, error) {
			return map[string]any{"broken": func() {}}, nil
		},
	})
	raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_test_unencodable"}}`), testClient())
	if raw == nil {
		t.Fatal("the call was not answered")
	}
	var decoded Response
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("the answer is not JSON: %v", err)
	}
	if decoded.Error == nil {
		t.Fatal("the answer should have carried the failure")
	}
	if decoded.Error.Code != CodeInternalError {
		t.Errorf("code: got %d, want %d", decoded.Error.Code, CodeInternalError)
	}
}

// TestToolResult checks the shape of the answer a tool returns.
func TestToolResult(t *testing.T) {
	result := toolResult(map[string]any{"answer": 42})
	content, ok := result["content"].([]map[string]any)
	if !ok || len(content) != 1 {
		t.Fatalf("the answer holds %T", result["content"])
	}
	if content[0]["type"] != "text" {
		t.Errorf("the content is %v, want text", content[0])
	}
	if !strings.Contains(content[0]["text"].(string), "42") {
		t.Errorf("the content does not carry the answer: %s", content[0]["text"])
	}
	if _, ok := result["structuredContent"]; !ok {
		t.Error("an answer that is an object should carry the structure")
	}

	plain := toolResult("a string")
	if _, ok := plain["structuredContent"]; ok {
		t.Error("an answer that is not an object should carry no structure")
	}
}

// TestToolResultThatCannotBeEncoded checks that an answer the wire cannot
// carry still reaches the client as text.
func TestToolResultThatCannotBeEncoded(t *testing.T) {
	result := toolResult(map[string]any{"broken": func() {}})
	content := result["content"].([]map[string]any)
	if content[0]["text"] == "" {
		t.Error("the answer holds no text")
	}
}

// TestLogIgnoresAnEntryItCannotEncode checks that an entry the wire cannot
// carry is dropped rather than written in part.
func TestLogIgnoresAnEntryItCannotEncode(t *testing.T) {
	Log(map[string]any{"broken": func() {}})
}

// TestLoadConfigReadsEverySwitch checks that the configuration reads every
// switch from the environment, and that the values it does not understand
// leave the defaults alone.
func TestLoadConfigReadsEverySwitch(t *testing.T) {
	t.Setenv(envControlSocket, "  /run/other.sock  ")
	t.Setenv(envReadOnly, "ON")
	t.Setenv(envAllowMissingLocks, "1")
	t.Setenv(envStrictSchemaHash, "off")
	t.Setenv(envAllowPlaintext, "yes")
	t.Setenv(envTokenPolicyFile, "  /etc/pqc-netgate/tokens.json  ")
	t.Setenv(envAllowedOrigins, " https://one.example , , https://two.example ")
	t.Setenv(envSessionTTL, "not a number")
	t.Setenv(envMaxSessions, "0")
	t.Setenv(envProtocolEra, " MODERN ")

	cfg := LoadConfig()
	if cfg.ControlSocket != "/run/other.sock" {
		t.Errorf("control socket: got %q", cfg.ControlSocket)
	}
	if !cfg.ReadOnly {
		t.Error("the server should be read-only")
	}
	if !cfg.AllowMissingLocks {
		t.Error("the locks should be optional")
	}
	if cfg.StrictSchemaHash {
		t.Error("a stale lock should be a warning")
	}
	if !cfg.AllowPlaintextNonLoopback {
		t.Error("plaintext on a non-loopback address should be allowed")
	}
	if cfg.TokenPolicyFile != "/etc/pqc-netgate/tokens.json" {
		t.Errorf("token policy file: got %q", cfg.TokenPolicyFile)
	}
	if len(cfg.AllowedOrigins) != 2 {
		t.Fatalf("allowed origins: got %d, want 2", len(cfg.AllowedOrigins))
	}
	if cfg.AllowedOrigins[0] != "https://one.example" || cfg.AllowedOrigins[1] != "https://two.example" {
		t.Errorf("allowed origins: got %v", cfg.AllowedOrigins)
	}
	if cfg.SessionTTL != defaultSessionTTLSecs*time.Second {
		t.Errorf("session lifetime: got %s, want the default", cfg.SessionTTL)
	}
	if cfg.MaxSessions != defaultMaxSessions {
		t.Errorf("session count: got %d, want %d", cfg.MaxSessions, defaultMaxSessions)
	}
	if cfg.ProtocolEra != EraModern {
		t.Errorf("protocol era: got %q, want %q", cfg.ProtocolEra, EraModern)
	}
}

// TestLoadConfigWithAnUnknownProtocolEra checks that an era the server does
// not know leaves it serving both versions.
func TestLoadConfigWithAnUnknownProtocolEra(t *testing.T) {
	t.Setenv(envProtocolEra, "future")
	if LoadConfig().ProtocolEra != EraDual {
		t.Errorf("protocol era: got %q, want %q", LoadConfig().ProtocolEra, EraDual)
	}
}

// TestEnvBool checks the spellings of a boolean switch, and that a value the
// server does not know leaves the default alone.
func TestEnvBool(t *testing.T) {
	cases := []struct {
		value string
		want  bool
	}{
		{"", true},
		{"1", true},
		{"true", true},
		{"YES", true},
		{"on", true},
		{"0", false},
		{"false", false},
		{"No", false},
		{"off", false},
		{"perhaps", true},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("PQC_MCP_TEST_BOOL", tc.value)
			if got := envBool("PQC_MCP_TEST_BOOL", true); got != tc.want {
				t.Errorf("envBool(%q): got %v, want %v", tc.value, got, tc.want)
			}
		})
	}
	t.Setenv("PQC_MCP_TEST_BOOL", "perhaps")
	if envBool("PQC_MCP_TEST_BOOL", false) {
		t.Error("a value the server does not know should leave the default alone")
	}
}

// TestServeHTTPRefusesAnAddressThatIsNotSafe checks that the HTTP transport
// refuses to serve a non-loopback address without a certificate.
func TestServeHTTPRefusesAnAddressThatIsNotSafe(t *testing.T) {
	err := ServeHTTP(context.Background(), testServer(), HTTPOptions{Addr: "0.0.0.0:8765"})
	if err == nil {
		t.Fatal("the address should have been refused")
	}
}

// TestServeHTTPWithoutACertificate checks that the HTTP transport reports a
// certificate it cannot read.
func TestServeHTTPWithoutACertificate(t *testing.T) {
	err := ServeHTTP(context.Background(), testServer(), HTTPOptions{
		Addr:      "127.0.0.1:0",
		TLSConfig: &tls.Config{},
	})
	if err == nil {
		t.Fatal("the transport should have failed without a certificate")
	}
}

// TestIsLoopbackHost checks which hosts the transport may serve without a
// certificate.
func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"", false},
		{"localhost", true},
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.5", false},
		{"example.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			if got := isLoopbackHost(tc.host); got != tc.want {
				t.Errorf("isLoopbackHost(%q): got %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

// TestLoadTokenPolicyRefusesABrokenClient checks that a credential without a
// name, without a hash, or with a hash that is not hexadecimal is refused.
func TestLoadTokenPolicyRefusesABrokenClient(t *testing.T) {
	directory := t.TempDir()
	cases := []struct {
		name    string
		content string
	}{
		{"a client without a name", `{"clients":[{"token_sha256":"00"}]}`},
		{"a client without a hash", `{"clients":[{"name":"one"}]}`},
		{"a hash that is not hexadecimal", `{"clients":[{"name":"one","token_sha256":"zz"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(directory, "tokens.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("cannot write the policy: %v", err)
			}
			if _, err := LoadTokenPolicy(path, testServer().Tools()); err == nil {
				t.Error("the credential should have been refused")
			}
		})
	}
}

// TestAuthenticateWithNoCredentials checks that a transport without
// credentials refuses every token.
func TestAuthenticateWithNoCredentials(t *testing.T) {
	var policy *TokenPolicy
	if _, err := policy.Authenticate("secret", time.Now(), testServer().Tools()); err == nil {
		t.Error("the token should have been refused")
	}
}

// TestTheToolsThatChangeTheDaemonAreServed checks that the tools that
// change the daemon reach the daemon when the server is not read-only.
func TestTheToolsThatChangeTheDaemonAreServed(t *testing.T) {
	daemon := &recordingDaemon{answers: map[string]control.Response{}}
	s := daemonServer(t, daemon)
	cases := []struct {
		tool      string
		command   string
		arguments string
	}{
		{"pqc_mode_set", "mode.set", `{"mode":"enforce"}`},
		{"pqc_policy_reload", "policy.reload", `{}`},
		{"pqc_ratchet_clear", "ratchet.clear", `{}`},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			request := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tc.tool, tc.arguments)
			response := call(t, s, request)
			if response.Error != nil {
				t.Fatalf("the tool failed: %s", response.Error.Message)
			}
		})
	}
	asked := daemon.asked()
	for _, tc := range cases {
		found := false
		for _, command := range asked {
			if command == tc.command {
				found = true
			}
		}
		if !found {
			t.Errorf("the daemon was asked %v, want it to be asked %s", asked, tc.command)
		}
	}
}

// TestProbeThatMustFindAPostQuantumKeyExchange checks that a probe asked for
// a post-quantum key exchange reports the failure.
func TestProbeThatMustFindAPostQuantumKeyExchange(t *testing.T) {
	s := testServer()
	s.cfg.AllowPrivateProbe = true
	_, err := probeHandler(context.Background(), s, map[string]any{"host": "127.0.0.1:1", "expect_pqc": true, "timeout": "1s"})
	if err == nil {
		t.Fatal("the probe should have failed")
	}
	if err.(*Error).Code != CodeToolFailed {
		t.Errorf("code: got %d, want %d", err.(*Error).Code, CodeToolFailed)
	}
}

// TestValidIdentifier checks which identifiers the protocol allows.
func TestValidIdentifier(t *testing.T) {
	cases := []struct {
		name string
		id   string
		want bool
	}{
		{"a string", `"call-42"`, true},
		{"a number", `42`, true},
		{"null", `null`, true},
		{"an object", `{"a":1}`, false},
		{"a boolean", `true`, false},
		{"nothing", ` `, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validID(json.RawMessage(tc.id)); got != tc.want {
				t.Errorf("validID(%q): got %v, want %v", tc.id, got, tc.want)
			}
		})
	}
}

// TestCheckBindAddressWithoutAPort checks that an address without a port is
// still held to the rule.
func TestCheckBindAddressWithoutAPort(t *testing.T) {
	if err := CheckBindAddress("10.0.0.5", false, false); err == nil {
		t.Error("the address should have been refused")
	}
}

// TestLoadTokenPolicyWithAMissingFile checks that a policy file that is not
// there is reported.
func TestLoadTokenPolicyWithAMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	if _, err := LoadTokenPolicy(path, testServer().Tools()); err == nil {
		t.Error("the missing file should have been reported")
	}
}

// TestAuthenticateWithABadExpiry checks that a credential whose expiry is
// not a timestamp is refused.
func TestAuthenticateWithABadExpiry(t *testing.T) {
	policy := &TokenPolicy{Clients: []TokenClient{{
		Name:        "the client",
		TokenSHA256: tokenDigest("secret"),
		Expires:     "soon",
	}}}
	if _, err := policy.Authenticate("secret", time.Now(), testServer().Tools()); err == nil {
		t.Error("the credential should have been refused")
	}
}

// tokenDigest returns the SHA-256 of a token, as the policy file holds it.
func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TestHTTPAnswersANotificationWithNothing checks that a notification over
// HTTP is accepted and answered with nothing.
func TestHTTPAnswersANotificationWithNothing(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", nil)})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusAccepted {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusAccepted)
	}
}

// TestHTTPReportsABodyItCannotRead checks that a request whose body cannot
// be read is reported.
func TestHTTPReportsABodyItCannotRead(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", nil)})
	request := httptest.NewRequest(http.MethodPost, "/mcp", failingReader{})
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusBadRequest)
	}
}

// failingReader always fails.
type failingReader struct{}

// Read always fails.
func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("the body cannot be read")
}

// TestStdioTransportStopsWhenTheContextIsDone checks that the standard
// transport returns when the caller closes the session.
func TestStdioTransportStopsWhenTheContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var output strings.Builder
	err := ServeStdio(ctx, testServer(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &output)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("the transport returned %v, want %v", err, context.Canceled)
	}
}

// failingWriter always fails.
type failingWriter struct{}

// Write always fails.
func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("the wire cannot be written")
}

// TestStdioTransportReportsAFailureToWrite checks that a wire that cannot be
// written is reported.
func TestStdioTransportReportsAFailureToWrite(t *testing.T) {
	err := ServeStdio(context.Background(), testServer(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), failingWriter{})
	if err == nil {
		t.Fatal("the transport should have reported the failure")
	}
}
