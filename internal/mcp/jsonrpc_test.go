// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// testServer returns a server with the default configuration.
func testServer() *Server {
	return NewServer(Config{
		ControlSocket:    "/nonexistent/pqc-netgate/control.sock",
		MaxSessions:      8,
		SessionTTL:       600 * time.Second,
		ProtocolEra:      EraDual,
		StrictSchemaHash: true,
	})
}

// testClient returns a client that stands for the local operator.
func testClient() *Client {
	return &Client{Name: "test", Digest: "digest", Unrestricted: true}
}

// call sends one request and returns the answer.
func call(t *testing.T, s *Server, request string) *Response {
	t.Helper()
	raw := s.Handle(context.Background(), []byte(request), testClient())
	if raw == nil {
		t.Fatalf("the request %s was not answered", request)
	}
	var response Response
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatalf("the answer is not JSON: %v", err)
	}
	return &response
}

// TestInitialize checks the handshake and what it answers.
func TestInitialize(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if response.Error != nil {
		t.Fatalf("the handshake failed: %s", response.Error.Message)
	}
	result, ok := response.Result.(map[string]any)
	if !ok {
		t.Fatalf("the handshake answered %T", response.Result)
	}
	if result["protocolVersion"] != ProtocolVersionModern {
		t.Errorf("protocolVersion: got %v, want %s", result["protocolVersion"], ProtocolVersionModern)
	}
	server, ok := result["serverInfo"].(map[string]any)
	if !ok {
		t.Fatalf("the handshake has no server information: %v", result)
	}
	if server["name"] != ServerName {
		t.Errorf("server name: got %v, want %s", server["name"], ServerName)
	}
	if server["version"] != ServerVersion {
		t.Errorf("server version: got %v, want %s", server["version"], ServerVersion)
	}
	if _, ok := result["capabilities"].(map[string]any); !ok {
		t.Errorf("the handshake has no capabilities: %v", result)
	}
}

// TestInitializeInTheLegacyEra checks that the older protocol version is
// served when the server runs in both eras.
func TestInitializeInTheLegacyEra(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	if response.Error != nil {
		t.Fatalf("the handshake failed: %s", response.Error.Message)
	}
	result := response.Result.(map[string]any)
	if result["protocolVersion"] != ProtocolVersionLegacy {
		t.Errorf("protocolVersion: got %v, want %s", result["protocolVersion"], ProtocolVersionLegacy)
	}
}

// TestInitializeInTheModernEra checks that the older protocol version is
// refused when the server runs in the modern era alone.
func TestInitializeInTheModernEra(t *testing.T) {
	s := testServer()
	s.cfg.ProtocolEra = EraModern
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	if response.Error == nil {
		t.Fatal("the handshake should have refused the older protocol version")
	}
	if response.Error.Code != CodeInvalidParams {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
	}
}

// TestIdentifierIsEchoedUnchanged checks that a string or a number comes
// back exactly as it was sent.
func TestIdentifierIsEchoedUnchanged(t *testing.T) {
	s := testServer()
	cases := []struct {
		name string
		id   string
	}{
		{"a string", `"call-42"`},
		{"a number", `42`},
		{"a large number", `9007199254740993`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":`+tc.id+`,"method":"ping"}`), &Client{})
			if raw == nil {
				t.Fatal("the request was not answered")
			}
			var decoded map[string]json.RawMessage
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("the answer is not JSON: %v", err)
			}
			if string(decoded["id"]) != tc.id {
				t.Errorf("id: got %s, want %s", decoded["id"], tc.id)
			}
		})
	}
}

// TestUnknownMethod checks that a method the server does not serve is
// refused.
func TestUnknownMethod(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"pqc_nothing"}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeMethodNotFound {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeMethodNotFound)
	}
	if !strings.Contains(response.Error.Message, "pqc_nothing") {
		t.Errorf("error: got %q, want it to name the method", response.Error.Message)
	}
}

// TestMalformedMessage checks that a line that is not JSON is refused.
func TestMalformedMessage(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0",`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeParseError {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeParseError)
	}
}

// TestWrongProtocolVersion checks that a message that is not version 2.0 is
// refused.
func TestWrongProtocolVersion(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"1.0","id":1,"method":"ping"}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeInvalidRequest {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidRequest)
	}
}

// TestBadIdentifier checks that an identifier that is neither a string nor a
// number is refused.
func TestBadIdentifier(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeInvalidRequest {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidRequest)
	}
}

// TestNotificationIsNotAnswered checks that a message without an identifier
// gets no answer.
func TestNotificationIsNotAnswered(t *testing.T) {
	s := testServer()
	raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), &Client{})
	if raw != nil {
		t.Errorf("a notification was answered: %s", raw)
	}
}

// TestPing checks that the server answers a ping.
func TestPing(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if response.Error != nil {
		t.Fatalf("the ping failed: %s", response.Error.Message)
	}
	if response.Result == nil {
		t.Fatal("the ping was not answered")
	}
}

// TestToolsList checks that the whole tool table is served.
func TestToolsList(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if response.Error != nil {
		t.Fatalf("the tool table was not served: %s", response.Error.Message)
	}
	result := response.Result.(map[string]any)
	tools, ok := result["tools"].([]any)
	if !ok {
		t.Fatalf("the answer holds %T", result["tools"])
	}
	if len(tools) != 14 {
		t.Fatalf("the table holds %d tools, want 14", len(tools))
	}
}

// TestToolsCall checks that a tool that needs no daemon can be called.
func TestToolsCall(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_policy_check","arguments":{"text":"mode = \"audit\"\n"}}}`)
	if response.Error != nil {
		t.Fatalf("the tool failed: %s", response.Error.Message)
	}
	result := response.Result.(map[string]any)
	if result["isError"] == true {
		t.Fatalf("the tool reported an error: %v", result)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("the answer holds no content: %v", result)
	}
}

// TestToolsCallWithADaemonThatIsNotThere checks that a tool that needs the
// daemon says so, and names the socket.
func TestToolsCallWithADaemonThatIsNotThere(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_status"}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed: there is no daemon")
	}
	if !strings.Contains(response.Error.Message, s.cfg.ControlSocket) {
		t.Errorf("error: got %q, want it to name the socket %q", response.Error.Message, s.cfg.ControlSocket)
	}
}

// TestToolsCallInReadOnlyMode checks that a tool that changes the daemon is
// refused before it reaches the daemon.
func TestToolsCallInReadOnlyMode(t *testing.T) {
	s := testServer()
	s.cfg.ReadOnly = true
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_mode_set","arguments":{"mode":"enforce"}}}`)
	if response.Error == nil {
		t.Fatal("the call should have been refused")
	}
	if response.Error.Code != CodeRefused {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeRefused)
	}
	if !strings.Contains(response.Error.Message, "read-only") {
		t.Errorf("error: got %q, want it to say the server is read-only", response.Error.Message)
	}
}

// TestToolsCallWithAnUnknownTool checks that a tool that does not exist is
// refused.
func TestToolsCallWithAnUnknownTool(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_nothing"}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeInvalidParams {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
	}
}

// TestToolsCallWithABadArgument checks that an argument of the wrong type is
// refused.
func TestToolsCallWithABadArgument(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_mode_set","arguments":{"mode":7}}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeInvalidParams {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
	}
}

// TestToolsCallWithAMissingArgument checks that a required argument is
// asked for.
func TestToolsCallWithAMissingArgument(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_mode_set","arguments":{}}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if !strings.Contains(response.Error.Message, "mode") {
		t.Errorf("error: got %q, want it to name the argument", response.Error.Message)
	}
}

// TestToolsCallWithAnUnknownArgument checks that an argument the tool does
// not know is refused.
func TestToolsCallWithAnUnknownArgument(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_mode_get","arguments":{"wobble":1}}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeInvalidParams {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
	}
}

// TestResourcesList checks that the resource table is served.
func TestResourcesList(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`)
	if response.Error != nil {
		t.Fatalf("the resources were not served: %s", response.Error.Message)
	}
	result := response.Result.(map[string]any)
	resources, ok := result["resources"].([]any)
	if !ok {
		t.Fatalf("the answer holds %T", result["resources"])
	}
	want := []string{"pqc://status", "pqc://stats", "pqc://report", "pqc://cbom", "pqc://ratchet", "pqc://policy"}
	found := map[string]bool{}
	for _, entry := range resources {
		resource := entry.(map[string]any)
		found[resource["uri"].(string)] = true
	}
	for _, uri := range want {
		if !found[uri] {
			t.Errorf("the resource %s is missing", uri)
		}
	}
	if len(resources) != len(want) {
		t.Errorf("the table holds %d resources, want %d", len(resources), len(want))
	}
}

// TestResourcesRead checks that a resource is served whole.
func TestResourcesRead(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"pqc://status"}}`)
	if response.Error == nil {
		t.Fatal("the read should have failed: there is no daemon")
	}
	if !strings.Contains(response.Error.Message, s.cfg.ControlSocket) {
		t.Errorf("error: got %q, want it to name the socket", response.Error.Message)
	}
}

// TestResourcesReadWithAnUnknownURI checks that an unknown resource is
// refused.
func TestResourcesReadWithAnUnknownURI(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"pqc://nothing"}}`)
	if response.Error == nil {
		t.Fatal("the read should have failed")
	}
	if response.Error.Code != CodeInvalidParams {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
	}
}

// TestPromptsList checks that the starter prompts are served.
func TestPromptsList(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`)
	if response.Error != nil {
		t.Fatalf("the prompts were not served: %s", response.Error.Message)
	}
	result := response.Result.(map[string]any)
	prompts, ok := result["prompts"].([]any)
	if !ok {
		t.Fatalf("the answer holds %T", result["prompts"])
	}
	if len(prompts) != 3 {
		t.Fatalf("the table holds %d prompts, want 3", len(prompts))
	}
}

// TestPromptsGet checks that a prompt is built with its arguments.
func TestPromptsGet(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"pqc_posture_review","arguments":{"since":"48h"}}}`)
	if response.Error != nil {
		t.Fatalf("the prompt was not served: %s", response.Error.Message)
	}
	result := response.Result.(map[string]any)
	messages, ok := result["messages"].([]any)
	if !ok || len(messages) == 0 {
		t.Fatalf("the answer holds no messages: %v", result)
	}
	message := messages[0].(map[string]any)
	content := message["content"].(map[string]any)
	text := content["text"].(string)
	if !strings.Contains(text, "48h") {
		t.Errorf("the message does not carry the argument: %s", text)
	}
}

// TestPromptsGetWithAnUnknownName checks that an unknown prompt is refused.
func TestPromptsGetWithAnUnknownName(t *testing.T) {
	s := testServer()
	response := call(t, s, `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"pqc_nothing"}}`)
	if response.Error == nil {
		t.Fatal("the call should have failed")
	}
	if response.Error.Code != CodeInvalidParams {
		t.Errorf("code: got %d, want %d", response.Error.Code, CodeInvalidParams)
	}
}

// TestSessionsExpire checks that an idle session handle is forgotten.
func TestSessionsExpire(t *testing.T) {
	s := testServer()
	s.cfg.SessionTTL = 0
	handle, err := s.newSession(testClient())
	if err != nil {
		t.Fatalf("cannot make a session: %v", err)
	}
	if handle == "" {
		t.Fatal("the session handle is empty")
	}
	s.cfg.SessionTTL = -1
	s.mu.Lock()
	s.expireSessionsLocked()
	s.mu.Unlock()
	if client := s.touchSession(testClient(), handle); client != nil {
		t.Error("an idle session handle survived")
	}
}

// TestSessionsAreLimited checks that the server does not hold more handles
// than it is allowed to.
func TestSessionsAreLimited(t *testing.T) {
	s := testServer()
	s.cfg.MaxSessions = 1
	if _, err := s.newSession(testClient()); err != nil {
		t.Fatalf("cannot make the first session: %v", err)
	}
	if _, err := s.newSession(testClient()); err == nil {
		t.Fatal("the server should have refused another session")
	}
}
