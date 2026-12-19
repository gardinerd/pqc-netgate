// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tokenPolicy returns a policy that accepts one token.
func tokenPolicy(t *testing.T, token string, tools []string) *TokenPolicy {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	return &TokenPolicy{Clients: []TokenClient{{
		Name:        "the client",
		TokenSHA256: hex.EncodeToString(sum[:]),
		Tools:       tools,
	}}}
}

// TestHTTPAcceptsAValidToken checks that a client with a valid token is
// served.
func TestHTTPAcceptsAValidToken(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", nil)})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("the server answered %d: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"jsonrpc":"2.0"`) {
		t.Errorf("the answer is not on the wire: %s", recorder.Body.String())
	}
}

// TestHTTPRefusesAMissingToken checks that a request without a token is
// refused.
func TestHTTPRefusesAMissingToken(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", nil)})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

// TestHTTPRefusesAWrongToken checks that a token nobody knows is refused.
func TestHTTPRefusesAWrongToken(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", nil)})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	request.Header.Set("Authorization", "Bearer wrong")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

// TestHTTPRefusesAnExpiredToken checks that a credential that has run out
// is refused.
func TestHTTPRefusesAnExpiredToken(t *testing.T) {
	sum := sha256.Sum256([]byte("secret"))
	policy := &TokenPolicy{Clients: []TokenClient{{
		Name:        "the client",
		TokenSHA256: hex.EncodeToString(sum[:]),
		Expires:     time.Now().Add(-time.Hour).Format(time.RFC3339),
	}}}
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: policy})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

// TestHTTPHonoursTheToolAllowlist checks that a client may only call the
// tools it was given.
func TestHTTPHonoursTheToolAllowlist(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", []string{"pqc_status"})})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_doctor"}}`))
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if !strings.Contains(recorder.Body.String(), "may not call") {
		t.Errorf("the call should have been refused: %s", recorder.Body.String())
	}
}

// TestHTTPRefusesAnUnknownOrigin checks that a browser origin nobody
// allowed is refused.
func TestHTTPRefusesAnUnknownOrigin(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{
		Policy:         tokenPolicy(t, "secret", nil),
		AllowedOrigins: []string{"https://allowed.example"},
	})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	request.Header.Set("Authorization", "Bearer secret")
	request.Header.Set("Origin", "https://other.example")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusForbidden)
	}
}

// TestHTTPAcceptsAnAllowedOrigin checks that a browser origin that was
// allowed is served.
func TestHTTPAcceptsAnAllowedOrigin(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{
		Policy:         tokenPolicy(t, "secret", nil),
		AllowedOrigins: []string{"https://allowed.example"},
	})
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	request.Header.Set("Authorization", "Bearer secret")
	request.Header.Set("Origin", "https://allowed.example")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Errorf("the server answered %d: %s", recorder.Code, recorder.Body.String())
	}
}

// TestHTTPRefusesAnotherPath checks that the transport serves one path.
func TestHTTPRefusesAnotherPath(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", nil)})
	request := httptest.NewRequest(http.MethodPost, "/other", strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusNotFound)
	}
}

// TestHTTPRefusesAnotherMethod checks that the transport takes POST
// requests only.
func TestHTTPRefusesAnotherMethod(t *testing.T) {
	handler := NewHTTPHandler(testServer(), HTTPOptions{Policy: tokenPolicy(t, "secret", nil)})
	request := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Errorf("the server answered %d, want %d", recorder.Code, http.StatusMethodNotAllowed)
	}
}

// TestCheckBindAddress checks that a non-loopback address without TLS is
// refused.
func TestCheckBindAddress(t *testing.T) {
	cases := []struct {
		name   string
		addr   string
		secure bool
		allow  bool
		ok     bool
	}{
		{"the loopback address", "127.0.0.1:8765", false, false, true},
		{"the loopback name", "localhost:8765", false, false, true},
		{"the other loopback address", "[::1]:8765", false, false, true},
		{"every address", "0.0.0.0:8765", false, false, false},
		{"an address on the network", "10.0.0.5:8765", false, false, false},
		{"an address with TLS", "0.0.0.0:8765", true, false, true},
		{"an address that was allowed", "0.0.0.0:8765", false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckBindAddress(tc.addr, tc.secure, tc.allow)
			if tc.ok && err != nil {
				t.Errorf("the address should have been accepted: %v", err)
			}
			if !tc.ok && err == nil {
				t.Error("the address should have been refused")
			}
		})
	}
}

// TestLoadTokenPolicy checks that the credentials are read from a file.
func TestLoadTokenPolicy(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "tokens.json")
	sum := sha256.Sum256([]byte("secret"))
	content := `{"clients":[{"name":"one","token_sha256":"` + hex.EncodeToString(sum[:]) + `","tools":["pqc_status"]}]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("cannot write the policy: %v", err)
	}
	policy, err := LoadTokenPolicy(path, testServer().Tools())
	if err != nil {
		t.Fatalf("the policy was refused: %v", err)
	}
	if len(policy.Clients) != 1 {
		t.Fatalf("the policy holds %d clients, want 1", len(policy.Clients))
	}
	client, err := policy.Authenticate("secret", time.Now(), testServer().Tools())
	if err != nil {
		t.Fatalf("the token was refused: %v", err)
	}
	if client.Name != "one" {
		t.Errorf("name: got %q, want one", client.Name)
	}
	if !client.AllowsTool("pqc_status") {
		t.Error("the client should be allowed to call pqc_status")
	}
	if client.AllowsTool("pqc_doctor") {
		t.Error("the client should not be allowed to call pqc_doctor")
	}
	if _, err := policy.Authenticate("wrong", time.Now(), testServer().Tools()); err == nil {
		t.Error("a wrong token should have been refused")
	}
}

// TestLoadTokenPolicyWithABrokenFile checks that a file that cannot be read
// is reported.
func TestLoadTokenPolicyWithABrokenFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "tokens.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatalf("cannot write the policy: %v", err)
	}
	if _, err := LoadTokenPolicy(path, testServer().Tools()); err == nil {
		t.Error("the file should have been refused")
	}
	if _, err := LoadTokenPolicy("", testServer().Tools()); err == nil {
		t.Error("a missing file should have been refused")
	}
}
