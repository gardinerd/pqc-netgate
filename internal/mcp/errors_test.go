// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"errors"
	"strings"
	"testing"
)

// TestErrorCodes checks that every error carries the code the protocol
// expects.
func TestErrorCodes(t *testing.T) {
	cases := []struct {
		name  string
		err   *Error
		code  int
		wants string
	}{
		{"a parse error", parseError("the message is broken"), CodeParseError, "broken"},
		{"an invalid request", invalidRequest("the request is wrong"), CodeInvalidRequest, "wrong"},
		{"an unknown method", methodNotFound("pqc_nothing"), CodeMethodNotFound, "pqc_nothing"},
		{"invalid parameters", invalidParams("the argument is wrong"), CodeInvalidParams, "argument"},
		{"an internal failure", internalError("something broke"), CodeInternalError, "broke"},
		{"a failed tool", toolFailed("the tool could not work"), CodeToolFailed, "could not work"},
		{"a refusal", refused("the server declined"), CodeRefused, "declined"},
		{"an unavailable daemon", unavailable("the daemon is not there"), CodeUnavailable, "not there"},
		{"an unauthorized client", unauthorized("the client may not"), CodeUnauthorized, "may not"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err.Code != tc.code {
				t.Errorf("code: got %d, want %d", tc.err.Code, tc.code)
			}
			if !strings.Contains(tc.err.Message, tc.wants) {
				t.Errorf("message: got %q, want it to mention %q", tc.err.Message, tc.wants)
			}
			if !strings.Contains(tc.err.Error(), tc.wants) {
				t.Errorf("error: got %q, want it to mention %q", tc.err.Error(), tc.wants)
			}
		})
	}
}

// TestAsError checks that any failure reaches the wire with a code.
func TestAsError(t *testing.T) {
	if asError(nil) != nil {
		t.Error("no error should stay no error")
	}
	coded := toolFailed("the tool could not work")
	if asError(coded) != coded {
		t.Error("an error with a code should keep it")
	}
	plain := asError(errors.New("something broke"))
	if plain.Code != CodeInternalError {
		t.Errorf("code: got %d, want %d", plain.Code, CodeInternalError)
	}
	if !strings.Contains(plain.Message, "broke") {
		t.Errorf("message: got %q, want it to mention the failure", plain.Message)
	}
}

// TestConfigFromEnvironment checks that the hardening switches are read from
// the environment and that their defaults are the documented ones.
func TestConfigFromEnvironment(t *testing.T) {
	t.Setenv(envControlSocket, "")
	t.Setenv(envReadOnly, "")
	t.Setenv(envAllowMissingLocks, "")
	t.Setenv(envRequireLocks, "")
	t.Setenv(envStrictSchemaHash, "")
	t.Setenv(envAllowPlaintext, "")
	t.Setenv(envTokenPolicyFile, "")
	t.Setenv(envAllowedOrigins, "")
	t.Setenv(envSessionTTL, "")
	t.Setenv(envMaxSessions, "")
	t.Setenv(envProtocolEra, "")

	cfg := LoadConfig()
	if cfg.ControlSocket == "" {
		t.Error("the control socket has no default")
	}
	if !cfg.ReadOnly {
		t.Error("the server should be read-only until the operator says otherwise")
	}
	if cfg.AllowMissingLocks {
		t.Error("the locks are required by default")
	}
	if !cfg.StrictSchemaHash {
		t.Error("a stale lock is a failure by default")
	}
	if cfg.AllowPlaintextNonLoopback {
		t.Error("plaintext on a non-loopback address is refused by default")
	}
	if cfg.TokenPolicyFile != "" {
		t.Error("there is no token policy file by default")
	}
	if len(cfg.AllowedOrigins) != 0 {
		t.Error("there are no allowed origins by default")
	}
	if cfg.SessionTTL <= 0 {
		t.Error("the session lifetime has no default")
	}
	if cfg.MaxSessions <= 0 {
		t.Error("the session count has no default")
	}
	if cfg.ProtocolEra != EraDual {
		t.Errorf("protocol era: got %q, want %q", cfg.ProtocolEra, EraDual)
	}
}

// TestConfigFromEnvironmentOverrides checks that the switches can be set.
func TestConfigFromEnvironmentOverrides(t *testing.T) {
	t.Setenv(envControlSocket, "/tmp/control.sock")
	t.Setenv(envReadOnly, "true")
	t.Setenv(envAllowMissingLocks, "true")
	t.Setenv(envRequireLocks, "false")
	t.Setenv(envStrictSchemaHash, "false")
	t.Setenv(envAllowPlaintext, "yes")
	t.Setenv(envTokenPolicyFile, "/tmp/tokens.json")
	t.Setenv(envAllowedOrigins, "https://one.example, https://two.example")
	t.Setenv(envSessionTTL, "60")
	t.Setenv(envMaxSessions, "7")
	t.Setenv(envProtocolEra, "modern")

	cfg := LoadConfig()
	if cfg.ControlSocket != "/tmp/control.sock" {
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
	if cfg.TokenPolicyFile != "/tmp/tokens.json" {
		t.Errorf("token policy file: got %q", cfg.TokenPolicyFile)
	}
	if len(cfg.AllowedOrigins) != 2 {
		t.Errorf("allowed origins: got %d, want 2", len(cfg.AllowedOrigins))
	}
	if cfg.SessionTTL.Seconds() != 60 {
		t.Errorf("session lifetime: got %s", cfg.SessionTTL)
	}
	if cfg.MaxSessions != 7 {
		t.Errorf("session count: got %d, want 7", cfg.MaxSessions)
	}
	if cfg.ProtocolEra != EraModern {
		t.Errorf("protocol era: got %q, want %q", cfg.ProtocolEra, EraModern)
	}
}

// TestRequireLocksFalseAllowsMissingLocks checks that the second spelling of
// the switch has the same effect as the first.
func TestRequireLocksFalseAllowsMissingLocks(t *testing.T) {
	t.Setenv(envAllowMissingLocks, "false")
	t.Setenv(envRequireLocks, "false")
	if !LoadConfig().AllowMissingLocks {
		t.Error("the locks should be optional")
	}
}
