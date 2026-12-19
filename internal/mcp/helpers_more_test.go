// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyManifestFile(t *testing.T) {
	surface := testServer().Surface()
	data, err := json.Marshal(BuildManifest(surface))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := VerifyManifestFile(path, surface); err == nil {
		t.Error("a manifest that does not exist was verified")
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifestFile(path, surface); err != nil {
		t.Errorf("the server's own manifest was refused: %v", err)
	}
}

func TestNewTokenSalt(t *testing.T) {
	a, err := NewTokenSalt()
	if err != nil || len(a) != 16 {
		t.Fatalf("%x, %v", a, err)
	}
	if b, _ := NewTokenSalt(); bytes.Equal(a, b) {
		t.Fatal("two salts are the same")
	}
}

func TestHostInList(t *testing.T) {
	allowed := []string{"localhost", "127.0.0.1:8080"}
	for host, want := range map[string]bool{"localhost": true, "localhost:9999": true, "127.0.0.1:8080": true, "127.0.0.1:1": false, "evil.example": false, "": false} {
		if got := hostInList(host, allowed); got != want {
			t.Errorf("hostInList(%q) = %v, want %v", host, got, want)
		}
	}
}
