// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestManifestShape checks that the manifest holds what a distributor needs.
func TestManifestShape(t *testing.T) {
	s := testServer()
	manifest := BuildManifest(s.Surface())
	if manifest.Name != ServerName {
		t.Errorf("name: got %q, want %q", manifest.Name, ServerName)
	}
	if manifest.Version != ServerVersion {
		t.Errorf("version: got %q, want %q", manifest.Version, ServerVersion)
	}
	if manifest.Server.EntryPoint == "" {
		t.Error("the manifest has no entry point")
	}
	if manifest.Server.Type == "" {
		t.Error("the manifest has no server type")
	}
	if len(manifest.Tools) != len(s.Tools()) {
		t.Fatalf("the manifest lists %d tools, want %d", len(manifest.Tools), len(s.Tools()))
	}
	for i, tool := range manifest.Tools {
		if tool.Name != s.Tools()[i].Name {
			t.Errorf("tool %d: got %q, want %q", i, tool.Name, s.Tools()[i].Name)
		}
		if tool.Description != s.Tools()[i].Description {
			t.Errorf("tool %d: the description does not match", i)
		}
	}
}

// TestWriteManifest checks that the manifest is written as indented JSON.
func TestWriteManifest(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, ManifestFile)
	s := testServer()
	if err := WriteManifest(path, s.Surface()); err != nil {
		t.Fatalf("cannot write the manifest: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read the manifest: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("the manifest is not JSON: %v", err)
	}
	for _, key := range []string{"name", "version", "server", "tools"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("the manifest has no %q", key)
		}
	}
	server, ok := decoded["server"].(map[string]any)
	if !ok {
		t.Fatalf("the server block holds %T", decoded["server"])
	}
	for _, key := range []string{"entry_point", "type"} {
		if _, ok := server[key]; !ok {
			t.Errorf("the server block has no %q", key)
		}
	}
	tools, ok := decoded["tools"].([]any)
	if !ok {
		t.Fatalf("the tool list holds %T", decoded["tools"])
	}
	for _, entry := range tools {
		tool := entry.(map[string]any)
		for _, key := range []string{"name", "description"} {
			if _, ok := tool[key]; !ok {
				t.Errorf("a tool has no %q", key)
			}
		}
	}
	if !containsNewline(data) {
		t.Error("the manifest is not indented")
	}
}

// containsNewline says whether the data holds a line break, which the
// indented form always does.
func containsNewline(data []byte) bool {
	for _, b := range data {
		if b == '\n' {
			return true
		}
	}
	return false
}

// TestWriteManifestWithoutAPath checks that a manifest with nowhere to go
// is reported.
func TestWriteManifestWithoutAPath(t *testing.T) {
	if err := WriteManifest("", testServer().Surface()); err == nil {
		t.Fatal("the write should have failed")
	}
}
