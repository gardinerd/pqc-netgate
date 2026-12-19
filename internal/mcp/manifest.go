// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ManifestFile is the name of the distribution manifest.
const ManifestFile = "manifest.json"

// ManifestServer describes how the server is started.
type ManifestServer struct {
	// EntryPoint is the command that starts the server.
	EntryPoint string `json:"entry_point"`
	// Type is the kind of server it is.
	Type string `json:"type"`
}

// ManifestTool describes one tool of the manifest.
type ManifestTool struct {
	// Name is the name of the tool.
	Name string `json:"name"`
	// Description is what the tool does.
	Description string `json:"description"`
	// Annotations tell a reader what the tool does to the host, so that a
	// tool that changes the enforcement cannot be described as a read-only
	// one without the manifest changing as well.
	Annotations ToolAnnotations `json:"annotations"`
}

// Manifest is the distribution manifest of the server.
type Manifest struct {
	// Name is the name of the server.
	Name string `json:"name"`
	// Version is the version of the server.
	Version string `json:"version"`
	// Server says how the server is started.
	Server ManifestServer `json:"server"`
	// Tools is the tool table.
	Tools []ManifestTool `json:"tools"`
	// Digest is the SHA-256 of the surface the manifest describes. It is
	// the same digest the schema lock holds, so a manifest that has
	// drifted from the binary is detected by comparing one value rather
	// than by counting the names.
	Digest string `json:"digest"`
}

// BuildManifest returns the manifest of a server.
func BuildManifest(surface Surface) Manifest {
	manifest := Manifest{
		Name:    ServerName,
		Version: ServerVersion,
		Server: ManifestServer{
			EntryPoint: "pqc-netgate mcp",
			Type:       "stdio",
		},
		Tools:  make([]ManifestTool, 0, len(surface.Tools)),
		Digest: SchemaLockDigest(surface),
	}
	for _, tool := range surface.Tools {
		manifest.Tools = append(manifest.Tools, ManifestTool{
			Name:        tool.Name,
			Description: tool.Description,
			Annotations: tool.Annotations,
		})
	}
	return manifest
}

// WriteManifest writes the distribution manifest to a file.
func WriteManifest(path string, surface Surface) error {
	if path == "" {
		return fmt.Errorf("no path was given for the manifest")
	}
	data, err := json.MarshalIndent(BuildManifest(surface), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- the manifest is a public file in the source tree
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644) // #nosec G306 -- the manifest is a public file in the source tree
}

// VerifyManifestFile checks the manifest in a file against the surface the
// server offers.
func VerifyManifestFile(path string, surface Surface) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("the manifest could not be read: %w", err)
	}
	return VerifyManifest(data, surface)
}

// VerifyManifest checks a manifest against the surface the server offers.
//
// The names, the descriptions, the annotations and the digest all have to
// agree, so that a manifest which has drifted from the binary is refused
// rather than quietly describing a different server.
func VerifyManifest(data []byte, surface Surface) error {
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("the manifest could not be read: %w", err)
	}
	expected := BuildManifest(surface)
	if manifest.Digest != expected.Digest {
		return fmt.Errorf("the manifest holds the digest %s and the server computes %s", manifest.Digest, expected.Digest)
	}
	if len(manifest.Tools) != len(expected.Tools) {
		return fmt.Errorf("the manifest lists %d tools and the server has %d", len(manifest.Tools), len(expected.Tools))
	}
	for i, tool := range manifest.Tools {
		if tool.Name != expected.Tools[i].Name {
			return fmt.Errorf("the manifest lists the tool %q where the server has %q", tool.Name, expected.Tools[i].Name)
		}
		if tool.Description != expected.Tools[i].Description {
			return fmt.Errorf("the manifest describes %q differently from the server", tool.Name)
		}
		if tool.Annotations != expected.Tools[i].Annotations {
			return fmt.Errorf("the manifest describes the annotations of %q differently from the server", tool.Name)
		}
	}
	return nil
}
