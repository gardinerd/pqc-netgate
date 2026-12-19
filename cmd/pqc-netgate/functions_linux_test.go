// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/sandbox"
)

// The test binary stands in for the program when the code under test starts
// itself again.
func init() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case sandbox.Command:
		if err := sandbox.Serve(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	case "watchdog":
		buf := make([]byte, 1)
		for {
			if _, err := os.Stdin.Read(buf); err != nil {
				os.Exit(0)
			}
		}
	}
}

func TestStartParserSandbox(t *testing.T) {
	before := parserOptions
	defer func() { parserOptions = before }()
	parser, stop, err := startParserSandbox()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if parser == nil || parserOptions.Protocols == nil || parserOptions.QUIC == nil {
		t.Fatal("the interceptors were not given the sandboxed parser")
	}
}

func TestStartWatchdog(t *testing.T) {
	pipe, err := startWatchdog()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.Write([]byte{'.'}); err != nil {
		t.Fatal(err)
	}
	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenBrowser(t *testing.T) {
	dir := t.TempDir()
	note := filepath.Join(dir, "opened")
	script := "#!/bin/sh\nprintf '%s' \"$1\" > " + note + "\n"
	if err := os.WriteFile(filepath.Join(dir, "xdg-open"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	previous := browserDirs
	browserDirs = []string{dir}
	t.Cleanup(func() { browserDirs = previous })
	openBrowser("http://127.0.0.1:1/#token")
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if data, _ := os.ReadFile(note); string(data) == "http://127.0.0.1:1/#token" {
			return
		}
	}
	t.Fatal("the browser was not asked to open the address")
}

func TestUnknownCommand(t *testing.T) {
	_, err, code := runCLIWithCode(t, "no-such-command")
	if err == nil || code != ExitUsage || !strings.Contains(err.Error(), "no-such-command") {
		t.Fatalf("code %d, err %v", code, err)
	}
}

func TestPrintCBOMTable(t *testing.T) {
	out := captureOutput(t, func() {
		printCBOMTable(map[string]any{
			"components": []any{1, 2, 3},
			"metadata":   map[string]any{"timestamp": "2026-12-17T10:00:00Z"},
		})
	})
	if !strings.Contains(out, "2026-12-17T10:00:00Z") || !strings.Contains(out, "3") {
		t.Fatalf("got:\n%s", out)
	}
	captureOutput(t, func() { printCBOMTable("not a document"); printCBOMTable(map[string]any{}) })
}
