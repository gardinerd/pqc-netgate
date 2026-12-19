// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

// TestStdioTransport checks that the server answers over the standard
// input and the standard output, one object per line.
func TestStdioTransport(t *testing.T) {
	input := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
			`{"jsonrpc":"2.0","id":3,"method":"ping"}` + "\n")
	var output strings.Builder
	if err := ServeStdio(context.Background(), testServer(), input, &output); err != nil {
		t.Fatalf("the server failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("the server wrote %d lines, want 3:\n%s", len(lines), output.String())
	}
	for i, line := range lines {
		var response map[string]any
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("line %d is not JSON: %v", i, err)
		}
		if response["jsonrpc"] != "2.0" {
			t.Errorf("line %d: got %v, want 2.0", i, response["jsonrpc"])
		}
		if response["id"] == nil {
			t.Errorf("line %d has no identifier", i)
		}
	}
}

// TestStdioTransportIgnoresBlankLines checks that an empty line does not
// confuse the server.
func TestStdioTransportIgnoresBlankLines(t *testing.T) {
	input := strings.NewReader("\n\n" + `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n\n")
	var output strings.Builder
	if err := ServeStdio(context.Background(), testServer(), input, &output); err != nil {
		t.Fatalf("the server failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("the server wrote %d lines, want 1:\n%s", len(lines), output.String())
	}
}

// TestStdioTransportKeepsTheWireClean checks that nothing but the answers
// reaches the standard output.
func TestStdioTransportKeepsTheWireClean(t *testing.T) {
	input := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pqc_doctor"}}` + "\n")
	var output strings.Builder
	if err := ServeStdio(context.Background(), testServer(), input, &output); err != nil {
		t.Fatalf("the server failed: %v", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(output.String()))
	count := 0
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		count++
		var response map[string]any
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("the wire carries something that is not JSON: %q", line)
		}
	}
	if count != 1 {
		t.Fatalf("the server wrote %d lines, want 1:\n%s", count, output.String())
	}
}

// TestStdioTransportStopsAtTheEndOfTheInput checks that the server returns
// when its input ends.
func TestStdioTransportStopsAtTheEndOfTheInput(t *testing.T) {
	var output strings.Builder
	if err := ServeStdio(context.Background(), testServer(), strings.NewReader(""), &output); err != nil {
		t.Fatalf("the server failed: %v", err)
	}
	if output.String() != "" {
		t.Errorf("the server wrote %q, want nothing", output.String())
	}
}

// TestStdioTransportReportsABrokenInput checks that a failure to read the
// input is reported.
func TestStdioTransportReportsABrokenInput(t *testing.T) {
	err := ServeStdio(context.Background(), testServer(), brokenReader{}, io.Discard)
	if err == nil {
		t.Fatal("the server should have reported the failure")
	}
}

// brokenReader always fails.
type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

// TestLogGoesToTheStandardError checks that the log never reaches the
// standard output.
func TestLogGoesToTheStandardError(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatalf("cannot make a pipe: %v", err)
	}
	original := os.Stderr
	os.Stderr = write
	Log(map[string]any{"event": "test", "tool": "pqc_status"})
	write.Close()
	os.Stderr = original
	data, err := io.ReadAll(read)
	if err != nil {
		t.Fatalf("cannot read the log: %v", err)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &entry); err != nil {
		t.Fatalf("the log is not JSON: %v", err)
	}
	if entry["event"] != "test" {
		t.Errorf("event: got %v, want test", entry["event"])
	}
}
