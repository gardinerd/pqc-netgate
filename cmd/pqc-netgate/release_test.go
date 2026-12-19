// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseRemovesTheRulesWhenNoDaemonRuns(t *testing.T) {
	called := 0
	previous := releaseRules
	t.Cleanup(func() { releaseRules = previous })
	releaseRules = func() (string, error) { called++; return "the rules were removed", nil }

	out, err := runCLI(t, "release", "--control-socket", filepath.Join(t.TempDir(), "none.sock"))
	if err != nil {
		t.Fatalf("release returned %v", err)
	}
	if called != 1 || !strings.Contains(out, "the rules were removed") {
		t.Errorf("the rules were removed %d times, and the output was %q", called, out)
	}
}

func TestReleaseRefusesWhileADaemonRunsUnlessForced(t *testing.T) {
	socket := fakeDaemon(t)
	called := 0
	previous := releaseRules
	t.Cleanup(func() { releaseRules = previous })
	releaseRules = func() (string, error) { called++; return "removed", nil }

	_, err := runCLI(t, "release", "--control-socket", socket)
	if err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("release returned %v, want a refusal that says the daemon is running", err)
	}
	if called != 0 {
		t.Fatal("the rules were removed under a running daemon")
	}
	if _, err := runCLI(t, "release", "--control-socket", socket, "--force"); err != nil || called != 1 {
		t.Fatalf("a forced release returned %v after %d removals", err, called)
	}
}

func TestReleaseReportsAFailure(t *testing.T) {
	previous := releaseRules
	t.Cleanup(func() { releaseRules = previous })
	releaseRules = func() (string, error) { return "", errors.New("removing the firewall rules needs root") }
	_, err := runCLI(t, "release", "--control-socket", filepath.Join(t.TempDir(), "none.sock"))
	if err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Fatalf("release returned %v", err)
	}
}
