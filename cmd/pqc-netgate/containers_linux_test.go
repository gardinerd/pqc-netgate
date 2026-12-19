// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDescribeContainers(t *testing.T) {
	dir := t.TempDir()
	make := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	make("eth0")
	make("br0/brif/eth1")
	if got := describeContainers(dir); got != nil {
		t.Fatalf("a bridge with no containers on it was reported: %v", got)
	}
	make("docker0/brif/veth12ab")
	make("docker0/brif/veth34cd")
	got := strings.Join(describeContainers(dir), "\n")
	if !strings.Contains(got, "NOT COVERED: 2 bridged container interface(s) on docker0") {
		t.Fatalf("got %q", got)
	}
}
