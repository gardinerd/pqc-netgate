// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package main

import (
	"context"
	"errors"
	"testing"
)

func TestElevatedAgreesWithTheDescription(t *testing.T) {
	want := "privileges:     not an administrator, the WinDivert interceptor is not available"
	if elevated() {
		want = "privileges:     administrator, the WinDivert interceptor is available"
	}
	lines := describePlatform()
	if lines[len(lines)-1] != want {
		t.Fatalf("got %q, want %q", lines[len(lines)-1], want)
	}
}

func TestRunAsServiceRunsInTheForegroundFromATerminal(t *testing.T) {
	want := errors.New("ran")
	if err := runAsService(func(context.Context) error { return want }); !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}
}
