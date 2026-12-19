// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package windows

import (
	"context"
	"testing"
)

func TestAttachIsRefusedOffWindows(t *testing.T) {
	if err := New(Options{}).Attach(context.Background()); err == nil {
		t.Fatal("WinDivert was attached on a system that is not Windows")
	}
}

func TestASniffedHandleSendsNothing(t *testing.T) {
	if err := (sniffed{}).send([]byte{1}, nil); err != nil {
		t.Fatal(err)
	}
}
