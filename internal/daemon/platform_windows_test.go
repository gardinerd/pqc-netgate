// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package daemon

import (
	"os/exec"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

func TestNothingStandsInTheWayOfInterception(t *testing.T) {
	if reason, blocked := platformInterceptionIssue(); blocked || reason != "" {
		t.Fatalf("blocked %v, reason %q", blocked, reason)
	}
}

func TestWebhooksAreRefusedOnWindows(t *testing.T) {
	cmd := exec.Command("cmd")
	if err := dropPrivileges(cmd); err == nil {
		t.Fatal("a webhook sender would be started with the daemon's privileges")
	}
	if cmd.SysProcAttr != nil {
		t.Fatalf("the command was changed: %+v", cmd.SysProcAttr)
	}
}

func TestTheEventLog(t *testing.T) {
	f, err := openEventLog()
	if err != nil {
		t.Skipf("the Event Log cannot be opened here: %v", err)
	}
	defer f.close()
	if err := f.send(telemetry.Event{}, ""); err != nil {
		t.Fatal(err)
	}
}
