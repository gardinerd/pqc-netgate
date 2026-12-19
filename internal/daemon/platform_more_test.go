// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package daemon

import (
	"os"
	"os/exec"
	"testing"
)

func TestNetfilterQueueLoadedAgreesWithSys(t *testing.T) {
	_, err := os.Stat("/sys/module/nfnetlink_queue")
	if netfilterQueueLoaded() != (err == nil) {
		t.Fatal("the answer does not match /sys/module")
	}
}

func TestDropPrivileges(t *testing.T) {
	cmd := exec.Command("true")
	if err := dropPrivileges(cmd); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if cmd.SysProcAttr != nil {
			t.Fatal("a process that is not root was asked to change user")
		}
	} else if c := cmd.SysProcAttr; c == nil || c.Credential == nil || c.Credential.Uid != nobody || c.Credential.Gid != nobody {
		t.Fatalf("root would start the sender as %+v", c)
	}
}

func TestTheWindowsEventLogIsRefusedElsewhere(t *testing.T) {
	if _, err := openEventLog(); err == nil {
		t.Fatal("the Windows Event Log was opened on Linux")
	}
}
