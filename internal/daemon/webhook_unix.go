// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package daemon

import (
	"os"
	"os/exec"
	"syscall"
)

// nobody is the conventional user and group with no privileges.
const nobody = 65534

func dropPrivileges(cmd *exec.Cmd) error {
	if os.Geteuid() != 0 {
		return nil
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	cmd.Dir = "/"
	return nil
}
