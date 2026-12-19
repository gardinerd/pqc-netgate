// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package daemon

import (
	"errors"
	"os/exec"
)

func dropPrivileges(*exec.Cmd) error {
	return errors.New("webhook alerts are not available on Windows yet; forward to the Event Log instead")
}
