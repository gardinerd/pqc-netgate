// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux && amd64

package sandbox

import (
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTheOlderWaysToOpenAFileAreDeniedToo(t *testing.T) {
	for _, call := range []uintptr{unix.SYS_OPEN, unix.SYS_CREAT, unix.SYS_UNLINK} {
		if !slices.Contains(legacyCalls(), call) || !slices.Contains(denied(), uint32(call)) {
			t.Errorf("system call %d is not denied", call)
		}
	}
}
