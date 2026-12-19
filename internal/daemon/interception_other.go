// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux && !windows

package daemon

import (
	"fmt"
	"runtime"
)

// platformInterceptionIssue says what stands between the daemon and the
// interception on this platform.
//
// This platform has no interceptor, and the report says so rather than
// looking like a report from a host that was never watched.
//
// The second return value is false when there is nothing in the way.
func platformInterceptionIssue() (string, bool) {
	return fmt.Sprintf("the platform interceptor is not implemented on %s", runtime.GOOS), true
}
