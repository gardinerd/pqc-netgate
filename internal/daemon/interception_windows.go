// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package daemon

// platformInterceptionIssue says what stands between the daemon and the
// interception on this platform.
//
// Windows has no kernel rule to install and no module to load. The driver
// is opened by the interceptor itself, and the interceptor says whether it
// is working.
//
// The second return value is false when there is nothing in the way.
func platformInterceptionIssue() (string, bool) {
	return "", false
}
