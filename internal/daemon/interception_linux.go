// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package daemon

import "os"

// platformInterceptionIssue says what stands between the daemon and the
// interception on this platform.
//
// The second return value is false when there is nothing in the way.
func platformInterceptionIssue() (string, bool) {
	if os.Geteuid() != 0 {
		return "the daemon is not root, so it cannot install the interception rules", true
	}
	if !netfilterQueueLoaded() {
		return "the netfilter queue is not loaded, so the kernel module nfnetlink_queue is needed", true
	}
	return "", false
}

// netfilterQueueLoaded says whether the kernel carries the netfilter queue.
func netfilterQueueLoaded() bool {
	_, err := os.Stat("/sys/module/nfnetlink_queue")
	return err == nil
}
