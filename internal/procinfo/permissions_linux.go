// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package procinfo

import (
	"os"
	"strconv"
	"strings"
)

// The capability numbers from linux/capability.h.
const (
	capDacOverride   = 1
	capDacReadSearch = 2
	capSysPtrace     = 19
)

// PermissionIssue says why this process cannot identify the programs that
// belong to other users, or returns an empty string when it can.
//
// The operating system lists another user's open sockets only to a process
// that may read that user's files and trace its processes. A daemon without
// those rights still sees the connection, but reports its program as
// unknown.
func PermissionIssue() string {
	return permissionIssueFrom("/proc/self/status")
}

// permissionIssueFrom is PermissionIssue reading the status file at path.
func permissionIssueFrom(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	effective, ok := effectiveCapabilities(string(data))
	if !ok {
		return ""
	}
	var missing []string
	if effective&(1<<capSysPtrace) == 0 {
		missing = append(missing, "CAP_SYS_PTRACE")
	}
	if effective&(1<<capDacReadSearch) == 0 && effective&(1<<capDacOverride) == 0 {
		missing = append(missing, "CAP_DAC_READ_SEARCH")
	}
	if len(missing) == 0 {
		return ""
	}
	return "the daemon lacks " + strings.Join(missing, " and ") +
		", so a program owned by another user is reported as unknown"
}

// effectiveCapabilities reads the CapEff line of a process status file.
func effectiveCapabilities(status string) (uint64, bool) {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		value, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		return value, err == nil
	}
	return 0, false
}
