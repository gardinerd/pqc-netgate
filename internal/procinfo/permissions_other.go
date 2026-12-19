// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package procinfo

// PermissionIssue is empty on the platforms where a process may be named
// without special rights.
func PermissionIssue() string { return "" }
