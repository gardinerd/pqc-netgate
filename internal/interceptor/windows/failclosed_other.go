// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package windows

// Release has nothing to remove where the Windows Filtering Platform does not
// exist.
func Release() error { return nil }
