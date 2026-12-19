// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package privdrop

// Remove does nothing on this platform. The privileges of the daemon are
// bounded by the unit that starts it.
func Remove() ([]string, error) { return nil, nil }
