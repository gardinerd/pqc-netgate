// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build e2e

package e2e

import "net/netip"

// netipMust parses an address, for the tests.
func netipMust(s string) netip.Addr { return netip.MustParseAddr(s) }
