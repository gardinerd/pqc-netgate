// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import "testing"

func TestMinTLSFor(t *testing.T) {
	c := &Compiled{MinTLS: 0x0303, Zones: []Zone{{Name: "strict", MinTLS: 0x0304}, {Name: "plain"}}}
	for zone, want := range map[string]uint16{"strict": 0x0304, "plain": 0x0303, "": 0x0303, "unheard of": 0x0303} {
		if got := c.MinTLSFor(zone); got != want {
			t.Errorf("zone %q: %#04x, want %#04x", zone, got, want)
		}
	}
}
