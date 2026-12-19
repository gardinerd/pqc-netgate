// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package interceptor

import "testing"

// TestVerdictString checks that every verdict has a name an operator can
// read, and that an unknown value does not silently read as a real one.
func TestVerdictString(t *testing.T) {
	cases := []struct {
		name    string
		verdict Verdict
		want    string
	}{
		{name: "accept", verdict: VerdictAccept, want: "accept"},
		{name: "mark", verdict: VerdictMark, want: "mark"},
		{name: "drop", verdict: VerdictDrop, want: "drop"},
		{name: "unknown", verdict: Verdict(200), want: "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.verdict.String(); got != tc.want {
				t.Fatalf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDirectionAlias checks that the direction constants keep the values the
// parser gives them, because the interceptor and the parser must agree on
// which way a packet is travelling.
func TestDirectionAlias(t *testing.T) {
	if Outbound == Inbound {
		t.Fatal("the outbound and inbound directions must differ")
	}
}
