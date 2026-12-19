// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package ratchet

import "testing"

func BenchmarkLookup(b *testing.B) {
	s, err := NewStore("")
	if err != nil {
		b.Fatal(err)
	}
	s.Pin("vault.example.gov", "203.0.113.7", 0x11ec, "X25519MLKEM768")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Lookup("vault.example.gov", "203.0.113.7")
	}
}
