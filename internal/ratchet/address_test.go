// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package ratchet

import "testing"

func TestHasAddress(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	if s.HasAddress("203.0.113.7") {
		t.Fatal("an empty store has a pin")
	}
	s.Pin("a.example", "203.0.113.7", 0x11ec, "X25519MLKEM768")
	s.Pin("ssh://203.0.113.8:22", "203.0.113.8", 0, "mlkem768x25519-sha256")
	if !s.HasAddress("203.0.113.7") {
		t.Fatal("a pinned address was not found")
	}
	if s.HasAddress("203.0.113.8") {
		t.Fatal("an SSH pin counted as a TLS pin")
	}
	key := Key("a.example", "203.0.113.7")
	sh := s.shardFor(key)
	sh.mu.Lock()
	sh.dropLocked(key)
	sh.mu.Unlock()
	if s.HasAddress("203.0.113.7") {
		t.Fatal("the address outlived its pin")
	}
	s.Pin("a.example", "203.0.113.7", 0x11ec, "X25519MLKEM768")
	for _, shard := range s.shards {
		shard.clear()
	}
	if s.HasAddress("203.0.113.7") {
		t.Fatal("the address outlived a clear")
	}
}
