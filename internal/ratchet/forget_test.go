// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package ratchet

import "testing"

func TestForget(t *testing.T) {
	s, _ := NewStore("")
	s.Pin("a.example", "203.0.113.1", 1, "g")
	s.Pin("a.example", "203.0.113.2", 1, "g")
	s.Pin("b.example", "203.0.113.3", 1, "g")
	if _, ok := s.LookupName("a.example"); !ok {
		t.Fatal("the name is not pinned")
	}
	if n := s.Forget("a.example"); n != 2 {
		t.Fatalf("forgot %d, want 2", n)
	}
	if _, ok := s.LookupName("a.example"); ok {
		t.Fatal("the name is still pinned")
	}
	if n := s.Forget("203.0.113.3"); n != 1 || s.Len() != 0 {
		t.Fatalf("forgetting by address removed %d and left %d", n, s.Len())
	}
	if s.Forget("") != 0 {
		t.Fatal("an empty name removed something")
	}
}
