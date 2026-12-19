// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package ratchet

import "testing"

func TestChangedSignalsANewPinAndNotARepeat(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	s.Pin("a.example", "203.0.113.7", 0x11ec, "X25519MLKEM768")
	select {
	case <-s.Changed():
	default:
		t.Fatal("a new pin was not signalled")
	}
	s.Pin("a.example", "203.0.113.7", 0x11ec, "X25519MLKEM768")
	select {
	case <-s.Changed():
		t.Fatal("a pin that was already there was signalled as new")
	default:
	}
}
