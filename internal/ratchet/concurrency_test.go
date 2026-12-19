// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package ratchet

import (
	"sync"
	"testing"
)

// TestALookupReturnsTheValuesAsTheyWere checks that a lookup gives the
// caller the entry as it was stored, and that changing what the caller got
// back does not change what the store holds.
func TestALookupReturnsTheValuesAsTheyWere(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	s.Pin("secure.gov", "203.0.113.9", 0x11EC, "X25519MLKEM768")

	entry, ok := s.Lookup("secure.gov", "203.0.113.9")
	if !ok {
		t.Fatal("the pinned endpoint was not found")
	}
	if entry.SNI != "secure.gov" {
		t.Errorf("the name is %q, want secure.gov", entry.SNI)
	}
	if entry.DstIP != "203.0.113.9" {
		t.Errorf("the address is %q, want 203.0.113.9", entry.DstIP)
	}
	if entry.Group != 0x11EC {
		t.Errorf("the group is %d, want %d", entry.Group, 0x11EC)
	}
	if entry.GroupName != "X25519MLKEM768" {
		t.Errorf("the group name is %q, want X25519MLKEM768", entry.GroupName)
	}
	if entry.Flows == 0 {
		t.Error("the entry does not count the flow that pinned it")
	}

	// What the caller got back is its own copy.
	entry.Group = 0x001D
	entry.GroupName = "X25519"
	entry.SNI = "changed.gov"

	again, ok := s.Lookup("secure.gov", "203.0.113.9")
	if !ok {
		t.Fatal("the pinned endpoint was not found the second time")
	}
	if again.Group != 0x11EC || again.GroupName != "X25519MLKEM768" {
		t.Errorf("the store now holds group %d (%q), want %d (X25519MLKEM768)", again.Group, again.GroupName, 0x11EC)
	}
	if again.SNI != "secure.gov" {
		t.Errorf("the store now holds the name %q, want secure.gov", again.SNI)
	}
}

// TestPinningWhileAnotherGoroutineReadsDoesNotTearTheEntry checks that a
// lookup never sees half of an entry that is being changed.
//
// The test is meant to be run with the race detector on, which is what
// reports a read of an entry that another goroutine is writing.
func TestPinningWhileAnotherGoroutineReadsDoesNotTearTheEntry(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	s.Pin("secure.gov", "203.0.113.9", 0x11EC, "X25519MLKEM768")

	var wg sync.WaitGroup
	done := make(chan struct{})

	// One goroutine keeps pinning the same endpoint, which changes the group
	// it is pinned with, until the reader has finished.
	wg.Add(1)
	go func() {
		defer wg.Done()
		groups := []uint16{0x11EC, 0x001D, 0x0018}
		names := []string{"X25519MLKEM768", "X25519", "SecP384r1"}
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			s.Pin("secure.gov", "203.0.113.9", groups[i%len(groups)], names[i%len(names)])
		}
	}()

	// Another goroutine reads the same entry over and over. Each answer has
	// to be a whole entry: the name and the address never change, and the
	// group always goes with its own name.
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(done)
		for reads := 0; reads < 500; reads++ {
			entry, ok := s.Lookup("secure.gov", "203.0.113.9")
			if !ok {
				t.Error("the pinned endpoint was not found")
				return
			}
			if entry.SNI != "secure.gov" {
				t.Errorf("the name is %q, want secure.gov", entry.SNI)
				return
			}
			if entry.DstIP != "203.0.113.9" {
				t.Errorf("the address is %q, want 203.0.113.9", entry.DstIP)
				return
			}
			switch entry.Group {
			case 0x11EC:
				if entry.GroupName != "X25519MLKEM768" {
					t.Errorf("the group %d goes with the name %q, want X25519MLKEM768", entry.Group, entry.GroupName)
					return
				}
			case 0x001D:
				if entry.GroupName != "X25519" {
					t.Errorf("the group %d goes with the name %q, want X25519", entry.Group, entry.GroupName)
					return
				}
			case 0x0018:
				if entry.GroupName != "SecP384r1" {
					t.Errorf("the group %d goes with the name %q, want SecP384r1", entry.Group, entry.GroupName)
					return
				}
			default:
				t.Errorf("the group is %d, want one of the pinned groups", entry.Group)
				return
			}
		}
	}()

	wg.Wait()
}
