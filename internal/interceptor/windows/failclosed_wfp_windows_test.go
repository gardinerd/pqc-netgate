// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package windows

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// These tests use the real Windows Filtering Platform, so they need an
// elevated process, and they skip without one. They only ever name one
// address, 192.0.2.1, which is reserved for documentation and goes nowhere.
// A connection to it that is refused by a filter fails at once with "access
// denied", and one that is not refused times out or finds no route, which is
// how the tests tell the two apart.
const testAddress = "192.0.2.1:443"

func elevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		// The build and test gate sets this where it must prove the filters
		// work, so that a runner without the rights fails and does not pass by
		// skipping.
		if os.Getenv("PQC_REQUIRE_FILTERS") == "1" {
			t.Fatal("the filtering platform can be changed only by an elevated process, and this run must prove the filters work")
		}
		t.Skip("the filtering platform can be changed only by an elevated process")
	}
}

func refused(t *testing.T) bool {
	t.Helper()
	conn, err := net.DialTimeout("tcp", testAddress, 1500*time.Millisecond)
	if err == nil {
		conn.Close()
		return false
	}
	return errors.Is(err, windows.WSAEACCES)
}

func TestTheFiltersRefuseAZoneOnlyWhenTheDaemonIsGone(t *testing.T) {
	elevated(t)
	t.Cleanup(func() { _ = Release() })
	if err := Release(); err != nil {
		t.Fatalf("an earlier run could not be cleared: %v", err)
	}
	if refused(t) {
		t.Fatal("the address is refused before any filter was added")
	}

	g := &wfpGuard{}
	plan := []strictRule{{Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, Ports: []uint16{443}}}
	if err := g.Apply(plan); err != nil {
		t.Fatalf("Apply returned %v", err)
	}
	if refused(t) {
		t.Fatal("the zone is refused while the daemon's permit is in place")
	}

	// The daemon's session ends, which is what a crash does to it. The block
	// is persistent and is left alone.
	g.mu.Lock()
	_ = g.dynamic.Close()
	g.dynamic = nil
	g.mu.Unlock()
	if !refused(t) {
		t.Fatal("the zone is not refused after the daemon's session ended")
	}

	// A new daemon puts its permit back.
	if err := g.Apply(plan); err != nil {
		t.Fatalf("Apply after the session ended returned %v", err)
	}
	if refused(t) {
		t.Fatal("the zone is still refused after the daemon came back")
	}

	// An ordinary stop ends the session and leaves the blocks, so the zone
	// stays closed until a daemon runs again.
	if err := g.Leave(); err != nil {
		t.Fatalf("Leave returned %v", err)
	}
	if !refused(t) {
		t.Fatal("the zone is open after an ordinary stop")
	}

	// A daemon that comes back opens it, and a change of mode removes it.
	if err := g.Apply(plan); err != nil {
		t.Fatalf("Apply after a stop returned %v", err)
	}
	if refused(t) {
		t.Fatal("the zone is still refused after the daemon came back")
	}
	if err := g.Close(); err != nil {
		t.Fatalf("Close returned %v", err)
	}
	if refused(t) {
		t.Fatal("the zone is refused after the filters were closed")
	}

	// The release command opens a zone that no daemon is holding.
	if err := g.Apply(plan); err != nil {
		t.Fatal(err)
	}
	if err := g.Leave(); err != nil {
		t.Fatal(err)
	}
	if err := Release(); err != nil {
		t.Fatalf("Release returned %v", err)
	}
	if refused(t) {
		t.Fatal("the zone is refused after the release command")
	}
}

func TestAnEmptyPlanRemovesWhatAnEarlierDaemonLeft(t *testing.T) {
	elevated(t)
	t.Cleanup(func() { _ = Release() })
	first := &wfpGuard{}
	plan := []strictRule{{Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, Ports: []uint16{443}}}
	if err := first.Apply(plan); err != nil {
		t.Fatal(err)
	}
	first.mu.Lock()
	_ = first.dynamic.Close()
	first.dynamic = nil
	first.mu.Unlock()
	if !refused(t) {
		t.Fatal("the block is not in place")
	}
	// A daemon whose policy has no such zone clears it.
	if err := (&wfpGuard{}).Apply(nil); err != nil {
		t.Fatalf("Apply returned %v", err)
	}
	if refused(t) {
		t.Fatal("the block outlived a daemon whose policy has no such zone")
	}
}

func TestReleaseIsHarmlessWhenThereIsNothingToRelease(t *testing.T) {
	elevated(t)
	if err := Release(); err != nil {
		t.Fatalf("Release returned %v", err)
	}
	if err := Release(); err != nil {
		t.Fatalf("a second Release returned %v", err)
	}
}
