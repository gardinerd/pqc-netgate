// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package procinfo

import (
	"net/netip"
	"testing"
	"time"
)

// TestInfoString checks that an attribution reads the way an operator
// expects it to.
func TestInfoString(t *testing.T) {
	tests := []struct {
		name string
		info Info
		want string
	}{
		{name: "process only", info: Info{PID: 42, Process: "/usr/bin/netgate"}, want: "pid 42 /usr/bin/netgate"},
		{name: "unit only", info: Info{PID: 42, Unit: "netgate.service"}, want: "pid 42 netgate.service"},
		{name: "process and unit", info: Info{PID: 42, Process: "/usr/bin/netgate", Unit: "netgate.service"},
			want: "pid 42 /usr/bin/netgate netgate.service"},
		{name: "neither", info: Info{PID: 42}, want: "pid 42"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.info.String(); got != tc.want {
				t.Errorf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAMissIsRemembered checks that a lookup that finds nothing is kept, so
// that a busy port is not searched for on every packet.
func TestAMissIsRemembered(t *testing.T) {
	a := New()
	addr := netip.MustParseAddr("192.0.2.1")
	if _, ok := a.Lookup(addr, 8080); ok {
		t.Fatal("Lookup succeeded for an address that nothing listens on")
	}

	a.mu.Lock()
	entry, ok := a.cache["192.0.2.1:8080"]
	a.mu.Unlock()
	if !ok {
		t.Fatal("the miss was not kept")
	}
	if entry.info != (Info{}) {
		t.Errorf("the kept miss is %+v, want an empty attribution", entry.info)
	}
	if entry.found {
		t.Error("the kept miss must be remembered as a miss")
	}
	info, ok := a.Lookup(addr, 8080)
	if ok {
		t.Error("a remembered miss must still be reported as not found")
	}
	if info != (Info{}) {
		t.Errorf("the remembered answer is %+v, want an empty attribution", info)
	}
}

// TestAnAnswerDoesNotOutliveItsConnection checks that a port that is handed
// to another program is not still reported as the program that had it before.
func TestAnAnswerDoesNotOutliveItsConnection(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a := New()
	a.now = func() time.Time { return now }
	owner := Info{PID: 100, Process: "spotify.exe"}
	calls := 0
	find := func() (Info, bool) {
		calls++
		return owner, true
	}
	key := "192.0.2.1:50000"

	if got, _ := a.remember(key, find); got != owner {
		t.Fatalf("first answer is %+v, want %+v", got, owner)
	}
	now = now.Add(a.ttl / 2)
	a.remember(key, find)
	if calls != 1 {
		t.Fatalf("a fresh answer was looked up again: %d lookups, want 1", calls)
	}

	// The port is released and another program opens it.
	owner = Info{PID: 200, Process: "chrome.exe"}
	now = now.Add(a.ttl)
	if got, _ := a.remember(key, find); got.Process != "chrome.exe" {
		t.Errorf("an old answer was kept for a port that changed hands: got %+v", got)
	}
	if calls != 2 {
		t.Errorf("%d lookups, want 2", calls)
	}
}

// TestAMissIsLookedForAgainSoon checks that a socket that was not in the
// table at first is found when it appears, and not reported as unknown for as
// long as an answer is normally kept.
func TestAMissIsLookedForAgainSoon(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a := New()
	a.now = func() time.Time { return now }
	ready := false
	find := func() (Info, bool) {
		if !ready {
			return Info{}, false
		}
		return Info{PID: 7, Process: "node.exe"}, true
	}
	key := "192.0.2.1:50001"

	if _, ok := a.remember(key, find); ok {
		t.Fatal("found a socket that was not there")
	}
	ready = true
	now = now.Add(missTTL / 2)
	if _, ok := a.remember(key, find); ok {
		t.Error("a miss was not kept for a moment")
	}
	now = now.Add(missTTL)
	if got, ok := a.remember(key, find); !ok || got.Process != "node.exe" {
		t.Errorf("the socket was not found once the miss expired: %+v, %v", got, ok)
	}
}
