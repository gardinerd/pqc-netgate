// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package procinfo

import (
	"net/netip"
	"testing"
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
