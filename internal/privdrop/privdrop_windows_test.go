// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package privdrop

import (
	"testing"

	"golang.org/x/sys/windows"
)

// TestRemoveTakesThePrivilegesOutOfTheToken runs the removal on the token of
// the test process and then reads the token again. A privilege the process
// never had is fine; one it had must be gone, and the kept ones must not have
// been touched.
func TestRemoveTakesThePrivilegesOutOfTheToken(t *testing.T) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	kept := map[string]bool{}
	before, err := held(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range Kept {
		var luid windows.LUID
		pointer, _ := windows.UTF16PtrFromString(name)
		if windows.LookupPrivilegeValue(nil, pointer, &luid) == nil && before[luid] {
			kept[name] = true
		}
	}

	removed, err := Remove()
	if err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	t.Logf("removed %d privileges: %v", len(removed), removed)

	after, err := held(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range Dangerous {
		var luid windows.LUID
		pointer, _ := windows.UTF16PtrFromString(name)
		if windows.LookupPrivilegeValue(nil, pointer, &luid) == nil && after[luid] {
			t.Errorf("%s is still in the token", name)
		}
	}
	for name := range kept {
		var luid windows.LUID
		pointer, _ := windows.UTF16PtrFromString(name)
		windows.LookupPrivilegeValue(nil, pointer, &luid)
		if !after[luid] {
			t.Errorf("%s was taken out, and the daemon needs it", name)
		}
	}
}
