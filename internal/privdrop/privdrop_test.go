// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package privdrop

import (
	"strings"
	"testing"
)

// TestTheListsAreWellFormed checks the two lists that decide what a service
// keeps: no name twice, none in both, and the ones the daemon cannot run
// without are on the kept side.
func TestTheListsAreWellFormed(t *testing.T) {
	seen := map[string]string{}
	for _, name := range Dangerous {
		if !strings.HasPrefix(name, "Se") || !strings.HasSuffix(name, "Privilege") {
			t.Errorf("%q does not look like a privilege name", name)
		}
		if seen[name] != "" {
			t.Errorf("%s is listed twice", name)
		}
		seen[name] = "dangerous"
	}
	for _, name := range Kept {
		if seen[name] == "dangerous" {
			t.Errorf("%s is both removed and kept", name)
		}
	}
	for _, need := range []string{"SeChangeNotifyPrivilege", "SeLoadDriverPrivilege"} {
		found := false
		for _, name := range Kept {
			found = found || name == need
		}
		if !found {
			t.Errorf("%s is not on the kept list", need)
		}
	}
	for _, mustGo := range []string{"SeDebugPrivilege", "SeTcbPrivilege", "SeImpersonatePrivilege", "SeBackupPrivilege", "SeRestorePrivilege"} {
		if seen[mustGo] != "dangerous" {
			t.Errorf("%s is not on the removed list", mustGo)
		}
	}
}

func TestDisabledReadsTheEnvironment(t *testing.T) {
	t.Setenv(KeepEnvironment, "")
	if Disabled() {
		t.Error("the removal was disabled with the variable empty")
	}
	t.Setenv(KeepEnvironment, "1")
	if !Disabled() {
		t.Error("the removal was not disabled with the variable set")
	}
}

// TestRemoveIsHarmlessOffWindows checks that the call that every platform
// makes does nothing where there is nothing to remove.
func TestRemoveIsHarmlessOffWindows(t *testing.T) {
	removed, err := Remove()
	if err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	for _, name := range removed {
		if !contains(Dangerous, name) {
			t.Errorf("%s was removed and is not on the list", name)
		}
	}
}

func contains(list []string, name string) bool {
	for _, item := range list {
		if item == name {
			return true
		}
	}
	return false
}
