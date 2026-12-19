// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestTheReadGroupOfAnEarlierWindowsPolicyIsRepaired(t *testing.T) {
	old := "mode = \"audit\"\r\n\r\n# who may read\r\n[dashboard]\r\nread_group = \"pqc-netgate\" # the group\r\n\r\n[protocols.ssh]\r\nblock = true\r\n"
	got, changed := migrateWindowsReadGroup(old)
	if !changed {
		t.Fatal("the policy that names the group pqc-netgate was not changed")
	}
	want := "mode = \"audit\"\r\n\r\n# who may read\r\n[dashboard]\r\nread_group = \"S-1-5-32-545\" # the group\r\n\r\n[protocols.ssh]\r\nblock = true\r\n"
	if got != want {
		t.Errorf("the repaired policy is\n%q\nwant\n%q", got, want)
	}
	again, changed := migrateWindowsReadGroup(got)
	if changed || again != got {
		t.Error("the repair changed a policy that it had already repaired")
	}
}

func TestOnlyTheReadGroupOfTheDashboardIsRepaired(t *testing.T) {
	for name, text := range map[string]string{
		"a group the operator chose":     "[dashboard]\nread_group = \"analysts\"\n",
		"the Users group already":        "[dashboard]\nread_group = \"S-1-5-32-545\"\n",
		"the same word in another table": "[other]\nread_group = \"pqc-netgate\"\n",
		"no group at all":                "mode = \"audit\"\n",
	} {
		if got, changed := migrateWindowsReadGroup(text); changed || got != text {
			t.Errorf("%s: the policy was changed to %q", name, got)
		}
	}
}
