// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
)

func TestSetReadGroupChangesOnlyTheGroup(t *testing.T) {
	cases := map[string]struct{ in, group, want string }{
		"replaces the value and keeps the comment": {
			"mode = \"audit\"\n\n[dashboard]\nread_group = \"S-1-5-32-545\" # users\n\n[logging]\nevents = \"all\"\n",
			"none",
			"mode = \"audit\"\n\n[dashboard]\nread_group = \"\" # users\n\n[logging]\nevents = \"all\"\n",
		},
		"a group by name": {
			"[dashboard]\nread_group = \"pqc-netgate\"\n", "Readers",
			"[dashboard]\nread_group = \"Readers\"\n",
		},
		"adds the line to a table that has none": {
			"[dashboard]\n\n[logging]\nevents = \"all\"\n", "none",
			"[dashboard]\nread_group = \"\"\n\n[logging]\nevents = \"all\"\n",
		},
		"adds the table to a policy that has none": {
			"mode = \"audit\"\n", "S-1-5-32-545",
			"mode = \"audit\"\n\n[dashboard]\nread_group = \"S-1-5-32-545\"\n",
		},
		"does not touch a read_group of another table": {
			"[logging]\n# read_group = \"x\"\n[dashboard]\nread_group = \"y\"\n", "none",
			"[logging]\n# read_group = \"x\"\n[dashboard]\nread_group = \"\"\n",
		},
		"keeps Windows line endings": {
			"[dashboard]\r\nread_group = \"a\"\r\n", "none",
			"[dashboard]\r\nread_group = \"\"\r\n",
		},
	}
	for name, c := range cases {
		got, changed := setReadGroup(c.in, c.group)
		if !changed || got != c.want {
			t.Errorf("%s:\n got %q\nwant %q (changed %v)", name, got, c.want, changed)
		}
		if _, err := policy.CompileBytes([]byte(got), "test"); err != nil {
			t.Errorf("%s: the result is not a valid policy: %v", name, err)
		}
	}
}

func TestSetReadGroupSaysWhenThereIsNothingToChange(t *testing.T) {
	text := "[dashboard]\nread_group = \"\"\n"
	if got, changed := setReadGroup(text, "none"); changed || got != text {
		t.Errorf("an unchanged policy was reported as changed: %q", got)
	}
}

func TestPolicyReadersCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.toml")
	if err := os.WriteFile(path, []byte("[dashboard]\nread_group = \"S-1-5-32-545\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, "policy", "readers", "--config", path, "--group", "none")
	if err != nil {
		t.Fatalf("policy readers returned %v", err)
	}
	if !strings.Contains(out, "closed") {
		t.Errorf("the output is %q, want it to say the socket is closed", out)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `read_group = ""`) {
		t.Errorf("the policy is %q", data)
	}
	if _, err := runCLI(t, "policy", "readers", "--config", path); err == nil {
		t.Error("a missing --group was accepted")
	}
}

func TestTheServerDefaultChangesOnlyWhatThePackagePut(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		policy  string
		changed bool
	}{
		"the group the package puts":  {"[dashboard]\nread_group = \"S-1-5-32-545\"\n", true},
		"a group an operator chose":   {"[dashboard]\nread_group = \"Auditors\"\n", false},
		"the group of an old package": {"[dashboard]\nread_group = \"pqc-netgate\"\n", false},
		"no group at all":             {"mode = \"audit\"\n", false},
	} {
		path := filepath.Join(dir, "policy.toml")
		if err := os.WriteFile(path, []byte(c.policy), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runCLI(t, "policy", "readers", "--config", path, "--group", "none", "--only-if", "S-1-5-32-545"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data, _ := os.ReadFile(path)
		if got := string(data) != c.policy; got != c.changed {
			t.Errorf("%s: changed = %v, want %v (policy now %q)", name, got, c.changed, data)
		}
	}
}
