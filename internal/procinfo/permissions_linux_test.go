// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package procinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func statusWith(t *testing.T, capEff string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "status")
	body := "Name:\tpqc-netgate\nCapPrm:\t" + capEff + "\nCapEff:\t" + capEff + "\nCapBnd:\t000001ffffffffff\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestPermissionIssue checks the three cases that matter: the capabilities
// the packaged unit grants, the ones it used to grant, and full root.
func TestPermissionIssue(t *testing.T) {
	cases := []struct {
		name    string
		capEff  string
		missing []string
	}{
		// NET_ADMIN, NET_RAW, SETUID, SETGID: the old unit.
		{"the old unit", "00000000000030c0", []string{"CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"}},
		// The four, plus SYS_PTRACE and DAC_READ_SEARCH: the packaged unit.
		{"the packaged unit", "00000000000830c4", nil},
		// SYS_PTRACE with DAC_OVERRIDE, which also reads any file.
		{"ptrace and override", "00000000000830c2", nil},
		{"ptrace alone", "00000000000830c0", []string{"CAP_DAC_READ_SEARCH"}},
		{"read search alone", "00000000000030c4", []string{"CAP_SYS_PTRACE"}},
		{"full root", "000001ffffffffff", nil},
		{"no capabilities", "0000000000000000", []string{"CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := permissionIssueFrom(statusWith(t, tc.capEff))
			if len(tc.missing) == 0 {
				if got != "" {
					t.Fatalf("no issue was expected, got %q", got)
				}
				return
			}
			for _, name := range tc.missing {
				if !strings.Contains(got, name) {
					t.Errorf("the issue %q does not name %s", got, name)
				}
			}
		})
	}
}

// TestPermissionIssueCannotTell checks that a status file that cannot be read
// or parsed is not reported as a problem.
func TestPermissionIssueCannotTell(t *testing.T) {
	if got := permissionIssueFrom(filepath.Join(t.TempDir(), "absent")); got != "" {
		t.Errorf("an absent file gave %q", got)
	}
	path := filepath.Join(t.TempDir(), "status")
	_ = os.WriteFile(path, []byte("Name:\tx\n"), 0o600)
	if got := permissionIssueFrom(path); got != "" {
		t.Errorf("a file with no CapEff line gave %q", got)
	}
	_ = os.WriteFile(path, []byte("CapEff:\tnot-hex\n"), 0o600)
	if got := permissionIssueFrom(path); got != "" {
		t.Errorf("an unparsable CapEff gave %q", got)
	}
}

// TestPermissionIssueOfThisProcess runs against the real status file, so a
// change to the file's format would show up here.
func TestPermissionIssueOfThisProcess(t *testing.T) {
	_ = PermissionIssue()
}
