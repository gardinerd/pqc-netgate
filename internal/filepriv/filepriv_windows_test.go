// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package filepriv

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestTrustees(t *testing.T) {
	for sddl, want := range map[string][]string{
		"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)": {"SY", "BA"},
		"D:(D;;FA;;;WD)(A;;FR;;;BU)":      {"BU"},
		"D:(A;;FA;;;SY":                   nil,
		"O:BA":                            nil,
	} {
		if got := trustees(sddl); !slices.Equal(got, want) {
			t.Errorf("trustees(%q) = %v, want %v", sddl, got, want)
		}
	}
}

func TestFileOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if owner, err := fileOwner(path); err != nil || owner == "" {
		t.Fatalf("owner %q, err %v", owner, err)
	}
	if _, err := fileOwner(path + ".missing"); err == nil {
		t.Fatal("a file that does not exist has an owner")
	}
}

func TestPrivateInfoAfterRestrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Restrict(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if private, err := privateInfo(path, info); err != nil || !private {
		t.Fatalf("a restricted file: private %v, err %v", private, err)
	}
	if _, err := privateInfo(path+".missing", info); err == nil {
		t.Fatal("a file that does not exist was judged")
	}
}
