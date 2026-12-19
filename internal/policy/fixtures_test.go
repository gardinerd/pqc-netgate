// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPolicyFixtures checks that every configuration in the testdata folder
// behaves the way its name says.
func TestPolicyFixtures(t *testing.T) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".toml") {
			continue
		}
		seen++
		path := filepath.Join("testdata", entry.Name())
		compiled, err := Compile(path)
		switch {
		case strings.HasPrefix(entry.Name(), "valid_"):
			if err != nil {
				t.Errorf("%s: a valid configuration was rejected: %v", entry.Name(), err)
				continue
			}
			if compiled == nil {
				t.Errorf("%s: a valid configuration produced nothing", entry.Name())
			}
		case strings.HasPrefix(entry.Name(), "invalid_"):
			if err == nil {
				t.Errorf("%s: an invalid configuration was accepted", entry.Name())
			}
		default:
			t.Errorf("%s: the fixture's name does not say whether it should be valid", entry.Name())
		}
	}
	if seen == 0 {
		t.Fatal("there are no policy fixtures")
	}
}
