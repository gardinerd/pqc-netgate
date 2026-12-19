// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorDescribesALinuxHost(t *testing.T) {
	present := t.TempDir()
	missing := filepath.Join(present, "nfnetlink_queue")
	for _, c := range []struct {
		name   string
		euid   int
		module string
		want   []string
	}{
		{"ready", 0, present, []string{"root, the nftables interceptor is available", "netfilter queue: loaded"}},
		{"not root", 1000, present, []string{"not root, the nftables interceptor needs root", "netfilter queue: loaded"}},
		{"no module", 0, missing, []string{"root, the nftables interceptor is available", "netfilter queue: not loaded"}},
		{"neither", 1000, missing, []string{"not root", "netfilter queue: not loaded"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(describeLinux(c.euid, c.module), "\n")
			for _, want := range c.want {
				if !strings.Contains(got, want) {
					t.Errorf("the description does not say %q:\n%s", want, got)
				}
			}
		})
	}
}
