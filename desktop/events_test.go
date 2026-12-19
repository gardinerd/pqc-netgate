// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import "testing"

func TestWhyURL(t *testing.T) {
	base := "http://127.0.0.1:5000/#abc"
	for host, want := range map[string]string{
		"bank.example":         base + "&why=bank.example",
		"2001:db8::1":          base + "&why=2001:db8::1",
		"":                     base,
		"a.example';calc;'":    base,
		"a.example\n$(whoami)": base,
		"a.example&why=other":  base,
	} {
		if got := whyURL(base, host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}

func TestRefusals(t *testing.T) {
	data := map[string]any{"cursor": 7, "events": []map[string]any{
		{"verdict": "drop", "sni": "old.example"},
		{"verdict": "accept", "sni": "fine.example"},
		{"verdict": "drop", "direction": "inbound", "src_ip": "203.0.113.7"},
	}}
	hosts, cursor, err := refusals(data)
	if err != nil || cursor != 7 || len(hosts) != 2 || hosts[0] != "old.example" || hosts[1] != "203.0.113.7" {
		t.Fatalf("%v %d %v", hosts, cursor, err)
	}
}
