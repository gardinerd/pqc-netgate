// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"reflect"
	"strings"
	"testing"
)

// TestReorderArgs checks that a flag written after the argument it belongs to
// still reaches the parser, because that is how people write commands.
func TestReorderArgs(t *testing.T) {
	app := newApp()

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "a flag after the argument moves in front of it",
			args: []string{"pqc-netgate", "probe", "host:443", "--expect-pqc"},
			want: []string{"pqc-netgate", "probe", "--expect-pqc", "host:443"},
		},
		{
			name: "a flag that takes a value keeps its value",
			args: []string{"pqc-netgate", "report", "--since", "24h"},
			want: []string{"pqc-netgate", "report", "--since", "24h"},
		},
		{
			name: "a flag with a value after the argument keeps both",
			args: []string{"pqc-netgate", "report", "now", "--group-by", "sni"},
			want: []string{"pqc-netgate", "report", "--group-by", "sni", "now"},
		},
		{
			name: "a flag written as name equals value is left alone",
			args: []string{"pqc-netgate", "report", "now", "--since=24h"},
			want: []string{"pqc-netgate", "report", "--since=24h", "now"},
		},
		{
			name: "arguments that follow a double dash are never moved",
			args: []string{"pqc-netgate", "probe", "--", "--expect-pqc"},
			want: []string{"pqc-netgate", "probe", "--", "--expect-pqc"},
		},
		{
			name: "the order of the flags themselves is kept",
			args: []string{"pqc-netgate", "report", "now", "--group-by", "sni", "--since", "1h"},
			want: []string{"pqc-netgate", "report", "--group-by", "sni", "--since", "1h", "now"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reorderArgs(app, tc.args)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("reorderArgs(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

// TestProbeAcceptsTheFlagAfterTheAddress checks the command end to end: the
// address is read from the argument and the flag is still applied.
func TestProbeAcceptsTheFlagAfterTheAddress(t *testing.T) {
	err := runApp([]string{"pqc-netgate", "probe", "127.0.0.1:1", "--expect-pqc"})
	if err == nil {
		t.Fatal("a probe of a port with nothing on it must fail")
	}
	if strings.Contains(err.Error(), "give one address") {
		t.Fatalf("the address was not read: %v", err)
	}
}
