// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"reflect"
	"strings"
	"testing"
)

func TestPorts(t *testing.T) {
	cases := []struct {
		policy string
		want   []uint16
		err    string
	}{
		{`mode = "audit"`, []uint16{443, 8443}, ""},
		{`ports = [853, 443, 853]`, []uint16{443, 853}, ""},
		{`ports = []`, nil, "at least one port"},
		{`ports = [0]`, nil, "not a port number"},
		{`ports = [70000]`, nil, "not a port number"},
		{"[protocols.ssh]\nports = [443]", nil, "already inspected as tls"},
		{"[protocols.gopher]", nil, "unknown protocol"},
		{"[protocols.smtp]\nports = [25]\n[protocols.ssh]\nports = [25]", nil, "already inspected as smtp"},
		{`pin_scope = "planet"`, nil, "unknown scope"},
	}
	for _, c := range cases {
		compiled, err := CompileBytes([]byte(c.policy), "test")
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: error %v, want one containing %q", c.policy, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.policy, err)
		} else if !reflect.DeepEqual(compiled.Ports, c.want) {
			t.Errorf("%s: ports %v, want %v", c.policy, compiled.Ports, c.want)
		}
	}
}

func TestProtocolDefaults(t *testing.T) {
	compiled, err := CompileBytes([]byte("[protocols.ssh]\n[protocols.smtp]\nblock = true"), "test")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Protocol{
		"ssh":  {Ports: []uint16{22}},
		"smtp": {Ports: []uint16{25, 587}, Block: true},
	}
	if !reflect.DeepEqual(compiled.Protocols, want) {
		t.Fatalf("protocols %+v, want %+v", compiled.Protocols, want)
	}
}
