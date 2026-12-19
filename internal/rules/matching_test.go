// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import (
	"fmt"
	"testing"
)

func fires(t *testing.T, match string, flow Flow) bool {
	t.Helper()
	set, err := Compile([]byte(`
[[rules]]
id = 200100
phase = "client_hello"
description = "a test rule"
severity = "medium"
score = 5

[rules.match]
`+match+"\n"), "test", ScopeOperator)
	if err != nil {
		t.Fatalf("%s did not compile: %v", match, err)
	}
	return len(set.Evaluate(flow, PhaseClientHello).Matched) == 1
}

func TestWhatARuleMatches(t *testing.T) {
	port := func(n int) Flow { return Flow{RemotePort: n} }
	local := func(n int) Flow { return Flow{LocalPort: n} }
	client := func(v string) Flow { return Flow{ClientVersion: v} }
	server := func(v string) Flow { return Flow{ServerVersion: v} }
	legacy := func(v string) Flow { return Flow{LegacyVersion: v} }
	suite := func(v string) Flow { return Flow{CipherSuite: v} }
	group := func(v string) Flow { return Flow{ServerGroup: v} }
	groups := func(v ...string) Flow { return Flow{ClientGroups: v} }
	process := func(v string) Flow { return Flow{Process: v} }
	sni := func(v string) Flow { return Flow{SNI: v} }

	cases := []struct {
		match string
		flow  Flow
		want  bool
	}{
		// Both ends of a range are inside it.
		{`remote_port = { in_range = [400, 500] }`, port(399), false},
		{`remote_port = { in_range = [400, 500] }`, port(400), true},
		{`remote_port = { in_range = [400, 500] }`, port(500), true},
		{`remote_port = { in_range = [400, 500] }`, port(501), false},
		{`remote_port = { not_in_range = [400, 500] }`, port(501), true},
		{`local_port = { at_least = 1024 }`, local(1023), false},
		{`local_port = { at_least = 1024 }`, local(1024), true},
		{`local_port = { at_most = 1024 }`, local(1024), true},
		{`local_port = { at_most = 1024 }`, local(1025), false},

		{`client_version = { in_range = ["TLS1.1", "TLS1.2"] }`, client("TLS1.0"), false},
		{`client_version = { in_range = ["TLS1.1", "TLS1.2"] }`, client("TLS1.1"), true},
		{`client_version = { in_range = ["TLS1.1", "TLS1.2"] }`, client("TLS1.2"), true},
		{`client_version = { in_range = ["TLS1.1", "TLS1.2"] }`, client("TLS1.3"), false},
		{`client_version = { in_range = ["TLS1.1", "TLS1.2"] }`, client("0x7F1C"), false},
		{`server_version = { at_least = "TLS1.3" }`, server("TLS1.2"), false},
		{`server_version = { at_least = "TLS1.3" }`, server("TLS1.3"), true},
		{`server_version = { at_least = "TLS1.3" }`, server("nonsense"), false},
		{`server_version = { at_most = "TLS1.1" }`, server("TLS1.1"), true},
		{`server_version = { at_most = "TLS1.1" }`, server("TLS1.2"), false},
		{`server_version = { at_most = "TLS1.1" }`, server("nonsense"), false},

		{`server_version = { is_weak = true }`, server("0x0300"), true},
		{`server_version = { is_weak = true }`, server("TLS1.0"), true},
		{`server_version = { is_weak = true }`, server("TLS1.1"), true},
		{`server_version = { is_weak = true }`, server("TLS1.2"), false},
		{`server_version = { is_weak = true }`, server("TLS1.3"), false},
		{`server_version = { at_most = "TLS1.1" }`, server("0x0300"), true},
		{`server_version = { at_most = "SSL3.0" }`, server("0x0300"), true},
		{`server_version = { at_most = "SSL3.0" }`, server("TLS1.0"), false},
		{`cipher_suite = { is_weak = true }`, suite("TLS_RSA_WITH_RC4_128_SHA"), true},
		{`cipher_suite = { is_weak = true }`, suite("TLS_AES_128_GCM_SHA256"), false},

		{`legacy_version = { equals = "TLS1.0" }`, legacy("TLS1.0"), true},
		{`legacy_version = { is_weak = true }`, legacy("TLS1.0"), true},
		{`legacy_version = { is_weak = true }`, legacy("TLS1.2"), false},
		{`legacy_version = { at_least = "TLS1.2" }`, legacy("TLS1.2"), true},

		{`server_group = { is_classical = true }`, group("X25519"), true},
		{`server_group = { is_classical = true }`, group("X25519MLKEM768"), false},
		{`client_groups = { is_classical = true }`, groups("X25519", "SecP256r1"), true},
		{`client_groups = { is_classical = true }`, groups("X25519", "X25519MLKEM768"), false},
		{`client_groups = { is_classical = true }`, groups(), false},
		{`client_groups = { is_post_quantum = true }`, groups("X25519", "X25519MLKEM768"), true},
		{`client_groups = { is_post_quantum = true }`, groups("X25519"), false},

		// A * is any run of characters, a path separator included.
		{`process = { matches = "/usr/*" }`, process("/usr/bin/curl"), true},
		{`process = { matches = "*/curl" }`, process("/usr/bin/curl"), true},
		{`process = { matches = "*/curl" }`, process("/usr/bin/wget"), false},
		{`process = { matches = "/usr/*/c?rl" }`, process("/usr/local/bin/curl"), true},
		{`process = { matches = "/usr/bin/[cw]*" }`, process("/usr/bin/wget"), true},
		{`sni = { matches = "*.example.com" }`, sni("a.b.example.com"), true},
		{`sni = { matches = "*.example.com" }`, sni("example.org"), false},

		{`sni = { begins_with = "api." }`, sni("api.example.com"), true},
		{`sni = { ends_with = ".internal" }`, sni("db.internal"), true},
		{`sni = { contains = "stag" }`, sni("api.staging.example"), true},
		{`sni = { matches_regex = "^db[0-9]+$" }`, sni("db42"), true},
		{`sni = { in_set = ["a.example", "b.example"] }`, sni("b.example"), true},
		{`client_groups = { contains = "X25519" }`, groups("X25519MLKEM768"), false},
		{`client_groups = { has_group = "X25519" }`, groups("SecP256r1", "X25519"), true},
		{`client_groups = { lacks_group = "X25519" }`, groups("SecP256r1"), true},

		// Nothing is known about the flow, so not even a negated rule fires.
		{`sni = { not_equals = "a.example" }`, Flow{}, false},
		{`remote_port = { not_at_most = 1024 }`, Flow{}, false},
	}
	for n, tc := range cases {
		t.Run(fmt.Sprintf("%02d %s", n, tc.match), func(t *testing.T) {
			if got := fires(t, tc.match, tc.flow); got != tc.want {
				t.Errorf("flow %+v: fired = %v, want %v", tc.flow, got, tc.want)
			}
		})
	}
}

func TestEachTransformation(t *testing.T) {
	cases := []struct {
		transform Transform
		in, out   string
	}{
		{TransformLowercase, "Example.COM", "example.com"},
		{TransformUppercase, "example", "EXAMPLE"},
		{TransformTrim, "  a  ", "a"},
		{TransformStripPort, "example.com:8443", "example.com"},
		{TransformStripPort, "example.com", "example.com"},
		{TransformStripPort, "example.com:", "example.com:"},
		{TransformStripPort, "example.com:https", "example.com:https"},
		{TransformFirstLabel, "api.example.com", "api"},
		{TransformFirstLabel, "localhost", "localhost"},
		{TransformLastLabel, "api.example.com", "com"},
		{TransformLastLabel, "localhost", "localhost"},
		{TransformLastLabel, "example.", "example."},
		{TransformStripDot, "example.com.", "example.com"},
		{Transform("unheard_of"), "same", "same"},
	}
	for _, tc := range cases {
		if got := transformString(tc.transform, tc.in); got != tc.out {
			t.Errorf("%s(%q) = %q, want %q", tc.transform, tc.in, got, tc.out)
		}
	}
	list := value{kind: kindList, list: []string{"H2", "HTTP/1.1"}}
	if got := applyTransforms(list, []Transform{TransformLowercase}); got.list[0] != "h2" || got.list[1] != "http/1.1" {
		t.Errorf("a list was transformed to %v", got.list)
	}
	if got := applyTransforms(list, []Transform{TransformLowercase, TransformNone}); got.list[0] != "H2" {
		t.Errorf("none did not restore the value: %v", got.list)
	}
}
