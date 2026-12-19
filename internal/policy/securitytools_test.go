// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"strings"
	"testing"
)

func TestWarnings(t *testing.T) {
	zone := func(action, criteria string) string {
		return "[[zones]]\nname = \"z\"\naction = \"" + action + "\"\n" + criteria + "\n"
	}
	cases := []struct {
		name   string
		policy string
		want   string
	}{
		{"audit everything", `mode = "audit"`, ""},
		{"ratchet everything", `mode = "ratchet"`, ""},
		{"enforce everything", `mode = "enforce"`, "global mode is enforce"},
		{"vendor wildcard", zone("enforce", `sni = ["*.cloudsink.net"]`), "CrowdStrike"},
		{"vendor host", zone("enforce", `sni = ["ts01-b.cloudsink.net"]`), "CrowdStrike"},
		{"vendor in capitals", zone("enforce", `sni = ["*.SentinelOne.NET"]`), "SentinelOne"},
		{"every name", zone("enforce", `sni = ["*"]`), "Microsoft Defender"},
		{"agent path", zone("enforce", `process = ["/opt/CrowdStrike"]`), "CrowdStrike"},
		{"agent binary", zone("enforce", `process = ["/var/ossec/bin/wazuh-agentd"]`), "Wazuh"},
		{"every program", zone("enforce", `process = ["/"]`), "Wazuh"},
		{"every IPv4 address", zone("enforce", `cidrs = ["0.0.0.0/0"]`), "every address"},
		{"every IPv6 address", zone("enforce", `cidrs = ["::/0"]`), "every address"},
		{"unrelated name", zone("enforce", `sni = ["vault.internal"]`), ""},
		{"lookalike name", zone("enforce", `sni = ["notcloudsink.net"]`), ""},
		{"unrelated program", zone("enforce", `process = ["/usr/bin/curl"]`), ""},
		{"private range", zone("enforce", `cidrs = ["10.0.0.0/8"]`), ""},
		{"vendor in audit", zone("audit", `sni = ["*.cloudsink.net"]`), ""},
		{"vendor in ratchet", zone("ratchet", `sni = ["*.cloudsink.net"]`), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			compiled, err := CompileBytes([]byte(c.policy), "test")
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(compiled.Warnings(), "\n")
			if c.want == "" && got != "" {
				t.Fatalf("unexpected warning: %s", got)
			}
			if !strings.Contains(got, c.want) {
				t.Fatalf("warnings are %q, want one containing %q", got, c.want)
			}
		})
	}
}

func TestSecurityTool(t *testing.T) {
	cases := []struct{ sni, process, want string }{
		{"ts01-b.cloudsink.net", "", "CrowdStrike Falcon"},
		{"TS01.CloudSink.Net.", "", "CrowdStrike Falcon"},
		{"", `C:\Program Files\SentinelOne\Agent\agent.exe`, "SentinelOne"},
		{"", "/var/ossec/bin/wazuh-agentd", "Wazuh"},
		{"example.com", "/usr/bin/curl", ""},
		{"cloudsink.net.example.com", "", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := SecurityTool(c.sni, c.process); got != c.want {
			t.Errorf("SecurityTool(%q, %q) = %q, want %q", c.sni, c.process, got, c.want)
		}
	}
}
