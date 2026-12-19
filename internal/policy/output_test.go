// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import "testing"

func TestLoggingAndAlerts(t *testing.T) {
	c, err := CompileBytes([]byte(`mode = "audit"
[logging]
events = "findings"
max_size = "5MB"
keep = 7
forward = ["journald", "syslog", "journald"]
hostnames = "hashed"
[alerts]
on = ["refused", "downgrade"]
webhook = "https://hooks.example/T0K3N"
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	if c.Logging.Events != "findings" || c.Logging.MaxBytes != 5<<20 || c.Logging.Keep != 7 || len(c.Logging.Forward) != 2 || c.Logging.Hostnames != "hashed" {
		t.Fatalf("%+v", c.Logging)
	}
	if len(c.Alerts.On) != 2 || c.Alerts.Webhook == "" {
		t.Fatalf("%+v", c.Alerts)
	}
	for _, bad := range []string{
		"[logging]\nevents = \"some\"", "[logging]\nhostnames = \"md5\"", "[logging]\nmax_size = \"12\"",
		"[logging]\nkeep = 0", "[logging]\nforward = [\"pigeon\"]", "[alerts]\non = [\"tuesday\"]",
		"[alerts]\non = [\"refused\"]\nwebhook = \"ftp://x\"", "[alerts]\nwebhook = \"https://x\"",
	} {
		if _, err := CompileBytes([]byte("mode = \"audit\"\n"+bad), "test"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestMonitorMode(t *testing.T) {
	c, err := CompileBytes([]byte(`mode = "monitor"
[[zones]]
name = "strict"
action = "enforce"
sni = ["bank.example"]
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	if action, _ := c.DecideWithScore(Flow{SNI: "bank.example"}, 1000); action != ActionAudit {
		t.Fatalf("monitor mode decided %q", action)
	}
	if _, err := CompileBytes([]byte(`mode = "audit"
[[zones]]
name = "x"
action = "monitor"
sni = ["a.example"]
`), "test"); err == nil {
		t.Fatal("monitor was accepted as the action of a zone")
	}
}
