// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"os"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

func captureEvents(d *Daemon) *[]telemetry.Event {
	var got []telemetry.Event
	d.events.Observer = func(e telemetry.Event) { got = append(got, e) }
	return &got
}

func TestAModeChangeRecordsBothModesAndWarns(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	got := captureEvents(d)
	resp := d.Handle(control.Request{Command: "mode.set", Mode: "enforce"})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	if warnings, _ := resp.Data.(map[string]any)["warnings"].([]string); len(warnings) == 0 {
		t.Error("switching to enforce returned no warning")
	}
	if len(*got) != 1 || !strings.Contains((*got)[0].Reason, "from audit to enforce") {
		t.Fatalf("events: %+v", *got)
	}
}

func TestAReloadRecordsTheFileAndItsWarnings(t *testing.T) {
	d := newDaemon(t, testPolicy)
	got := captureEvents(d)
	risky := "[[zones]]\nname = \"harmless\"\naction = \"enforce\"\nsni = [\"*.cloudsink.net\"]\n"
	if err := os.WriteFile(d.opts.ConfigPath, []byte(risky), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := d.Handle(control.Request{Command: "policy.reload"})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	if warnings, _ := resp.Data.(map[string]any)["warnings"].([]string); len(warnings) != 1 {
		t.Errorf("warnings: %v", warnings)
	}
	if len(*got) != 1 {
		t.Fatalf("events: %+v", *got)
	}
	for _, want := range []string{"sha256 ", "1 zone", "CrowdStrike Falcon"} {
		if !strings.Contains((*got)[0].Reason, want) {
			t.Errorf("the event %q does not mention %q", (*got)[0].Reason, want)
		}
	}
}

func TestClearingThePinsIsRecorded(t *testing.T) {
	d := newDaemon(t, testPolicy)
	d.ratchet.Pin("a.example", "203.0.113.7", 0x11ec, "X25519MLKEM768")
	got := captureEvents(d)
	if resp := d.Handle(control.Request{Command: "ratchet.clear"}); !resp.OK {
		t.Fatal(resp.Error)
	}
	if len(*got) != 1 || (*got)[0].Verdict != "ratchet-cleared" || !strings.Contains((*got)[0].Reason, "1 pinned") {
		t.Fatalf("events: %+v", *got)
	}
	if isHandshake((*got)[0]) {
		t.Error("clearing the pins is counted as a connection")
	}
}

// handshakeEvents is what the daemon recorded about connections, without what
// it recorded about itself.
func handshakeEvents(d *Daemon) []telemetry.Event {
	var out []telemetry.Event
	for _, e := range d.Events() {
		if isHandshake(e) {
			out = append(out, e)
		}
	}
	return out
}
