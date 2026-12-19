// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package daemon

import (
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

func TestReportCountsConnections(t *testing.T) {
	d := newDaemon(t, testPolicy)
	emitHello := func(port uint16, posture, verdict string) {
		d.events.Emit(telemetry.Event{
			Time: time.Now(), Direction: telemetry.DirectionOutbound,
			SrcIP: "192.0.2.10", SrcPort: port, DstIP: "198.51.100.7", DstPort: 443,
			SNI: "a.example", Process: "curl", Posture: posture, Verdict: verdict,
		})
	}
	emitAnswer := func(port uint16, posture, verdict string) {
		d.events.Emit(telemetry.Event{
			Time: time.Now(), Direction: telemetry.DirectionInbound,
			SrcIP: "198.51.100.7", SrcPort: 443, DstIP: "192.0.2.10", DstPort: port,
			SNI: "a.example", Posture: posture, Verdict: verdict,
		})
	}
	// A hybrid connection, a classical one, one the answer got refused, one
	// refused outright and one that was never answered.
	emitHello(50001, "PQC_OFFERED", "accept")
	emitAnswer(50001, "PQC_NEGOTIATED", "mark")
	emitHello(50002, "CLIENT_CLASSICAL_ONLY", "accept")
	emitAnswer(50002, "CLIENT_CLASSICAL_ONLY", "accept")
	emitHello(50003, "PQC_OFFERED", "accept")
	emitAnswer(50003, "PQC_OFFERED_SERVER_CLASSICAL", "drop")
	emitHello(50004, "CLIENT_CLASSICAL_ONLY", "drop")
	emitHello(50005, "PQC_OFFERED", "accept")
	// What the daemon notes about itself is not a connection.
	d.events.Emit(telemetry.Event{Time: time.Now(), Direction: telemetry.DirectionOutbound, Posture: "UNKNOWN", Verdict: "mode-set"})

	want := map[string]ReportGroup{
		"PQC_NEGOTIATED":               {Flows: 1, PQC: 1},
		"CLIENT_CLASSICAL_ONLY":        {Flows: 2, Blocked: 1},
		"PQC_OFFERED_SERVER_CLASSICAL": {Flows: 1, Blocked: 1},
		"PQC_OFFERED":                  {Flows: 1},
	}
	got := byKey(d.report("", "posture"))
	if len(got) != len(want) {
		t.Errorf("the report has %d groups, want %d: %v", len(got), len(want), got)
	}
	for key, w := range want {
		g := got[key]
		if g.Flows != w.Flows || g.Blocked != w.Blocked || g.PQC != w.PQC {
			t.Errorf("%s: flows/blocked/pqc = %d/%d/%d, want %d/%d/%d", key, g.Flows, g.Blocked, g.PQC, w.Flows, w.Blocked, w.PQC)
		}
	}

	byName := byKey(d.report("", "sni"))["a.example"]
	if byName.Flows != 5 || byName.Blocked != 2 || byName.PQC != 1 {
		t.Errorf("a.example: flows/blocked/pqc = %d/%d/%d, want 5/2/1", byName.Flows, byName.Blocked, byName.PQC)
	}
	if curl := byKey(d.report("", "process"))["curl"]; curl.Flows != 5 {
		t.Errorf("curl flows = %d, want 5", curl.Flows)
	}
}
