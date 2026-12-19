// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// handshake builds the two events of one connection.
//
// The client hello is the message the host sent and the server hello is the
// answer it received, so the two carry the same connection in opposite
// directions.
func handshake(process string, unit string, address string, name string, client string, server string, verdict string, port uint16) []telemetry.Event {
	now := time.Now().UTC()
	outbound := telemetry.Event{
		Time:      now,
		Direction: telemetry.DirectionOutbound,
		SrcIP:     "10.0.0.1",
		SrcPort:   port,
		DstIP:     address,
		DstPort:   443,
		SNI:       name,
		Posture:   client,
		Verdict:   verdict,
		Process:   process,
		Unit:      unit,
	}
	inbound := telemetry.Event{
		Time:      now,
		Direction: telemetry.DirectionInbound,
		SrcIP:     address,
		SrcPort:   443,
		DstIP:     "10.0.0.1",
		DstPort:   port,
		SNI:       name,
		Posture:   server,
		Verdict:   verdict,
		Process:   process,
		Unit:      unit,
	}
	return []telemetry.Event{outbound, inbound}
}

// emit puts a set of events into the daemon.
func emit(d *Daemon, events ...telemetry.Event) {
	for _, e := range events {
		d.events.Emit(e)
	}
}

// TestTheSummaryCountsAKnownSetOfEvents checks the figures of the summary
// against a set of events whose answers are known.
func TestTheSummaryCountsAKnownSetOfEvents(t *testing.T) {
	d := newDaemon(t, testPolicy)

	classical := tlsinspect.PostureClientClassicalOnly.String()
	offered := tlsinspect.PosturePQCOfferedServerClassical.String()
	pqc := tlsinspect.PosturePQCNegotiated.String()

	// One classical connection, seen from both ends.
	emit(d, handshake("curl", "web.service", "203.0.113.10", "server.example", classical, classical, "accept", 51001)...)
	// One connection that negotiated a post-quantum key exchange.
	emit(d, handshake("curl", "web.service", "203.0.113.11", "pqc.example", offered, pqc, "accept", 51002)...)
	// One connection the policy refused.
	emit(d, handshake("wget", "batch.service", "203.0.113.12", "blocked.example", classical, classical, "drop", 51003)...)
	// One connection the daemon could not judge in time.
	emit(d, telemetry.Event{
		Time:      time.Now().UTC(),
		Direction: telemetry.DirectionOutbound,
		SrcIP:     "10.0.0.1",
		SrcPort:   51004,
		DstIP:     "203.0.113.13",
		DstPort:   443,
		SNI:       "shed.example",
		Posture:   tlsinspect.PostureUnknown.String(),
		Verdict:   "shed",
		Process:   "curl",
		Unit:      "web.service",
	})

	d.ratchet.Pin("server.example", "203.0.113.10", 0x11EC, "X25519MLKEM768")
	d.counters.ParseErrors.Add(2)

	summary := d.summary("24h")

	if summary.FlowsSeen != 4 {
		t.Errorf("flows seen: got %d, want 4", summary.FlowsSeen)
	}
	if summary.FlowsAllowed != 2 {
		t.Errorf("flows allowed: got %d, want 2", summary.FlowsAllowed)
	}
	if summary.FlowsBlocked != 1 {
		t.Errorf("flows blocked: got %d, want 1", summary.FlowsBlocked)
	}
	if summary.FlowsShed != 1 {
		t.Errorf("flows shed: got %d, want 1", summary.FlowsShed)
	}
	if summary.ClassicalOnlyFlows != 2 {
		t.Errorf("classical only flows: got %d, want 2", summary.ClassicalOnlyFlows)
	}
	if summary.OfferedClassicalFlows != 0 {
		t.Errorf("offered and answered classically: got %d, want 0", summary.OfferedClassicalFlows)
	}
	if summary.PQCFlows != 1 {
		t.Errorf("post-quantum flows: got %d, want 1", summary.PQCFlows)
	}
	if summary.PinnedEndpoints != 1 {
		t.Errorf("pinned endpoints: got %d, want 1", summary.PinnedEndpoints)
	}
	if summary.ParseErrors != 2 {
		t.Errorf("parse errors: got %d, want 2", summary.ParseErrors)
	}
	if summary.EventsDropped != 0 {
		t.Errorf("events dropped: got %d, want 0", summary.EventsDropped)
	}
	if summary.PolicyAge == "" {
		t.Error("the age of the policy was not given")
	}
	if summary.Window.Label != "24h" {
		t.Errorf("window label: got %q, want %q", summary.Window.Label, "24h")
	}
}

// TestTheSummaryRanksTheTopFivePrograms checks that the five programs with
// the most classical flows are the ones named, and that they are named in
// order.
func TestTheSummaryRanksTheTopFivePrograms(t *testing.T) {
	d := newDaemon(t, testPolicy)
	classical := tlsinspect.PostureClientClassicalOnly.String()

	programs := []string{"one", "two", "three", "four", "five", "six", "seven"}
	for i, program := range programs {
		for flow := 0; flow < 7-i; flow++ {
			emit(d, handshake(program, "", "203.0.113.20", program+".example", classical, classical, "accept", uint16(51100+i*100+flow))...)
		}
	}

	summary := d.summary("24h")

	if len(summary.TopPrograms) != 5 {
		t.Fatalf("top programs: got %d, want 5", len(summary.TopPrograms))
	}
	want := []string{"one", "two", "three", "four", "five"}
	for i, name := range want {
		if summary.TopPrograms[i].Process != name {
			t.Errorf("top program %d: got %q, want %q", i, summary.TopPrograms[i].Process, name)
		}
	}
	if summary.TopPrograms[0].ClassicalFlows != 7 {
		t.Errorf("classical flows of the first program: got %d, want 7", summary.TopPrograms[0].ClassicalFlows)
	}
	if summary.TopPrograms[0].Flows != 7 {
		t.Errorf("flows of the first program: got %d, want 7", summary.TopPrograms[0].Flows)
	}
}

// TestTheSummaryNamesTheServiceOfAProgram checks that the unit the host
// knows travels with the program.
func TestTheSummaryNamesTheServiceOfAProgram(t *testing.T) {
	d := newDaemon(t, testPolicy)
	classical := tlsinspect.PostureClientClassicalOnly.String()
	emit(d, handshake("curl", "web.service", "203.0.113.30", "server.example", classical, classical, "accept", 51010)...)

	summary := d.summary("24h")
	if len(summary.TopPrograms) != 1 {
		t.Fatalf("top programs: got %d, want 1", len(summary.TopPrograms))
	}
	if summary.TopPrograms[0].Unit != "web.service" {
		t.Errorf("unit: got %q, want %q", summary.TopPrograms[0].Unit, "web.service")
	}
}

// TestTheBlastRadiusCountsTheDestinations checks how much of the estate one
// program touches.
func TestTheBlastRadiusCountsTheDestinations(t *testing.T) {
	d := newDaemon(t, testPolicy)
	classical := tlsinspect.PostureClientClassicalOnly.String()

	// One program talking to two servers, and one talking to one.
	emit(d, handshake("curl", "", "203.0.113.40", "one.example", classical, classical, "accept", 51020)...)
	emit(d, handshake("curl", "", "203.0.113.41", "two.example", classical, classical, "accept", 51021)...)
	emit(d, handshake("curl", "", "203.0.113.40", "one.example", classical, classical, "accept", 51022)...)
	emit(d, handshake("wget", "", "203.0.113.42", "three.example", classical, classical, "accept", 51030)...)

	summary := d.summary("24h")

	if len(summary.BlastRadius) != 2 {
		t.Fatalf("blast radius: got %d programs, want 2", len(summary.BlastRadius))
	}
	if summary.BlastRadius[0].Process != "curl" {
		t.Errorf("first program: got %q, want %q", summary.BlastRadius[0].Process, "curl")
	}
	if summary.BlastRadius[0].Destinations != 2 {
		t.Errorf("destinations of curl: got %d, want 2", summary.BlastRadius[0].Destinations)
	}
	if summary.BlastRadius[0].Flows != 3 {
		t.Errorf("flows of curl: got %d, want 3", summary.BlastRadius[0].Flows)
	}
	if summary.BlastRadius[1].Process != "wget" {
		t.Errorf("second program: got %q, want %q", summary.BlastRadius[1].Process, "wget")
	}
	if summary.BlastRadius[1].Destinations != 1 {
		t.Errorf("destinations of wget: got %d, want 1", summary.BlastRadius[1].Destinations)
	}
}

// TestTheSummaryIgnoresEventsOutsideTheWindow checks that the window is
// honoured.
func TestTheSummaryIgnoresEventsOutsideTheWindow(t *testing.T) {
	d := newDaemon(t, testPolicy)
	classical := tlsinspect.PostureClientClassicalOnly.String()

	old := handshake("curl", "", "203.0.113.50", "old.example", classical, classical, "accept", 51040)
	for i := range old {
		old[i].Time = time.Now().UTC().Add(-48 * time.Hour)
		d.events.Emit(old[i])
	}
	emit(d, handshake("curl", "", "203.0.113.51", "new.example", classical, classical, "accept", 51041)...)

	summary := d.summary("24h")
	if summary.FlowsSeen != 1 {
		t.Errorf("flows seen: got %d, want 1", summary.FlowsSeen)
	}
}

// TestTheSummaryIsAnsweredOverTheControlPlane checks that the summary is
// something the command line can ask for.
func TestTheSummaryIsAnsweredOverTheControlPlane(t *testing.T) {
	d := newDaemon(t, testPolicy)
	classical := tlsinspect.PostureClientClassicalOnly.String()
	emit(d, handshake("curl", "", "203.0.113.60", "server.example", classical, classical, "accept", 51050)...)

	resp := d.Handle(control.Request{Command: "report.summary"})
	if !resp.OK {
		t.Fatalf("the daemon refused the summary: %s", resp.Error)
	}
	summary, ok := resp.Data.(*Summary)
	if !ok {
		t.Fatalf("the summary is not readable: %T", resp.Data)
	}
	if summary.FlowsSeen != 1 {
		t.Errorf("flows seen: got %d, want 1", summary.FlowsSeen)
	}
}
