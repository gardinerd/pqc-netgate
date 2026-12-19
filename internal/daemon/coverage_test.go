// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/cbom"
	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// propertyValue returns the value of a property of the document.
func propertyValue(doc *cbom.Document, name string) (string, bool) {
	for _, property := range doc.Metadata.Component.Properties {
		if property.Name == name {
			return property.Value, true
		}
	}
	return "", false
}

// TestTheCoverageBlockSaysWhatTheDaemonDidNotSee checks the statements the
// block makes about what the sensor can and cannot see.
func TestTheCoverageBlockSaysWhatTheDaemonDidNotSee(t *testing.T) {
	d := newDaemon(t, testPolicy)
	classical := tlsinspect.PostureClientClassicalOnly.String()
	emit(d, handshake("curl", "", "203.0.113.70", "server.example", classical, classical, "accept", 51060)...)

	block := d.coverage(d.window("24h"), 1, 1, 0, 0)

	if !block.SeesHandshake {
		t.Error("the block does not say that the handshake is seen")
	}
	if block.SeesTraffic {
		t.Error("the block says that the traffic is seen")
	}
	if block.CountsConnectionsWithoutHandshake {
		t.Error("the block says that a connection with no handshake is counted")
	}
	if block.Surface != SurfaceCovered {
		t.Errorf("surface: got %q, want %q", block.Surface, SurfaceCovered)
	}
	notes := strings.Join(block.Notes, " ")
	if !strings.Contains(notes, HandshakeOnly) {
		t.Errorf("the block does not say that only the handshake is read:\n%s", notes)
	}
	if !strings.Contains(notes, SilentConnections) {
		t.Errorf("the block does not say that a connection with no handshake is not counted:\n%s", notes)
	}
	if block.FlowsSeen != 1 || block.FlowsAllowed != 1 || block.FlowsBlocked != 0 {
		t.Errorf("the figures are wrong: seen %d, allowed %d, blocked %d",
			block.FlowsSeen, block.FlowsAllowed, block.FlowsBlocked)
	}
	if block.Window.Label != "24h" {
		t.Errorf("window label: got %q, want %q", block.Window.Label, "24h")
	}
	if block.Platform == "" {
		t.Error("the block does not name the platform")
	}
}

// TestTheCoverageBlockNamesTheSurfacesItDoesNotCover checks that the block
// says which surfaces the product does not reach.
func TestTheCoverageBlockNamesTheSurfacesItDoesNotCover(t *testing.T) {
	d := newDaemon(t, testPolicy)
	block := d.coverage(d.window("24h"), 0, 0, 0, 0)

	joined := strings.Join(block.NotCovered, ", ")
	for _, want := range []string{"the code", "the data at rest", "the certificates behind the servers", "the appliances"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the block does not say that it does not cover %q:\n%s", want, joined)
		}
	}
}

// TestTheCoverageBlockSaysWhyTheInterceptionIsIncomplete checks that a host
// where the daemon cannot see everything says so, and says why.
func TestTheCoverageBlockSaysWhyTheInterceptionIsIncomplete(t *testing.T) {
	d := newDaemon(t, testPolicy)
	block := d.coverage(d.window("24h"), 0, 0, 0, 0)

	if block.InterceptionComplete {
		t.Skip("the daemon on this host sees every connection")
	}
	if block.InterceptionReason == "" {
		t.Fatal("the block does not say why the interception is not complete")
	}
	known := []string{
		"the platform interceptor is not implemented",
		"the daemon is not root",
		"the netfilter queue is not loaded",
		"the in-memory interceptor",
		"the daemon reads the handshakes and never refuses a connection",
	}
	found := false
	for _, reason := range known {
		if strings.Contains(block.InterceptionReason, reason) {
			found = true
		}
	}
	if !found {
		t.Errorf("the reason is not one the product knows: %q", block.InterceptionReason)
	}
	notes := strings.Join(block.Notes, " ")
	if !strings.Contains(notes, block.InterceptionReason) {
		t.Errorf("the notes do not carry the reason:\n%s", notes)
	}
}

// TestTheSummaryCarriesTheCoverageBlock checks that the summary and the
// coverage travel together.
func TestTheSummaryCarriesTheCoverageBlock(t *testing.T) {
	d := newDaemon(t, testPolicy)
	summary := d.summary("24h")

	if summary.Coverage.Surface != SurfaceCovered {
		t.Errorf("surface: got %q, want %q", summary.Coverage.Surface, SurfaceCovered)
	}
	if summary.Coverage.Window.Label != "24h" {
		t.Errorf("window label: got %q, want %q", summary.Coverage.Window.Label, "24h")
	}
	if !summary.Coverage.SeesHandshake {
		t.Error("the summary does not say that the handshake is seen")
	}
}

// TestTheExportCarriesTheCoverageAndTheSurface checks that the bill of
// materials says what it covers.
func TestTheExportCarriesTheCoverageAndTheSurface(t *testing.T) {
	d := newDaemon(t, testPolicy)
	classical := tlsinspect.PostureClientClassicalOnly.String()
	emit(d, handshake("curl", "", "203.0.113.80", "server.example", classical, classical, "accept", 51070)...)

	resp := d.Handle(control.Request{Command: "cbom.export"})
	if !resp.OK {
		t.Fatalf("the daemon refused the export: %s", resp.Error)
	}
	doc, ok := resp.Data.(*cbom.Document)
	if !ok {
		t.Fatalf("the document is not readable: %T", resp.Data)
	}
	if doc.SpecVersion != "1.6" {
		t.Errorf("spec version: got %q, want %q", doc.SpecVersion, "1.6")
	}

	surface, ok := propertyValue(doc, "pqc-netgate:surface")
	if !ok {
		t.Fatal("the document does not say which surface it covers")
	}
	if surface != SurfaceCovered {
		t.Errorf("surface: got %q, want %q", surface, SurfaceCovered)
	}
	notCovered, ok := propertyValue(doc, "pqc-netgate:surface:not_covered")
	if !ok {
		t.Fatal("the document does not say what it does not cover")
	}
	for _, want := range []string{"the code", "the data at rest", "the certificates behind the servers", "the appliances"} {
		if !strings.Contains(notCovered, want) {
			t.Errorf("the document does not say that it does not cover %q:\n%s", want, notCovered)
		}
	}
	complete, ok := propertyValue(doc, "pqc-netgate:coverage:interception_complete")
	if !ok {
		t.Fatal("the document does not say whether the interception is complete")
	}
	if complete != "true" && complete != "false" {
		t.Errorf("interception complete: got %q, want true or false", complete)
	}
	if _, ok := propertyValue(doc, "pqc-netgate:coverage:sees_traffic"); !ok {
		t.Error("the document does not say that the traffic is not seen")
	}
	if _, ok := propertyValue(doc, "pqc-netgate:coverage:counts_connections_without_handshake"); !ok {
		t.Error("the document does not say that a connection with no handshake is not counted")
	}
	if _, ok := propertyValue(doc, "pqc-netgate:coverage:flows_seen"); !ok {
		t.Error("the document does not carry the number of flows")
	}
	if _, ok := propertyValue(doc, "pqc-netgate:coverage:window_start"); !ok {
		t.Error("the document does not carry the window it covers")
	}
	notes := 0
	for _, property := range doc.Metadata.Component.Properties {
		if strings.HasPrefix(property.Name, "pqc-netgate:coverage:note:") {
			notes++
		}
	}
	if notes == 0 {
		t.Error("the document carries none of the statements")
	}
}

// TestTheSummaryCountsTheFlowsThatWereNotJudged checks that a flow the
// daemon could not answer is counted, so that it is not left out of the
// figures.
func TestTheSummaryCountsTheFlowsThatWereNotJudged(t *testing.T) {
	d := newDaemon(t, testPolicy)
	emit(d, telemetry.Event{
		Time:      time.Now().UTC(),
		Direction: telemetry.DirectionOutbound,
		Posture:   tlsinspect.PostureUnknown.String(),
		Verdict:   "shed",
		Reason:    "no answer in time",
	})

	summary := d.summary("24h")
	if summary.FlowsShed != 1 {
		t.Errorf("flows shed: got %d, want 1", summary.FlowsShed)
	}
}

// TestThePeriodNoteSaysHowMuchHistoryThereIs checks that a period that is
// longer than the daemon's history is described as the history it has.
func TestThePeriodNoteSaysHowMuchHistoryThereIs(t *testing.T) {
	end := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	window := Window{Start: end.Add(-24 * time.Hour), End: end, Label: "24h"}
	if got := periodNote(window); strings.Contains(got, "history begins") {
		t.Errorf("a full period was described as short: %s", got)
	}
	from := end.Add(-4*time.Hour - 22*time.Minute)
	window.CoveredFrom = &from
	got := periodNote(window)
	if !strings.Contains(got, "history begins at 2026-12-22T15:38:00Z") || !strings.Contains(got, "last 4h22m of it") {
		t.Errorf("the note does not say how much history there is: %s", got)
	}
}

func TestTheCoverageNotesSayHowManyConnectionsWereJudged(t *testing.T) {
	if got := judgedNote(0, 0); got != "" {
		t.Errorf("a period with no connections has a note: %q", got)
	}
	if got, want := judgedNote(200, 0), "200 of 200 connections in the period were inspected (100.00%)"; got != want {
		t.Errorf("note = %q, want %q", got, want)
	}
	got := judgedNote(1000, 3)
	for _, want := range []string{"997 of 1000 connections", "(99.70%)", "3 passed without inspection"} {
		if !strings.Contains(got, want) {
			t.Errorf("note %q does not contain %q", got, want)
		}
	}
}
