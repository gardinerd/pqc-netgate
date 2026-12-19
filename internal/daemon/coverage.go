// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/cbom"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/procinfo"
)

// The statements the coverage block makes. They are written down once, so
// that the report, the bill of materials and the tests all say the same
// thing.
const (
	// SurfaceCovered names the surface the figures were taken from.
	SurfaceCovered = "the TLS handshakes this host made"
	// HandshakeOnly says what the daemon reads.
	HandshakeOnly = "the daemon reads the handshake and never the traffic, so it knows the cryptography that was agreed and not the content"
	// SilentConnections says what is not counted at all.
	SilentConnections = "a connection that makes no handshake is not counted"
)

// NotCovered names the surfaces the product does not reach.
var NotCovered = []string{
	"the code",
	"the data at rest",
	"the certificates behind the servers",
	"the appliances",
}

// Coverage says what the daemon saw and what it did not.
//
// A report on a host where nothing was seen looks exactly like a report on a
// clean host, so the block travels with the figures and says which of the
// two it is.
type Coverage struct {
	// Platform is the operating system and architecture the daemon runs on.
	Platform string `json:"platform"`
	// InterceptionComplete says whether every connection the host makes is
	// seen.
	InterceptionComplete bool `json:"interception_complete"`
	// InterceptionReason says why it is not, when it is not.
	InterceptionReason string `json:"interception_reason,omitempty"`
	// Window is the period the figures cover.
	Window Window `json:"window"`
	// FlowsSeen is how many connections the daemon judged in the window.
	FlowsSeen int `json:"flows_seen"`
	// FlowsAllowed is how many of them were let through.
	FlowsAllowed int `json:"flows_allowed"`
	// FlowsBlocked is how many of them were refused.
	FlowsBlocked int `json:"flows_blocked"`
	// FlowsShed is how many of them were let through because the daemon
	// could not keep up.
	FlowsShed int `json:"flows_shed"`
	// EventsDropped is how many events the writer could not store, since
	// the daemon started.
	EventsDropped uint64 `json:"events_dropped"`
	// ParseErrors is how many payloads the parser could not read, since
	// the daemon started.
	ParseErrors uint64 `json:"parse_errors"`
	// SeesHandshake says that the daemon reads the handshake.
	SeesHandshake bool `json:"sees_handshake"`
	// SeesTraffic says that the daemon does not read the traffic.
	SeesTraffic bool `json:"sees_traffic"`
	// CountsConnectionsWithoutHandshake says that a connection which makes
	// no handshake is not counted.
	CountsConnectionsWithoutHandshake bool `json:"counts_connections_without_handshake"`
	// AttributionComplete says whether the flows can be attributed to the
	// local program that opened them.
	AttributionComplete bool `json:"attribution_complete"`
	// AttributionReason says why they cannot be, when they cannot be.
	AttributionReason string `json:"attribution_reason,omitempty"`
	// Surface names the surface the figures were taken from.
	Surface string `json:"surface"`
	// NotCovered names the surfaces the product does not reach.
	NotCovered []string `json:"not_covered"`
	// Notes are the statements the block makes in words.
	Notes []string `json:"notes"`
}

// coverage builds the block for a set of figures.
func (d *Daemon) coverage(window Window, seen, allowed, blocked, shed int) Coverage {
	complete, reason := d.interceptionStatus()
	counters := d.counters.Snapshot()

	attributionComplete, attributionReason := d.attributionStatus()

	block := Coverage{
		AttributionComplete:               attributionComplete,
		AttributionReason:                 attributionReason,
		Platform:                          runtime.GOOS + "/" + runtime.GOARCH,
		InterceptionComplete:              complete,
		InterceptionReason:                reason,
		Window:                            window,
		FlowsSeen:                         seen,
		FlowsAllowed:                      allowed,
		FlowsBlocked:                      blocked,
		FlowsShed:                         shed,
		EventsDropped:                     counters.EventsDropped,
		ParseErrors:                       counters.ParseErrors,
		SeesHandshake:                     true,
		SeesTraffic:                       false,
		CountsConnectionsWithoutHandshake: false,
		Surface:                           SurfaceCovered,
		NotCovered:                        NotCovered,
	}

	if complete {
		block.Notes = append(block.Notes, "the interception is complete on this host")
	} else {
		block.Notes = append(block.Notes, "the interception is not complete: "+reason)
	}
	block.Notes = append(block.Notes, HandshakeOnly)
	block.Notes = append(block.Notes, SilentConnections)
	if note := judgedNote(seen, shed); note != "" {
		block.Notes = append(block.Notes, note)
	}
	block.Notes = append(block.Notes, periodNote(window))
	block.Notes = append(block.Notes,
		"the parse errors and the dropped events are the totals since the daemon started, and not for the period above")
	return block
}

// judgedNote says how many of the connections in the period received a
// verdict. A connection the daemon could not judge in time is allowed, so the
// figure is the part of the period a policy was applied to.
func judgedNote(seen, shed int) string {
	if seen == 0 {
		return ""
	}
	judged := seen - shed
	note := fmt.Sprintf("%d of %d connections in the period were inspected (%.2f%%)", judged, seen, 100*float64(judged)/float64(seen))
	if shed > 0 {
		note += fmt.Sprintf(", and %d passed without inspection because the daemon could not keep up", shed)
	}
	return note
}

// periodNote says what period the figures cover. When the daemon has less
// history than the period that was asked for, it says how much it has.
func periodNote(window Window) string {
	note := fmt.Sprintf("the figures cover the period from %s to %s",
		window.Start.UTC().Format(time.RFC3339), window.End.UTC().Format(time.RFC3339))
	if window.CoveredFrom != nil && window.CoveredFrom.Sub(window.Start) > time.Minute {
		have := window.End.Sub(*window.CoveredFrom).Round(time.Minute)
		note += fmt.Sprintf(", but the daemon's history begins at %s, so only the last %s of it has data",
			window.CoveredFrom.UTC().Format(time.RFC3339), strings.TrimSuffix(have.String(), "0s"))
	}
	return note
}

// lifetimeWindow is the period since the daemon started, which is what the
// bill of materials covers.
func (d *Daemon) lifetimeWindow() Window {
	end := time.Now().UTC()
	return Window{Start: d.started.UTC(), End: end, Label: "since the daemon started"}
}

// lifetimeCoverage describes everything the daemon has seen, which is the
// surface the bill of materials was taken from.
func (d *Daemon) lifetimeCoverage() Coverage {
	window := d.lifetimeWindow()
	seen, allowed, blocked, shed := tally(d.history.records(window.Start))
	return d.coverage(window, seen, allowed, blocked, shed)
}

// interceptionStatus says whether the daemon sees every connection the host
// makes, and why not when it does not.
//
// The platform decides what it takes to intercept, and the interceptor says
// whether it is doing it. A platform that has no interceptor says so
// plainly, so that a report from a host that was never intercepted does not
// look like a report from a clean host.
func (d *Daemon) interceptionStatus() (bool, string) {
	if reason, ok := platformInterceptionIssue(); ok {
		return false, reason
	}
	if reporter, ok := d.opts.Interceptor.(interceptor.Coverage); ok {
		if !reporter.Complete() {
			return false, reporter.Reason()
		}
	}
	return true, ""
}

// attributionStatus says whether the flows can be attributed to a local
// program, and why not when they cannot.
//
// The attribution reads the host's socket table, which only Linux and Windows
// have. On the other platforms the answer is said plainly, so that a report
// with no program names is not read as a host with no programs. On Linux a
// daemon that may not read other users' processes names the capabilities it
// lacks, and says how many lookups that has already cost.
func (d *Daemon) attributionStatus() (bool, string) {
	if !procinfo.Available {
		return false, procinfo.UnavailableReason
	}
	issue := procinfo.PermissionIssue()
	var denied uint64
	if counter, ok := d.attributor.(DenialCounter); ok {
		denied = counter.Denied()
	}
	switch {
	case issue != "" && denied > 0:
		return false, fmt.Sprintf("%s (%d lookups have been refused since the daemon started)", issue, denied)
	case issue != "":
		return false, issue
	case denied > 0:
		return false, fmt.Sprintf("%d lookups have been refused since the daemon started, so some programs are reported as unknown", denied)
	}
	return true, ""
}

// attachCoverage puts the coverage and the surface into the bill of
// materials.
//
// The properties of the metadata's component are the place a CycloneDX
// document carries a note like this one, and the schema allows them there.
func attachCoverage(doc *cbom.Document, block Coverage) {
	if doc == nil {
		return
	}
	properties := []cbom.Property{
		{Name: "pqc-netgate:coverage:interception_complete", Value: strconv.FormatBool(block.InterceptionComplete)},
		{Name: "pqc-netgate:coverage:flows_seen", Value: strconv.Itoa(block.FlowsSeen)},
		{Name: "pqc-netgate:coverage:flows_allowed", Value: strconv.Itoa(block.FlowsAllowed)},
		{Name: "pqc-netgate:coverage:flows_blocked", Value: strconv.Itoa(block.FlowsBlocked)},
		{Name: "pqc-netgate:coverage:events_dropped", Value: strconv.FormatUint(block.EventsDropped, 10)},
		{Name: "pqc-netgate:coverage:parse_errors", Value: strconv.FormatUint(block.ParseErrors, 10)},
		{Name: "pqc-netgate:coverage:sees_handshake", Value: strconv.FormatBool(block.SeesHandshake)},
		{Name: "pqc-netgate:coverage:sees_traffic", Value: strconv.FormatBool(block.SeesTraffic)},
		{Name: "pqc-netgate:coverage:counts_connections_without_handshake", Value: strconv.FormatBool(block.CountsConnectionsWithoutHandshake)},
		{Name: "pqc-netgate:coverage:window_start", Value: block.Window.Start.UTC().Format(time.RFC3339)},
		{Name: "pqc-netgate:coverage:window_end", Value: block.Window.End.UTC().Format(time.RFC3339)},
		{Name: "pqc-netgate:surface", Value: block.Surface},
		{Name: "pqc-netgate:surface:not_covered", Value: strings.Join(block.NotCovered, ", ")},
	}
	if block.InterceptionReason != "" {
		properties = append(properties, cbom.Property{
			Name:  "pqc-netgate:coverage:interception_reason",
			Value: block.InterceptionReason,
		})
	}
	for i, note := range block.Notes {
		properties = append(properties, cbom.Property{
			Name:  fmt.Sprintf("pqc-netgate:coverage:note:%d", i+1),
			Value: note,
		})
	}
	doc.Metadata.Component.Properties = append(doc.Metadata.Component.Properties, properties...)
}
