// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// Window is the period a set of figures covers.
type Window struct {
	// Start is when the period began.
	Start time.Time `json:"start"`
	// End is when the period ended.
	End time.Time `json:"end"`
	// Label is the period as it was asked for, for example "24h".
	Label string `json:"label"`
	// CoveredFrom is where the daemon's own history begins inside the
	// period. It is later than Start when there is less history than was
	// asked for, and empty when the daemon never ran in the period.
	CoveredFrom *time.Time `json:"covered_from,omitempty"`
	// Gaps are the parts of the period the daemon was not running for.
	Gaps []Gap `json:"gaps,omitempty"`
}

// Gap is a period the daemon was not running for.
type Gap struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// ProgramFigure is one program in the list of the busiest ones.
type ProgramFigure struct {
	// Process is the name of the local program.
	Process string `json:"process"`
	// Unit is the service or container the program belongs to, when the
	// host can say which one it is.
	Unit string `json:"unit,omitempty"`
	// Flows is how many connections the program made.
	Flows int `json:"flows"`
	// ClassicalFlows is how many of those connections did not negotiate a
	// post-quantum key exchange.
	ClassicalFlows int `json:"classical_flows"`
}

// BlastRadius is how much of the estate one program touches.
type BlastRadius struct {
	// Process is the name of the local program.
	Process string `json:"process"`
	// Unit is the service or container the program belongs to, when the
	// host can say which one it is.
	Unit string `json:"unit,omitempty"`
	// Flows is how many connections the program made.
	Flows int `json:"flows"`
	// Destinations is how many distinct endpoints it talked to.
	Destinations int `json:"destinations"`
}

// Summary is the answer for a person, and the blast radius for a planner.
type Summary struct {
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
	// ClassicalOnlyFlows is how many connections never offered a
	// post-quantum key exchange at all.
	ClassicalOnlyFlows int `json:"classical_only_flows"`
	// OfferedClassicalFlows is how many connections offered a post-quantum
	// key exchange and were answered with a classical one.
	OfferedClassicalFlows int `json:"pqc_offered_server_classical_flows"`
	// PQCFlows is how many connections negotiated a post-quantum key
	// exchange.
	PQCFlows int `json:"pqc_flows"`
	// UnansweredOffers is how many connections offered a post-quantum key
	// exchange and no answer was seen.
	UnansweredOffers int `json:"pqc_offers_without_an_answer"`
	// PinnedEndpoints is how many endpoints are pinned.
	PinnedEndpoints int `json:"pinned_endpoints"`
	// ParseErrors is how many payloads the parser could not read, since the
	// daemon started.
	ParseErrors uint64 `json:"parse_errors"`
	// EventsDropped is how many events the writer could not store, since
	// the daemon started.
	EventsDropped uint64 `json:"events_dropped"`
	// FlowsUntracked is how many connections arrived while the connection
	// table was full, since the daemon started.
	FlowsUntracked uint64 `json:"flows_untracked"`
	// PolicyLoadedAt is when the running policy was loaded.
	PolicyLoadedAt time.Time `json:"policy_loaded_at"`
	// PolicyAge is how long the running policy has been in force.
	PolicyAge string `json:"policy_age"`
	// TopPrograms are the five programs with the most classical flows.
	TopPrograms []ProgramFigure `json:"top_programs"`
	// BlastRadius is what each program touches.
	BlastRadius []BlastRadius `json:"blast_radius"`
	// Coverage says what the daemon saw and what it did not.
	Coverage Coverage `json:"coverage"`
}

// topPrograms is how many programs the summary names.
const topPrograms = 5

// summary builds the summary and the blast radius from what the daemon has
// seen in the window.
func (d *Daemon) summary(since string) *Summary {
	window := d.window(since)
	records := d.history.records(window.Start)

	out := &Summary{
		Window:          window,
		PinnedEndpoints: d.ratchet.Len(),
		TopPrograms:     []ProgramFigure{},
		BlastRadius:     []BlastRadius{},
	}

	counters := d.counters.Snapshot()
	out.ParseErrors = counters.ParseErrors
	out.EventsDropped = counters.EventsDropped
	out.FlowsUntracked = counters.FlowsUntracked

	loaded := d.policyLoaded()
	out.PolicyLoadedAt = loaded
	out.PolicyAge = time.Since(loaded).Round(time.Second).String()

	totals := map[string]*programTotals{}
	out.FlowsSeen, out.FlowsAllowed, out.FlowsBlocked, out.FlowsShed = tally(records)
	for _, c := range records {
		classical := false
		switch c.Class {
		case posturePQC:
			out.PQCFlows += c.Count
		case postureClassicalOnly:
			out.ClassicalOnlyFlows += c.Count
			classical = true
		case postureOfferedClassical:
			out.OfferedClassicalFlows += c.Count
			classical = true
		case postureOfferWithoutAnswer:
			out.UnansweredOffers += c.Count
		}
		t := totals[c.Process]
		if t == nil {
			t = &programTotals{process: c.Process, unit: c.Unit, destinations: map[string]bool{}}
			totals[c.Process] = t
		}
		t.flows += c.Count
		if classical {
			t.classical += c.Count
		}
		t.destinations[c.Destination] = true
	}

	figures := make([]ProgramFigure, 0, len(totals))
	radius := make([]BlastRadius, 0, len(totals))
	for _, t := range totals {
		figures = append(figures, ProgramFigure{
			Process:        t.process,
			Unit:           t.unit,
			Flows:          t.flows,
			ClassicalFlows: t.classical,
		})
		radius = append(radius, BlastRadius{
			Process:      t.process,
			Unit:         t.unit,
			Flows:        t.flows,
			Destinations: len(t.destinations),
		})
	}
	sort.Slice(figures, func(i, j int) bool {
		if figures[i].ClassicalFlows != figures[j].ClassicalFlows {
			return figures[i].ClassicalFlows > figures[j].ClassicalFlows
		}
		if figures[i].Flows != figures[j].Flows {
			return figures[i].Flows > figures[j].Flows
		}
		return figures[i].Process < figures[j].Process
	})
	if len(figures) > topPrograms {
		figures = figures[:topPrograms]
	}
	out.TopPrograms = figures

	sort.Slice(radius, func(i, j int) bool {
		if radius[i].Destinations != radius[j].Destinations {
			return radius[i].Destinations > radius[j].Destinations
		}
		if radius[i].Flows != radius[j].Flows {
			return radius[i].Flows > radius[j].Flows
		}
		return radius[i].Process < radius[j].Process
	})
	out.BlastRadius = radius

	out.Coverage = d.coverage(window, out.FlowsSeen, out.FlowsAllowed, out.FlowsBlocked, out.FlowsShed)
	return out
}

// tally counts the connections in a set of records.
func tally(records []record) (seen, allowed, blocked, shed int) {
	for _, r := range records {
		seen += r.Count
		switch r.Verdict {
		case verdictDrop:
			blocked += r.Count
		case verdictShed:
			shed += r.Count
		default:
			allowed += r.Count
		}
	}
	return seen, allowed, blocked, shed
}

// The verdicts the daemon writes down.
const (
	// verdictDrop is a flow the policy refused.
	verdictDrop = "drop"
	// verdictShed is a flow the daemon could not judge in time.
	verdictShed = "shed"
)

// The classifications a connection can carry.
const (
	// posturePQC means the connection negotiated a post-quantum key
	// exchange.
	posturePQC = "pqc"
	// postureClassicalOnly means the client never offered a post-quantum key
	// exchange.
	postureClassicalOnly = "classical_only"
	// postureOfferedClassical means the client offered a post-quantum key
	// exchange and the server answered with a classical one.
	postureOfferedClassical = "offered_classical"
	// postureOfferWithoutAnswer means the client offered a post-quantum key
	// exchange and no answer was seen.
	postureOfferWithoutAnswer = "offer_without_answer"
	// postureUnknown means the connection could not be classified.
	postureUnknown = "unknown"
)

// programTotals is what one local program did in the window.
type programTotals struct {
	process      string
	unit         string
	flows        int
	classical    int
	destinations map[string]bool
}

// flow is one connection the daemon saw.
type flow struct {
	client *telemetry.Event
	server *telemetry.Event
}

// isHandshake says whether an event is about a connection. The daemon also
// writes down what happens to itself, such as a change of mode.
func isHandshake(e telemetry.Event) bool {
	switch e.Verdict {
	case "mode-set", "policy-loaded", "policy-reloaded", "rules-loaded", "ratchet-cleared", "ratchet-forgot", "restore", "restore-failed", "fast-path-failed", verdictDegraded:
		return false
	}
	return true
}

// posture is the posture of the connection. The server's answer settles it,
// and until there is one it is what the client offered.
func (f *flow) posture() string {
	unknown := tlsinspect.PostureUnknown.String()
	if f.server != nil && (f.client == nil || f.server.Posture != unknown) {
		return f.server.Posture
	}
	return f.client.Posture
}

// transport is what carried the connection.
func (f *flow) transport() string {
	e := f.client
	if e == nil {
		e = f.server
	}
	if e.Transport == "" {
		return "tcp"
	}
	return e.Transport
}

// sni is the server name the connection was made to.
func (f *flow) sni() string {
	if f.client != nil && f.client.SNI != "" {
		return f.client.SNI
	}
	if f.server != nil {
		return f.server.SNI
	}
	return ""
}

// verdict is what the daemon decided about the connection.
func (f *flow) verdict() string {
	verdict := "accept"
	for _, e := range []*telemetry.Event{f.client, f.server} {
		if e == nil {
			continue
		}
		switch e.Verdict {
		case verdictDrop:
			return verdictDrop
		case verdictShed:
			verdict = verdictShed
		}
	}
	return verdict
}

// classification is what the connection negotiated.
func (f *flow) classification() string {
	if f.server != nil {
		switch f.server.Posture {
		case tlsinspect.PosturePQCNegotiated.String():
			return posturePQC
		case tlsinspect.PosturePQCOfferedServerClassical.String():
			return postureOfferedClassical
		case tlsinspect.PostureClientClassicalOnly.String():
			return postureClassicalOnly
		}
	}
	if f.client != nil {
		switch f.client.Posture {
		case tlsinspect.PostureClientClassicalOnly.String():
			return postureClassicalOnly
		case tlsinspect.PosturePQCOffered.String(), tlsinspect.PosturePQCOfferedServerClassical.String():
			// The client offered a post-quantum group. The answer says
			// whether the connection was post-quantum, and it has not been
			// seen.
			return postureOfferWithoutAnswer
		}
	}
	return postureUnknown
}

// program is the local program the connection belongs to.
//
// The program that opened the connection is the one the outbound event
// carries. The inbound event carries the program that answered, which is a
// different program on the same host.
func (f *flow) program() string {
	if f.client != nil && f.client.Process != "" {
		return f.client.Process
	}
	if f.server != nil && f.server.Process != "" {
		return f.server.Process
	}
	return "unknown"
}

// unit is the service or container the program belongs to.
func (f *flow) unit() string {
	if f.client != nil && f.client.Unit != "" {
		return f.client.Unit
	}
	if f.server != nil && f.server.Unit != "" {
		return f.server.Unit
	}
	return ""
}

// destination is the endpoint the connection was made to.
func (f *flow) destination() string {
	for _, e := range []*telemetry.Event{f.client, f.server} {
		if e == nil {
			continue
		}
		if e.SNI != "" {
			return e.SNI
		}
	}
	for _, e := range []*telemetry.Event{f.client, f.server} {
		if e == nil {
			continue
		}
		return remoteAddress(*e)
	}
	return "unknown"
}

// connectionKey names the connection an event belongs to.
//
// The local end of the connection is the source for a message the host sent
// and the destination for a message the host received, so the two events of
// one connection share a key.
func connectionKey(e telemetry.Event) string {
	local, localPort := e.SrcIP, e.SrcPort
	remote, remotePort := e.DstIP, e.DstPort
	if e.Direction == telemetry.DirectionInbound {
		local, localPort = e.DstIP, e.DstPort
		remote, remotePort = e.SrcIP, e.SrcPort
	}
	return fmt.Sprintf("%s%s:%d-%s:%d", e.Transport, local, localPort, remote, remotePort)
}

// remoteAddress is the other end of the connection.
func remoteAddress(e telemetry.Event) string {
	remote, port := e.DstIP, e.DstPort
	if e.Direction == telemetry.DirectionInbound {
		remote, port = e.SrcIP, e.SrcPort
	}
	return net.JoinHostPort(remote, strconv.Itoa(int(port)))
}

// parseSince reads a period such as 90m, 24h or 30d.
func parseSince(since string) (time.Duration, bool) {
	if days, ok := strings.CutSuffix(since, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 || n > 3650 {
			return 0, false
		}
		return time.Duration(n) * 24 * time.Hour, true
	}
	parsed, err := time.ParseDuration(since)
	return parsed, err == nil && parsed > 0
}

// window is the period a report covers.
func (d *Daemon) window(since string) Window {
	duration := 24 * time.Hour
	label := "24h"
	if parsed, ok := parseSince(since); ok {
		duration = parsed
		label = since
	}
	end := time.Now().UTC()
	out := Window{Start: end.Add(-duration), End: end, Label: label}
	from, gaps := d.history.covered(out.Start, end)
	if !from.IsZero() {
		out.CoveredFrom = &from
	}
	for _, g := range gaps {
		out.Gaps = append(out.Gaps, Gap{From: g.From, To: g.To})
	}
	return out
}
