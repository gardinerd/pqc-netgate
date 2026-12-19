// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/engine"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// eventFiles lists the event log and its rotated files, oldest first.
func (d *Daemon) eventFiles() []string {
	base := filepath.Join(d.opts.StateDir, "events.jsonl")
	var out []string
	for n := 100; n >= 1; n-- {
		path := base + "." + strconv.Itoa(n)
		if _, err := os.Stat(path); err == nil {
			out = append(out, path)
		}
	}
	return append(out, base)
}

// scanEvents calls fn for every stored event at or after start, oldest first.
// A line that cannot be read, such as one cut short by a kill, is skipped.
func (d *Daemon) scanEvents(start time.Time, fn func(telemetry.Event)) {
	for _, path := range d.eventFiles() {
		info, err := os.Stat(path)
		if err != nil || info.ModTime().Before(start) {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			var e telemetry.Event
			if json.Unmarshal(scanner.Bytes(), &e) != nil || e.Time.Before(start) {
				continue
			}
			fn(e)
		}
		f.Close()
	}
}

// EventFilter says which events a caller wants.
type EventFilter struct {
	Blocked   bool   `json:"blocked,omitempty"`
	Process   string `json:"process,omitempty"`
	Host      string `json:"host,omitempty"`
	Posture   string `json:"posture,omitempty"`
	Transport string `json:"transport,omitempty"`
}

func (f EventFilter) matches(e telemetry.Event) bool {
	if f.Blocked && e.Verdict != verdictDrop {
		return false
	}
	if f.Process != "" && !strings.Contains(strings.ToLower(e.Process), strings.ToLower(f.Process)) {
		return false
	}
	if f.Host != "" && !strings.Contains(strings.ToLower(e.SNI), strings.ToLower(f.Host)) && remoteIP(e) != f.Host {
		return false
	}
	if f.Posture != "" && !strings.EqualFold(e.Posture, f.Posture) {
		return false
	}
	if f.Transport != "" {
		transport := e.Transport
		if transport == "" {
			transport = "tcp"
		}
		if !strings.EqualFold(transport, f.Transport) {
			return false
		}
	}
	return true
}

func remoteIP(e telemetry.Event) string {
	if e.Direction == telemetry.DirectionInbound {
		return e.SrcIP
	}
	return e.DstIP
}

// maxEventsAnswer is the most events one answer carries.
const maxEventsAnswer = 5000

// EventsAnswer is a page of events. Cursor is passed back to get the events
// that come after it.
type EventsAnswer struct {
	Events []telemetry.Event `json:"events"`
	Cursor uint64            `json:"cursor"`
}

func (d *Daemon) queryEvents(req control.Request) control.Response {
	var filter EventFilter
	if len(req.Filter) > 0 {
		if err := json.Unmarshal(req.Filter, &filter); err != nil {
			return control.Response{OK: false, Error: "the filter cannot be read: " + err.Error()}
		}
	}
	out := EventsAnswer{Events: []telemetry.Event{}}
	if req.Cursor > 0 {
		var recent []telemetry.Event
		recent, out.Cursor = d.ring.after(req.Cursor)
		for _, e := range recent {
			if filter.matches(e) {
				out.Events = append(out.Events, e)
			}
		}
	} else {
		_, out.Cursor = d.ring.after(^uint64(0))
		window := d.window(req.Since)
		d.scanEvents(window.Start, func(e telemetry.Event) {
			if !filter.matches(e) {
				return
			}
			e.Replay = nil
			out.Events = append(out.Events, e)
			if len(out.Events) >= 2*maxEventsAnswer {
				out.Events = append(out.Events[:0], out.Events[maxEventsAnswer:]...)
			}
		})
	}
	if len(out.Events) > maxEventsAnswer {
		out.Events = out.Events[len(out.Events)-maxEventsAnswer:]
	}
	return control.Response{OK: true, Data: out}
}

// WhyAnswer is what the daemon knows about the last connection to a
// destination.
type WhyAnswer struct {
	Client   *telemetry.Event `json:"client,omitempty"`
	Server   *telemetry.Event `json:"server,omitempty"`
	Offered  []string         `json:"offered,omitempty"`
	Answered string           `json:"answered,omitempty"`
	Verdict  string           `json:"verdict"`
	Reason   string           `json:"reason,omitempty"`
	Pins     []ratchet.Entry  `json:"pins,omitempty"`
	Rules    []string         `json:"rules,omitempty"`
}

func (d *Daemon) why(host string) control.Response {
	if host == "" {
		return control.Response{OK: false, Error: "name a server or an address"}
	}
	matches := func(e telemetry.Event) bool {
		return isHandshake(e) && (strings.EqualFold(e.SNI, host) || remoteIP(e) == host)
	}
	// The last refusal is what somebody asking why wants to know about. If
	// there is none, the last connection is shown.
	var last, lastRefused *pendingFlow
	open := map[string]*pendingFlow{}
	d.scanEvents(time.Time{}, func(e telemetry.Event) {
		if !matches(e) {
			return
		}
		key := connectionKey(e)
		p := open[key]
		if p == nil || e.Time.Sub(p.Last) > settleAfter {
			if len(open) > 10000 {
				open = map[string]*pendingFlow{}
			}
			p = &pendingFlow{First: e.Time}
			open[key] = p
		}
		p.Last = e.Time
		p.set(e)
		last = p
		if e.Verdict == verdictDrop {
			lastRefused = p
		}
	})
	chosen := lastRefused
	if chosen == nil {
		chosen = last
	}
	if chosen == nil {
		return control.Response{OK: false, Error: fmt.Sprintf("no connection to %s is in the event log", host)}
	}
	f := &flow{client: chosen.Client, server: chosen.Server}
	out := WhyAnswer{Client: chosen.Client, Server: chosen.Server, Verdict: f.verdict()}
	rules := map[int]bool{}
	for _, e := range []*telemetry.Event{chosen.Client, chosen.Server} {
		if e == nil {
			continue
		}
		if e.Reason != "" && (out.Reason == "" || e.Verdict == verdictDrop) {
			out.Reason = e.Reason
		}
		for _, id := range e.Rules {
			if rules[id] {
				continue
			}
			rules[id] = true
			description := strconv.Itoa(id)
			if d.opts.Rules != nil {
				if rule := d.opts.Rules.Rule(id); rule != nil {
					description += "  " + rule.Description
				}
			}
			out.Rules = append(out.Rules, description)
		}
	}
	if c := chosen.Client; c != nil && c.Replay != nil {
		for _, g := range c.Replay.Groups {
			if g&0x0f0f == 0x0a0a {
				continue
			}
			out.Offered = append(out.Offered, tlsinspect.GroupName(g))
		}
		c.Replay = nil
	}
	if s := chosen.Server; s != nil {
		if s.Replay != nil && s.Replay.Group != 0 {
			out.Answered = tlsinspect.GroupName(s.Replay.Group)
		}
		s.Replay = nil
	}
	for _, pin := range d.ratchet.List() {
		name := ""
		if chosen.Client != nil {
			name = chosen.Client.SNI
		}
		if pin.SNI == host || pin.DstIP == host || (name != "" && pin.SNI == name) {
			out.Pins = append(out.Pins, pin)
		}
	}
	return control.Response{OK: true, Data: out}
}

// SimulatedRefusal is a group of connections that a policy would refuse.
type SimulatedRefusal struct {
	Process     string `json:"process"`
	Destination string `json:"destination"`
	Reason      string `json:"reason"`
	Connections int    `json:"connections"`
}

// SimulateAnswer is what a policy would have done to recorded traffic.
type SimulateAnswer struct {
	Window      Window             `json:"window"`
	Mode        string             `json:"mode"`
	Connections int                `json:"connections"`
	Refused     int                `json:"refused"`
	Refusals    []SimulatedRefusal `json:"refusals"`
	// Unanswered is how many connections the policy would have let start,
	// where no answer from the server was recorded to judge.
	Unanswered int `json:"unanswered"`
	// Skipped is how many connections were recorded without enough detail
	// to judge again.
	Skipped  int      `json:"skipped"`
	Warnings []string `json:"warnings,omitempty"`
}

type simulatedFlow struct {
	process, destination string
	refused              bool
	reason               string
	answered             bool
	skipped              bool
	last                 time.Time
}

func (d *Daemon) simulate(req control.Request) control.Response {
	candidate := *d.policies.Load()
	if req.Policy != "" {
		compiled, err := policy.CompileBytes([]byte(req.Policy), "the candidate policy")
		if err != nil {
			return control.Response{OK: false, Error: err.Error()}
		}
		candidate = *compiled
	}
	if req.Mode != "" {
		mode, err := policy.ParseAction(req.Mode)
		if err != nil {
			return control.Response{OK: false, Error: err.Error()}
		}
		candidate.Mode = mode
	}
	since := req.Since
	if since == "" {
		since = "7d"
	}
	window := d.window(since)

	// The replay starts from the pins that existed when the period began,
	// and learns the rest as the recording plays.
	pins, err := ratchet.NewStore("")
	if err != nil {
		return control.Response{OK: false, Error: err.Error()}
	}
	for _, pin := range d.ratchet.List() {
		if pin.FirstSeen.Before(window.Start) {
			pins.Pin(pin.SNI, pin.DstIP, pin.Group, pin.GroupName)
		}
	}
	replay := engine.New(engine.Options{Policies: policy.NewStore(&candidate), Ratchet: pins, Rules: d.opts.Rules})

	out := SimulateAnswer{Window: window, Mode: string(candidate.Mode), Refusals: []SimulatedRefusal{}, Warnings: candidate.Warnings()}
	groups := map[SimulatedRefusal]int{}
	open := map[string]*simulatedFlow{}
	finish := func(f *simulatedFlow) {
		out.Connections++
		switch {
		case f.refused:
			out.Refused++
			groups[SimulatedRefusal{Process: f.process, Destination: f.destination, Reason: f.reason}]++
		case f.skipped:
			out.Skipped++
		case !f.answered:
			out.Unanswered++
		}
	}
	d.scanEvents(window.Start, func(e telemetry.Event) {
		if !isHandshake(e) || e.Verdict == verdictShed {
			return
		}
		key := connectionKey(e)
		f := open[key]
		outbound := e.Direction != telemetry.DirectionInbound
		if f != nil && e.Time.Sub(f.last) > settleAfter {
			finish(f)
			f = nil
		}
		if f == nil {
			if len(open) > maxPending {
				for k, old := range open {
					finish(old)
					delete(open, k)
				}
			}
			f = &simulatedFlow{process: "unknown", destination: remoteAddress(e)}
			open[key] = f
		}
		f.last = e.Time
		if e.SNI != "" {
			f.destination = e.SNI
		}
		if e.Process != "" && (outbound || f.process == "unknown") {
			f.process = e.Process
		}
		if f.refused {
			return
		}
		if e.Replay == nil {
			f.skipped = true
			return
		}
		if !outbound {
			f.answered = true
		}
		src, _ := parseAddr(e.SrcIP)
		dst, _ := parseAddr(e.DstIP)
		direction := tlsinspect.Outbound
		if !outbound {
			direction = tlsinspect.Inbound
		}
		p := engine.Packet{Direction: direction, SrcIP: src, SrcPort: e.SrcPort, DstIP: dst, DstPort: e.DstPort,
			Transport: e.Transport, Process: e.Process, Unit: e.Unit, PID: e.PID}
		var decision engine.Decision
		if isFinding(e) {
			p.Protocol = e.Protocol
			decision = replay.DecideRecordedFinding(p, e.Replay)
		} else {
			p.Protocol = e.Protocol
			decision = replay.DecideRecorded(p, e.SNI, e.Replay)
		}
		if decision.Verdict == engine.VerdictDrop {
			f.refused = true
			f.reason = decision.Reason
		}
	})
	for _, f := range open {
		finish(f)
	}
	for refusal, n := range groups {
		refusal.Connections = n
		out.Refusals = append(out.Refusals, refusal)
	}
	sortRefusals(out.Refusals)
	return control.Response{OK: true, Data: out}
}

func parseAddr(s string) (netip.Addr, error) { return netip.ParseAddr(s) }

func sortRefusals(r []SimulatedRefusal) {
	sort.Slice(r, func(i, j int) bool {
		if r[i].Connections != r[j].Connections {
			return r[i].Connections > r[j].Connections
		}
		if r[i].Process != r[j].Process {
			return r[i].Process < r[j].Process
		}
		if r[i].Destination != r[j].Destination {
			return r[i].Destination < r[j].Destination
		}
		return r[i].Reason < r[j].Reason
	})
}

// isFinding says whether an event records the unencrypted part of a
// connection. A TLS handshake that followed an upgrade carries the protocol
// too, and is judged as TLS.
func isFinding(e telemetry.Event) bool {
	r := e.Replay
	return e.Protocol == "ssh" || r.Known || r.Offered || r.Requested || r.Upgraded ||
		e.Posture == "PLAINTEXT"
}
