// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

// adjustableInterceptor records what the daemon asks of it, and can refuse.
type adjustableInterceptor struct {
	*stubInterceptor
	ports               []interceptor.Ports
	monitor             []bool
	portsErr, modeError error
}

func (a *adjustableInterceptor) SetPorts(p interceptor.Ports) error {
	a.ports = append(a.ports, p)
	return a.portsErr
}

func (a *adjustableInterceptor) SetMonitor(on bool) error {
	a.monitor = append(a.monitor, on)
	return a.modeError
}

func adjustableDaemon(t *testing.T) (*Daemon, *adjustableInterceptor) {
	t.Helper()
	d := newDaemon(t, `mode = "audit"`)
	a := &adjustableInterceptor{stubInterceptor: newStubInterceptor()}
	d.opts.Interceptor = a
	return d, a
}

func reload(t *testing.T, d *Daemon, contents string) control.Response {
	t.Helper()
	if err := os.WriteFile(d.opts.ConfigPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return d.Handle(control.Request{Command: "policy.reload"})
}

const sshPolicy = "mode = \"enforce\"\nports = [443, 8443]\n[protocols.ssh]\nports = [2222]\n"

func TestAReloadTellsTheInterceptorWhatToInspect(t *testing.T) {
	d, a := adjustableDaemon(t)
	if resp := reload(t, d, sshPolicy); !resp.OK {
		t.Fatal(resp.Error)
	}
	want := interceptor.Ports{TLS: []uint16{443, 8443}, Protocols: map[string][]uint16{"ssh": {2222}}}
	if len(a.ports) != 1 || !reflect.DeepEqual(a.ports[0], want) {
		t.Fatalf("the interceptor was given %+v, want %+v", a.ports, want)
	}
}

func TestAReloadWhosePortsAreRefusedLeavesTheOldPolicyInForce(t *testing.T) {
	d, a := adjustableDaemon(t)
	a.portsErr = errors.New("no more rules fit")
	resp := reload(t, d, sshPolicy)
	if resp.OK || !strings.Contains(resp.Error, "no more rules fit") {
		t.Fatalf("response: %+v", resp)
	}
	if got := d.policies.Load(); got.Mode != policy.ActionAudit || len(got.Protocols) != 0 {
		t.Fatalf("the refused policy is in force: %+v", got)
	}
}

func TestAReloadWhoseModeIsRefusedPutsThePortsBack(t *testing.T) {
	d, a := adjustableDaemon(t)
	before := portsOf(d.policies.Load())
	a.modeError = errors.New("the capture socket is busy")
	resp := reload(t, d, sshPolicy)
	if resp.OK || !strings.Contains(resp.Error, "the capture socket is busy") {
		t.Fatalf("response: %+v", resp)
	}
	if got := d.policies.Load(); got.Mode != policy.ActionAudit {
		t.Fatalf("the refused policy is in force: %+v", got)
	}
	if len(a.ports) != 2 || !reflect.DeepEqual(a.ports[1], before) {
		t.Fatalf("the ports were set to %+v, want the old ones last: %+v", a.ports, before)
	}
}

func TestAPolicyThatDoesNotCompileIsNotLoaded(t *testing.T) {
	d, a := adjustableDaemon(t)
	if resp := reload(t, d, `mode = "shout"`); resp.OK {
		t.Fatal("a policy with an unknown mode was loaded")
	}
	if d.policies.Load().Mode != policy.ActionAudit || len(a.ports) != 0 {
		t.Fatal("a policy that does not compile changed something")
	}
}

func TestAModeTheInterceptorRefusesIsNotSet(t *testing.T) {
	d, a := adjustableDaemon(t)
	a.modeError = errors.New("not permitted")
	resp := d.Handle(control.Request{Command: "mode.set", Mode: "monitor"})
	if resp.OK || !strings.Contains(resp.Error, "could not change to monitor mode") {
		t.Fatalf("response: %+v", resp)
	}
	if d.policies.Load().Mode != policy.ActionAudit {
		t.Fatal("the refused mode is in force")
	}
}

func TestMonitorModeTakesTheInterceptorOutOfThePath(t *testing.T) {
	d, a := adjustableDaemon(t)
	for _, mode := range []string{"monitor", "enforce"} {
		if resp := d.Handle(control.Request{Command: "mode.set", Mode: mode}); !resp.OK {
			t.Fatal(resp.Error)
		}
	}
	if !reflect.DeepEqual(a.monitor, []bool{true, false}) {
		t.Fatalf("SetMonitor was called with %v", a.monitor)
	}
}

func TestWhatStatusSaysIsInspected(t *testing.T) {
	p := &policy.Compiled{Mode: policy.ActionEnforce, Ports: []uint16{443, 853}, Protocols: map[string]policy.Protocol{
		"ssh":  {Ports: []uint16{22}, Block: true},
		"smtp": {Ports: []uint16{25, 587}},
	}}
	want := []string{
		"TLS and QUIC on ports 443, 853",
		"smtp on ports 25, 587 (recorded, never refused)",
		"ssh on ports 22 (can be refused)",
	}
	if got := describeInspection(p); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	p.Mode = policy.ModeMonitor
	if got := describeInspection(p); got[2] != "ssh on ports 22 (recorded, never refused)" {
		t.Fatalf("in monitor mode: %q", got)
	}
}

func TestAPolicyWithNoPortsInspectsTheDefaults(t *testing.T) {
	if got := portsOf(&policy.Compiled{}); !reflect.DeepEqual(got.TLS, policy.DefaultPorts()) {
		t.Fatalf("got %+v", got)
	}
}

func TestListingTheRules(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	list := func() string {
		data, err := json.Marshal(d.listRules(""))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if got := list(); got != "[]" {
		t.Fatalf("with no rules: %s", got)
	}
	d.opts.Rules = &rules.Set{
		Rules: []*rules.Rule{
			{Id: 200100, Severity: "high", Description: "first"},
			{Id: 200200, Severity: "low", Description: "second"},
		},
		Exclusions: []rules.Exclusion{{Id: 200200}},
	}
	want := `[{"id":200100,"severity":"high","description":"first","matched":0},{"id":200200,"severity":"low","description":"second","off":true,"matched":0}]`
	if got := list(); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestAReadSocketThatCannotBeOpenedIsRecordedAndTheDaemonCarriesOn(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	got := captureEvents(d)
	changed := *d.policies.Load()
	changed.ReadGroup = "pqc-netgate-no-such-group"
	d.policies.Set(&changed)
	d.openReadSocket()()
	if len(*got) != 1 || !strings.Contains((*got)[0].Reason, "the read-only socket is not available") {
		t.Fatalf("events: %+v", *got)
	}
}

func TestNoReadSocketWithoutAGroup(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	got := captureEvents(d)
	d.openReadSocket()()
	if len(*got) != 0 {
		t.Fatalf("events: %+v", *got)
	}
}

func TestTheHostIDIsMadeOnce(t *testing.T) {
	dir := t.TempDir()
	first, err := loadHostID(dir)
	if err != nil || len(first) != 32 {
		t.Fatalf("id %q, err %v", first, err)
	}
	if again, err := loadHostID(dir); err != nil || again != first {
		t.Fatalf("the second id is %q (%v), want %q", again, err, first)
	}
	if err := os.WriteFile(filepath.Join(dir, "host-id"), []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fresh, err := loadHostID(dir); err != nil || len(fresh) != 32 {
		t.Fatalf("an empty file gave %q (%v)", fresh, err)
	}
	if _, err := loadHostID(filepath.Join(dir, "no", "such", "directory")); err == nil {
		t.Fatal("an id was returned that could not be saved")
	}
}

func TestEventFilterFields(t *testing.T) {
	out := telemetry.Event{Verdict: verdictDrop, Process: "/usr/bin/Curl", SNI: "api.example", DstIP: "203.0.113.7", Posture: "PQC_NEGOTIATED"}
	in := telemetry.Event{Direction: telemetry.DirectionInbound, SrcIP: "198.51.100.9", DstIP: "192.0.2.1", Transport: "quic"}
	cases := []struct {
		filter EventFilter
		event  telemetry.Event
		want   bool
	}{
		{EventFilter{}, out, true},
		{EventFilter{Blocked: true}, out, true},
		{EventFilter{Blocked: true}, in, false},
		{EventFilter{Process: "curl"}, out, true},
		{EventFilter{Host: "API"}, out, true},
		{EventFilter{Host: "198.51.100.9"}, in, true},
		{EventFilter{Host: "192.0.2.1"}, in, false},
		{EventFilter{Posture: "pqc_negotiated"}, out, true},
		{EventFilter{Posture: "UNKNOWN"}, out, false},
		{EventFilter{Transport: "tcp"}, out, true},
		{EventFilter{Transport: "QUIC"}, in, true},
		{EventFilter{Transport: "tcp"}, in, false},
	}
	for _, c := range cases {
		if got := c.filter.matches(c.event); got != c.want {
			t.Errorf("%+v against %+v: %v, want %v", c.filter, c.event, got, c.want)
		}
	}
}

func TestQueriesThatCannotBeAnswered(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	cases := []struct {
		request control.Request
		want    string
	}{
		{control.Request{Command: "events", Filter: json.RawMessage(`"not an object"`)}, "the filter cannot be read"},
		{control.Request{Command: "why"}, "name a server or an address"},
		{control.Request{Command: "simulate", Mode: "shout"}, "shout"},
		{control.Request{Command: "simulate", Policy: `mode = "shout"`}, "shout"},
	}
	for _, c := range cases {
		if resp := d.Handle(c.request); resp.OK || !strings.Contains(resp.Error, c.want) {
			t.Errorf("%+v: %+v, want an error containing %q", c.request, resp, c.want)
		}
	}
}

func TestFollowingTheEventsFromACursor(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	d.events.Emit(telemetry.Event{SNI: "first.example"})
	start := d.Handle(control.Request{Command: "events", Since: "1h"}).Data.(EventsAnswer).Cursor
	if start == 0 {
		t.Fatal("no cursor was returned")
	}
	d.events.Emit(telemetry.Event{SNI: "second.example"})
	d.events.Emit(telemetry.Event{SNI: "third.example"})
	raw, _ := json.Marshal(EventFilter{Host: "third"})
	resp := d.Handle(control.Request{Command: "events", Cursor: start, Filter: raw})
	got := resp.Data.(EventsAnswer)
	if !resp.OK || len(got.Events) != 1 || got.Events[0].SNI != "third.example" || got.Cursor <= start {
		t.Fatalf("got %+v", resp)
	}
}

func TestRefusalsAreListedLargestFirst(t *testing.T) {
	got := []SimulatedRefusal{
		{Process: "b", Destination: "x", Reason: "r", Connections: 1},
		{Process: "a", Destination: "y", Reason: "r", Connections: 1},
		{Process: "a", Destination: "x", Reason: "s", Connections: 1},
		{Process: "a", Destination: "x", Reason: "r", Connections: 1},
		{Process: "z", Destination: "z", Reason: "z", Connections: 9},
	}
	want := []SimulatedRefusal{got[4], got[3], got[2], got[1], got[0]}
	sortRefusals(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestTheStateOfTheOperatorsRulesIsRecordedAtStart(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	stub := newStubInterceptor()
	close(stub.packets)
	d.opts.Interceptor = stub
	d.opts.RulesStatus = "the rules in /etc/pqc-netgate/rules.toml are not signed"
	var recorded []telemetry.Event
	d.events.Observer = func(e telemetry.Event) {
		if e.Verdict == "rules-loaded" {
			recorded = append(recorded, e)
		}
	}
	// The stub has no packets to give, so the run ends by itself.
	_ = d.Run(context.Background())
	if len(recorded) != 1 || recorded[0].Reason != d.opts.RulesStatus {
		t.Fatalf("recorded %+v", recorded)
	}
	if isHandshake(recorded[0]) {
		t.Fatal("loading the rules is counted as a connection")
	}
}

// TestTheRulesSayHowOftenTheyMatched checks that a rule listed for a period
// carries the number of events it matched in that period.
func TestTheRulesSayHowOftenTheyMatched(t *testing.T) {
	d := newDaemon(t, `mode = "audit"`)
	d.opts.Rules = &rules.Set{Rules: []*rules.Rule{
		{Id: 200100, Severity: "high", Description: "first"},
		{Id: 200200, Severity: "low", Description: "second"},
	}}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	old := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339Nano)
	lines := fmt.Sprintf(`{"time":%q,"verdict":"accept","rules":[200100]}
{"time":%q,"verdict":"accept","rules":[200100,200200]}
{"time":%q,"verdict":"accept","rules":[200200]}
`, now, now, old)
	file := filepath.Join(d.opts.StateDir, "events.jsonl")
	existing, _ := os.ReadFile(file)
	if err := os.WriteFile(file, append(existing, lines...), 0o600); err != nil {
		t.Fatal(err)
	}

	counts := func(since string) map[int]int {
		data, err := json.Marshal(d.listRules(since))
		if err != nil {
			t.Fatal(err)
		}
		var rows []struct {
			ID      int `json:"id"`
			Matched int `json:"matched"`
		}
		if err := json.Unmarshal(data, &rows); err != nil {
			t.Fatal(err)
		}
		out := map[int]int{}
		for _, r := range rows {
			out[r.ID] = r.Matched
		}
		return out
	}
	if got := counts("24h"); got[200100] != 2 || got[200200] != 1 {
		t.Errorf("the last day: %v, want 2 and 1", got)
	}
	if got := counts("7d"); got[200100] != 2 || got[200200] != 2 {
		t.Errorf("the last week: %v, want 2 and 2", got)
	}
}
