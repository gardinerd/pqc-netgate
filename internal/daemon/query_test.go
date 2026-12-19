// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// recordTraffic runs a daemon in audit mode over a fixed set of client
// hellos, stops it, and returns a new daemon over the same state.
func recordTraffic(t *testing.T) *Daemon {
	t.Helper()
	dir := t.TempDir()
	open := func(syn *synthetic.Interceptor) *Daemon {
		d, err := New(Options{
			ConfigPath:  writeConfig(t, dir, "mode = \"audit\"\nfirst_seen_learning = \"0s\""),
			StateDir:    filepath.Join(dir, "state"),
			ControlPath: filepath.Join(dir, "control.sock"),
			Interceptor: syn,
		})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	syn := synthetic.New()
	d := open(syn)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	hybrid := []uint16{tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupX25519}
	classical := []uint16{tlsinspect.GroupX25519}
	for i, c := range []struct {
		sni    string
		groups []uint16
	}{{"old.example", classical}, {"new.example", hybrid}, {"old.example", classical}, {"legacy.example", classical}} {
		syn.Push(interceptor.Packet{
			Direction: interceptor.Outbound, Process: "/usr/bin/curl",
			SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: uint16(40000 + i),
			DstIP: netip.MustParseAddr("203.0.113.7"), DstPort: 443,
			Payload: clientHello(c.sni, c.groups),
		})
	}
	waitFor(t, 5*time.Second, func() bool { return len(syn.Verdicts()) == 4 }, "not every packet was answered")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	d.Close()
	again := open(synthetic.New())
	t.Cleanup(func() { again.Close() })
	return again
}

func TestReportSurvivesARestart(t *testing.T) {
	d := recordTraffic(t)
	groups := d.report("24h", "sni")
	flows := 0
	for _, g := range groups {
		flows += g.Flows
	}
	if flows != 4 {
		t.Fatalf("the restarted daemon reports %d connections, want 4: %+v", flows, groups)
	}
}

func TestSimulateEnforce(t *testing.T) {
	d := recordTraffic(t)
	resp := d.Handle(control.Request{Command: "simulate", Mode: "enforce", Since: "1h"})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	got := resp.Data.(SimulateAnswer)
	want := []SimulatedRefusal{
		{Process: "/usr/bin/curl", Destination: "old.example", Reason: "PQC_NOT_OFFERED", Connections: 2},
		{Process: "/usr/bin/curl", Destination: "legacy.example", Reason: "PQC_NOT_OFFERED", Connections: 1},
	}
	if got.Connections != 4 || got.Refused != 3 || !reflect.DeepEqual(got.Refusals, want) {
		t.Fatalf("got %+v", got)
	}
	if d.policies.Load().Mode != "audit" {
		t.Fatal("simulating changed the running mode")
	}
}

func TestSimulateACandidatePolicy(t *testing.T) {
	d := recordTraffic(t)
	resp := d.Handle(control.Request{Command: "simulate", Since: "1h",
		Policy: "mode = \"enforce\"\n[[zones]]\nname = \"legacy\"\naction = \"audit\"\nsni = [\"legacy.example\"]"})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	if got := resp.Data.(SimulateAnswer); got.Refused != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestEventsFilters(t *testing.T) {
	d := recordTraffic(t)
	for _, c := range []struct {
		filter EventFilter
		want   int
	}{{EventFilter{Host: "old.example"}, 2}, {EventFilter{Host: "203.0.113.7"}, 4}, {EventFilter{Process: "wget"}, 0}, {EventFilter{Blocked: true}, 0}} {
		raw, _ := json.Marshal(c.filter)
		resp := d.Handle(control.Request{Command: "events", Since: "1h", Filter: raw})
		if !resp.OK {
			t.Fatal(resp.Error)
		}
		n := 0
		for _, e := range resp.Data.(EventsAnswer).Events {
			if isHandshake(e) {
				n++
			}
		}
		if n != c.want {
			t.Errorf("%+v: %d events, want %d", c.filter, n, c.want)
		}
	}
}

func TestWhy(t *testing.T) {
	d := recordTraffic(t)
	resp := d.Handle(control.Request{Command: "why", Host: "new.example"})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	got := resp.Data.(WhyAnswer)
	if got.Client == nil || got.Client.Process != "/usr/bin/curl" || len(got.Offered) != 2 {
		t.Fatalf("got %+v", got)
	}
	if resp := d.Handle(control.Request{Command: "why", Host: "never.example"}); resp.OK {
		t.Fatal("a server that was never seen was explained")
	}
}

func TestFirstSeen(t *testing.T) {
	d := recordTraffic(t)
	resp := d.Handle(control.Request{Command: "report.new", Since: "1h"})
	got := resp.Data.([]NewDestination)
	if len(got) != 3 {
		t.Fatalf("%d new destinations, want 3: %+v", len(got), got)
	}
}

func TestAFindingReachesTheEngine(t *testing.T) {
	dir := t.TempDir()
	syn := synthetic.New()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, "mode = \"enforce\"\n[protocols.ssh]\nblock = true"),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: syn,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	syn.Push(interceptor.Packet{
		Direction: interceptor.Outbound, Process: "/usr/bin/ssh",
		SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 40000,
		DstIP: netip.MustParseAddr("203.0.113.7"), DstPort: 22,
		Protocol: "ssh",
		Finding:  &protoinspect.Finding{Protocol: "ssh", ClientKex: []string{"curve25519-sha256"}},
	})
	waitFor(t, 5*time.Second, func() bool { return len(syn.Verdicts()) == 1 }, "the packet was not answered")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	refused := 0
	d.scanEvents(time.Time{}, func(e telemetry.Event) {
		if e.Protocol == "ssh" && e.Verdict == "drop" && e.Reason == "PQC_NOT_OFFERED" {
			refused++
		}
	})
	if refused != 1 {
		t.Fatalf("%d refused ssh events, want 1", refused)
	}
}
