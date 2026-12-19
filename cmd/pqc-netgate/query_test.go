// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/daemon"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/urfave/cli/v2"
)

func answering(t *testing.T, data any) string {
	t.Helper()
	return startControlServer(t, func(control.Request) control.Response {
		return control.Response{OK: true, Data: data}
	})
}

func refusing(t *testing.T) string {
	t.Helper()
	return startControlServer(t, func(control.Request) control.Response {
		return control.Response{Error: "no such thing"}
	})
}

func TestEventsCommand(t *testing.T) {
	now := time.Now()
	sock := answering(t, daemon.EventsAnswer{Cursor: 3, Events: []telemetry.Event{
		{Time: now, Verdict: "mode-set", Reason: "changed to enforce"},
		{Time: now, Verdict: "drop", Direction: telemetry.DirectionInbound, SrcIP: "203.0.113.7", SrcPort: 443, Posture: "X", Reason: "PQC_NOT_NEGOTIATED"},
		{Time: now, Verdict: "accept", DstIP: "192.0.2.1", DstPort: 22, SNI: "a\x1b[2Jb", Protocol: "ssh", Process: "/usr/bin/ssh", FirstSeen: true},
		{Time: now, Verdict: "accept", DstIP: "192.0.2.2", DstPort: 443, Transport: "quic"},
	}})
	out, err := runCLI(t, "events", "--control-socket", sock, "--blocked", "--host", "x")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"changed to enforce", "203.0.113.7:443", "PQC_NOT_NEGOTIATED", "ssh", "(first time)", "quic", "a?[2Jb"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.ContainsRune(out, 0x1b) {
		t.Error("an escape character from a server name reached the terminal")
	}
	out, err = runCLI(t, "events", "--control-socket", sock, "--json")
	if err != nil || !strings.Contains(out, `"verdict":"mode-set"`) {
		t.Fatalf("json form: %v\n%s", err, out)
	}
	if _, err := runCLI(t, "events", "--control-socket", refusing(t)); err == nil {
		t.Error("a refused request did not fail")
	}
	if _, err := runCLI(t, "events", "--control-socket", answering(t, "not a page")); err == nil {
		t.Error("an unreadable answer did not fail")
	}
}

func TestEventsFollowStopsWhenCancelled(t *testing.T) {
	sock := answering(t, daemon.EventsAnswer{Cursor: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	app := &cli.App{Commands: []*cli.Command{eventsCommand()}}
	if err := app.RunContext(ctx, []string{"x", "events", "--follow", "--control-socket", sock}); err != nil {
		t.Fatal(err)
	}
}

func TestWhyCommand(t *testing.T) {
	client := &telemetry.Event{Time: time.Now(), DstIP: "192.0.2.1", DstPort: 443, SNI: "bank.example", Process: "/usr/bin/curl", PID: 42, Zone: "money", Protocol: "smtp"}
	cases := []struct {
		name   string
		answer daemon.WhyAnswer
		want   []string
	}{
		{"downgrade", daemon.WhyAnswer{Verdict: "drop", Reason: "PQC_DOWNGRADE_BLOCKED", Client: client, Server: &telemetry.Event{Version: "TLS1.3", CipherSuite: "0x1301"}, Offered: []string{"X25519"}, Answered: "X25519", Rules: []string{"100150"}, Pins: []ratchet.Entry{{SNI: "bank.example", DstIP: "192.0.2.1", GroupName: "X25519MLKEM768", FirstSeen: time.Now()}}},
			[]string{"REFUSED", "pid 42", "money", "100150", "used post-quantum key exchange before", "ratchet forget", `sni = ["bank.example"]`}},
		{"not offered, by address", daemon.WhyAnswer{Verdict: "drop", Reason: "PQC_NOT_OFFERED", Client: &telemetry.Event{DstIP: "192.0.2.9"}}, []string{"did not offer", "192.0.2.9/32"}},
		{"not negotiated, v6 reply", daemon.WhyAnswer{Verdict: "drop", Reason: "PQC_NOT_NEGOTIATED", Server: &telemetry.Event{Direction: telemetry.DirectionInbound, SrcIP: "2001:db8::1"}}, []string{"server has to be upgraded", "2001:db8::1/128"}},
		{"old tls", daemon.WhyAnswer{Verdict: "drop", Reason: "TLS_VERSION_BELOW_MINIMUM", Client: client}, []string{"min_tls"}},
		{"weak", daemon.WhyAnswer{Verdict: "drop", Reason: "LEGACY_WEAK_TLS", Client: client}, []string{"no longer considered safe"}},
		{"shed", daemon.WhyAnswer{Verdict: "shed", Client: client}, []string{"could not keep up"}},
		{"allowed", daemon.WhyAnswer{Verdict: "accept", Client: client}, []string{"allowed"}},
	}
	for _, c := range cases {
		out, err := runCLI(t, "why", "--control-socket", answering(t, c.answer), "bank.example")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: output lacks %q:\n%s", c.name, want, out)
			}
		}
	}
	ok := answering(t, cases[0].answer)
	if out, err := runCLI(t, "why", "--control-socket", ok, "--format", "json", "bank.example"); err != nil || !strings.Contains(out, "PQC_DOWNGRADE_BLOCKED") {
		t.Errorf("json form: %v\n%s", err, out)
	}
	for _, args := range [][]string{
		{"why", "--control-socket", ok},
		{"why", "--control-socket", ok, "--format", "yaml", "x"},
		{"why", "--control-socket", refusing(t), "x"},
		{"why", "--control-socket", answering(t, "nonsense"), "x"},
		{"why", "--control-socket", filepath.Join(t.TempDir(), "absent.sock"), "x"},
	} {
		if _, err := runCLI(t, args...); err == nil {
			t.Errorf("%v did not fail", args)
		}
	}
}

func TestSimulateCommand(t *testing.T) {
	now := time.Now()
	from := now.Add(-time.Hour)
	full := daemon.SimulateAnswer{Mode: "enforce", Connections: 9, Refused: 2, Unanswered: 1, Skipped: 3, Warnings: []string{"an agent would be cut off"},
		Refusals: []daemon.SimulatedRefusal{{Connections: 2, Destination: "old.example:443", Reason: "PQC_NOT_OFFERED", Process: "/usr/bin/backup"}}}
	full.Window.Label, full.Window.Start, full.Window.CoveredFrom = "7d", now.Add(-7*24*time.Hour), &from
	full.Window.Gaps = append(full.Window.Gaps, full.Window.Gaps...)
	sock := answering(t, full)
	policyFile := filepath.Join(t.TempDir(), "candidate.toml")
	if err := os.WriteFile(policyFile, []byte("mode = \"enforce\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCLI(t, "simulate", "--control-socket", sock, "--config", policyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 would have been refused", "old.example:443", "only goes back to", "no recorded answer", "without enough detail", "an agent would be cut off"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	out, err = runCLI(t, "simulate", "--control-socket", answering(t, daemon.SimulateAnswer{}), "--mode", "ratchet")
	if err != nil || !strings.Contains(out, "none of them would have been refused") {
		t.Errorf("empty: %v\n%s", err, out)
	}
	if _, err := runCLI(t, "simulate", "--control-socket", sock, "--format", "json"); err != nil {
		t.Error(err)
	}
	for _, args := range [][]string{
		{"simulate", "--control-socket", sock, "--config", policyFile + ".absent"},
		{"simulate", "--control-socket", sock, "--format", "yaml"},
		{"simulate", "--control-socket", refusing(t)},
		{"simulate", "--control-socket", answering(t, "nonsense")},
		{"simulate", "--control-socket", filepath.Join(t.TempDir(), "absent.sock")},
	} {
		if _, err := runCLI(t, args...); err == nil {
			t.Errorf("%v did not fail", args)
		}
	}
}

func TestReportNew(t *testing.T) {
	found := []daemon.NewDestination{{FirstSeen: time.Now(), Destination: "new.example", Process: "/usr/bin/curl"}}
	out, err := runCLI(t, "report", "--new", "--control-socket", answering(t, found))
	if err != nil || !strings.Contains(out, "new.example") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = runCLI(t, "report", "--new", "--control-socket", answering(t, []daemon.NewDestination{}))
	if err != nil || !strings.Contains(out, "first time") {
		t.Fatalf("empty: %v\n%s", err, out)
	}
	if _, err := runCLI(t, "report", "--new", "--format", "json", "--control-socket", answering(t, found)); err != nil {
		t.Error(err)
	}
	for _, sock := range []string{refusing(t), answering(t, "nonsense"), filepath.Join(t.TempDir(), "absent.sock")} {
		if _, err := runCLI(t, "report", "--new", "--control-socket", sock); err == nil {
			t.Errorf("%s did not fail", sock)
		}
	}
}

func TestRatchetForgetCommand(t *testing.T) {
	sock := answering(t, map[string]any{"forgotten": 1})
	if _, err := runCLI(t, "ratchet", "forget", "--control-socket", sock, "bank.example"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"ratchet", "forget", "--control-socket", sock},
		{"ratchet", "forget", "--control-socket", refusing(t), "x"},
		{"ratchet", "forget", "--control-socket", filepath.Join(t.TempDir(), "absent.sock"), "x"},
	} {
		if _, err := runCLI(t, args...); err == nil {
			t.Errorf("%v did not fail", args)
		}
	}
}

func TestDashboardCommand(t *testing.T) {
	sock := answering(t, map[string]any{})
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	app := &cli.App{Commands: []*cli.Command{dashboardCommand()}}
	out := captureOutput(t, func() {
		if err := app.RunContext(ctx, []string{"x", "dashboard", "--no-open", "--control-socket", sock}); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, "http://127.0.0.1:") {
		t.Errorf("no address was printed:\n%s", out)
	}
	if _, err := runCLI(t, "dashboard", "--no-open", "--control-socket", filepath.Join(t.TempDir(), "absent.sock")); err == nil {
		t.Error("a missing daemon did not fail")
	}
}

func TestDaemonDetails(t *testing.T) {
	for _, c := range []struct {
		socket string
		lines  int
	}{
		{answering(t, map[string]any{"mode": "audit", "inspecting": []string{"TLS on 443", "QUIC on 443"}}), 3},
		{answering(t, "nonsense"), 0},
		{refusing(t), 0},
	} {
		var got []string
		app := &cli.App{Flags: []cli.Flag{socketFlag()}, Action: func(ctx *cli.Context) error {
			got = daemonDetails(ctx)
			return nil
		}}
		if err := app.Run([]string{"x", "--control-socket", c.socket}); err != nil {
			t.Fatal(err)
		}
		if len(got) != c.lines {
			t.Errorf("%d lines, want %d: %v", len(got), c.lines, got)
		}
	}
}
