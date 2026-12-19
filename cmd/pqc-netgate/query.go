// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/daemon"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/urfave/cli/v2"
)

func socketFlag() cli.Flag {
	return &cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()}
}

func eventsCommand() *cli.Command {
	return &cli.Command{
		Name:  "events",
		Usage: "show the handshakes the daemon has recorded",
		Flags: []cli.Flag{
			socketFlag(),
			&cli.StringFlag{Name: "since", Value: "1h", Usage: "how far back to look, such as 30m, 24h or 7d"},
			&cli.BoolFlag{Name: "follow", Aliases: []string{"f"}, Usage: "keep printing events as they happen"},
			&cli.BoolFlag{Name: "blocked", Usage: "only the connections that were refused"},
			&cli.StringFlag{Name: "process", Usage: "only programs whose path contains this"},
			&cli.StringFlag{Name: "host", Usage: "only servers whose name contains this, or with this address"},
			&cli.StringFlag{Name: "posture", Usage: "only events with this posture, such as PQC_NEGOTIATED"},
			&cli.StringFlag{Name: "transport", Usage: "only events over tcp or quic"},
			&cli.BoolFlag{Name: "json", Usage: "print one JSON object per line"},
		},
		Action: eventsAction,
	}
}

func whyCommand() *cli.Command {
	return &cli.Command{
		Name:      "why",
		Usage:     "explain what happened to the last connection to a server",
		ArgsUsage: "<name|address>",
		Flags:     []cli.Flag{socketFlag(), formatFlag(formatTable, "the form of the answer: table or json")},
		Action:    whyAction,
	}
}

func simulateCommand() *cli.Command {
	return &cli.Command{
		Name:  "simulate",
		Usage: "show what a mode or a policy would have refused, using recorded traffic",
		Flags: []cli.Flag{
			socketFlag(),
			&cli.StringFlag{Name: "mode", Usage: "the global mode to try: audit, ratchet or enforce"},
			&cli.StringFlag{Name: "config", Usage: "a candidate policy file to try"},
			&cli.StringFlag{Name: "since", Value: "7d", Usage: "how much recorded traffic to use"},
			formatFlag(formatTable, "the form of the answer: table or json"),
		},
		Action: simulateAction,
	}
}

// decodeData reads a daemon answer into a typed value.
func decodeData(data any, out any) error {
	encoded, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, out)
}

// printable removes the characters a terminal would act on. Server names and
// program paths come from other programs and other machines.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return printable(s)
}

func printEvent(w io.Writer, e telemetry.Event, asJSON bool) {
	if asJSON {
		line, err := json.Marshal(e)
		if err == nil {
			_, _ = fmt.Fprintf(w, "%s\n", line)
		}
		return
	}
	when := e.Time.Local().Format("2006-01-02 15:04:05")
	peer, port, arrow := e.DstIP, e.DstPort, "->"
	if e.Direction == telemetry.DirectionInbound {
		peer, port, arrow = e.SrcIP, e.SrcPort, "<-"
	}
	if peer == "" {
		_, _ = fmt.Fprintf(w, "%s  %-15s %s\n", when, e.Verdict, printable(e.Reason))
		return
	}
	name := e.SNI
	if name == "" {
		name = peer
	}
	line := fmt.Sprintf("%s  %-6s %s %-40s %-28s %s", when, e.Verdict, arrow,
		fmt.Sprintf("%s:%d", printable(name), port), printable(e.Posture), orDash(e.Process))
	if e.Protocol != "" {
		line += "  " + e.Protocol
	} else if e.Transport != "" {
		line += "  " + e.Transport
	}
	if e.Reason != "" {
		line += "  " + printable(e.Reason)
	}
	if e.FirstSeen {
		line += "  (first time)"
	}
	_, _ = fmt.Fprintln(w, line)
}

func eventsAction(c *cli.Context) error {
	filter, err := json.Marshal(daemon.EventFilter{
		Blocked:   c.Bool("blocked"),
		Process:   c.String("process"),
		Host:      c.String("host"),
		Posture:   c.String("posture"),
		Transport: c.String("transport"),
	})
	if err != nil {
		return err
	}
	req := control.Request{Command: "events", Since: c.String("since"), Filter: filter}
	for {
		resp, err := askDaemon(c, req)
		if err != nil {
			return err
		}
		if !resp.OK {
			return negativeAnswer(formatTable, resp.Error)
		}
		var page daemon.EventsAnswer
		if err := decodeData(resp.Data, &page); err != nil {
			return err
		}
		for _, e := range page.Events {
			printEvent(os.Stdout, e, c.Bool("json"))
		}
		if !c.Bool("follow") {
			return nil
		}
		req.Cursor = page.Cursor
		select {
		case <-c.Context.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func reportNew(c *cli.Context, format string) error {
	resp, err := askDaemon(c, control.Request{Command: "report.new", Since: c.String("since")})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	var found []daemon.NewDestination
	if err := decodeData(resp.Data, &found); err != nil {
		return err
	}
	if len(found) == 0 {
		fmt.Println("no program connected anywhere for the first time in this period")
		fmt.Println("destinations seen during the learning period are not listed")
		return nil
	}
	fmt.Printf("%-19s  %-40s %s\n", "FIRST SEEN", "DESTINATION", "PROGRAM")
	for _, n := range found {
		fmt.Printf("%-19s  %-40s %s\n", n.FirstSeen.Local().Format("2006-01-02 15:04:05"), printable(n.Destination), printable(n.Process))
	}
	return nil
}

func whyAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	if c.NArg() != 1 {
		return cli.Exit("give one server name or address", ExitUsage)
	}
	host := c.Args().First()
	resp, err := askDaemon(c, control.Request{Command: "why", Host: host})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	var answer daemon.WhyAnswer
	if err := decodeData(resp.Data, &answer); err != nil {
		return err
	}
	printWhy(os.Stdout, host, answer)
	return nil
}

func printWhy(w io.Writer, host string, a daemon.WhyAnswer) {
	e := a.Client
	if e == nil {
		e = a.Server
	}
	outcome := "allowed"
	switch a.Verdict {
	case "drop":
		outcome = "REFUSED"
	case "shed":
		outcome = "allowed without being judged: the daemon could not keep up"
	}
	row := func(label, value string) {
		if value != "" {
			_, _ = fmt.Fprintf(w, "%-10s %s\n", label, value)
		}
	}
	row("server", printable(host))
	row("result", outcome)
	row("when", e.Time.Local().Format("2006-01-02 15:04:05"))
	program := orDash(e.Process)
	if e.PID != 0 {
		program += fmt.Sprintf(" (pid %d)", e.PID)
	}
	row("program", program)
	if e.Protocol != "" {
		row("protocol", e.Protocol)
	}
	row("offered", printable(strings.Join(a.Offered, ", ")))
	answered := a.Answered
	if a.Server != nil && a.Server.Version != "" {
		answered = strings.TrimSpace(answered + "  " + a.Server.Version + "  " + a.Server.CipherSuite)
	}
	row("answered", printable(answered))
	if e.Zone != "" {
		row("zone", printable(e.Zone))
	}
	for _, pin := range a.Pins {
		row("pinned", fmt.Sprintf("%s at %s, post-quantum (%s) since %s", orDash(pin.SNI), pin.DstIP, pin.GroupName, pin.FirstSeen.Local().Format("2 Jan 2006")))
	}
	for _, rule := range a.Rules {
		row("rule", printable(rule))
	}
	row("reason", printable(a.Reason))
	if explanation := explainReason(a.Reason); explanation != "" && a.Verdict == "drop" {
		_, _ = fmt.Fprintf(w, "\n%s\n", explanation)
	}
	if a.Verdict == "drop" {
		printRemedy(w, host, e, a.Reason)
	}
}

func explainReason(reason string) string {
	switch reason {
	case "PQC_NOT_OFFERED":
		return "The policy requires post-quantum key exchange here, and the program did not offer it.\nUpgrading the program or its TLS library is the real fix."
	case "PQC_NOT_NEGOTIATED":
		return "The policy requires post-quantum key exchange here, and the server answered\nwith a classical one. The server has to be upgraded for this to pass as it is."
	case "PQC_DOWNGRADE_BLOCKED":
		return "This server has used post-quantum key exchange before and this connection did not.\nThat is either a change at the server, a program that does not offer it, or\nsomething in the path interfering. Find out which before allowing it."
	case "TLS_VERSION_BELOW_MINIMUM":
		return "The server answered with an older TLS version than the policy's min_tls allows."
	case "LEGACY_WEAK_TLS":
		return "The connection used a TLS version or cipher suite that is no longer considered safe."
	}
	return ""
}

func printRemedy(w io.Writer, host string, e *telemetry.Event, reason string) {
	criterion := fmt.Sprintf("sni = [%q]", e.SNI)
	if e.SNI == "" {
		ip, bits := e.DstIP, 32
		if e.Direction == telemetry.DirectionInbound {
			ip = e.SrcIP
		}
		if strings.Contains(ip, ":") {
			bits = 128
		}
		criterion = fmt.Sprintf("cidrs = [%q]", fmt.Sprintf("%s/%d", ip, bits))
	}
	_, _ = fmt.Fprintf(w, "\nTo allow it, add this above the other zones in the policy file:\n\n")
	_, _ = fmt.Fprintf(w, "  [[zones]]\n  name = %q\n  action = \"audit\"\n  %s\n", "allow "+printable(host), criterion)
	_, _ = fmt.Fprintf(w, "\nthen run: pqc-netgate policy reload\n")
	_, _ = fmt.Fprintf(w, "\nWhat that gives up: connections there are recorded and never refused,\nincluding a future downgrade.\n")
	if reason == "PQC_DOWNGRADE_BLOCKED" {
		_, _ = fmt.Fprintf(w, "\nIf the server has deliberately stopped offering post-quantum key exchange,\nforget its pin instead: pqc-netgate ratchet forget %s\n", printable(host))
	}
}

func simulateAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	req := control.Request{Command: "simulate", Mode: c.String("mode"), Since: c.String("since")}
	if path := c.String("config"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return negativeAnswer(format, err.Error())
		}
		req.Policy = string(data)
	}
	resp, err := askDaemon(c, req)
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	var answer daemon.SimulateAnswer
	if err := decodeData(resp.Data, &answer); err != nil {
		return err
	}
	printSimulation(os.Stdout, answer)
	return nil
}

func printSimulation(w io.Writer, a daemon.SimulateAnswer) {
	_, _ = fmt.Fprintf(w, "%d connections in the last %s, judged again in %s mode\n", a.Connections, a.Window.Label, a.Mode)
	if a.Window.CoveredFrom != nil && a.Window.CoveredFrom.Sub(a.Window.Start) > time.Minute {
		_, _ = fmt.Fprintf(w, "the history only goes back to %s\n", a.Window.CoveredFrom.Local().Format("2006-01-02 15:04"))
	}
	for _, gap := range a.Window.Gaps {
		_, _ = fmt.Fprintf(w, "not running from %s to %s\n", gap.From.Local().Format("2006-01-02 15:04"), gap.To.Local().Format("2006-01-02 15:04"))
	}
	if a.Refused == 0 {
		_, _ = fmt.Fprintf(w, "\nnone of them would have been refused\n")
	} else {
		_, _ = fmt.Fprintf(w, "\n%d would have been refused:\n\n", a.Refused)
		_, _ = fmt.Fprintf(w, "%6s  %-36s %-28s %s\n", "COUNT", "DESTINATION", "REASON", "PROGRAM")
		for _, r := range a.Refusals {
			_, _ = fmt.Fprintf(w, "%6d  %-36s %-28s %s\n", r.Connections, printable(r.Destination), printable(r.Reason), printable(r.Process))
		}
	}
	if a.Unanswered > 0 {
		_, _ = fmt.Fprintf(w, "\n%d had no recorded answer from the server, so only the client's side could be judged\n", a.Unanswered)
	}
	if a.Skipped > 0 {
		_, _ = fmt.Fprintf(w, "%d were recorded without enough detail to judge again\n", a.Skipped)
	}
	for _, warning := range a.Warnings {
		_, _ = fmt.Fprintf(w, "\nwarning: %s\n", warning)
	}
}

// daemonDetails asks a running daemon for its mode and what it inspects.
func daemonDetails(c *cli.Context) []string {
	resp, err := askDaemon(c, control.Request{Command: "status"})
	if err != nil || !resp.OK {
		return nil
	}
	var status struct {
		Mode        string   `json:"mode"`
		Inspecting  []string `json:"inspecting"`
		Attribution string   `json:"attribution"`
		Enforcement string   `json:"enforcement"`
		FailClosed  string   `json:"fail_closed"`
	}
	if decodeData(resp.Data, &status) != nil {
		return nil
	}
	var out []string
	if status.Mode != "" {
		out = append(out, "mode:           "+printable(status.Mode))
	}
	for _, line := range status.Inspecting {
		out = append(out, "inspecting:     "+printable(line))
	}
	if status.Enforcement != "" {
		out = append(out, "enforcement:    none: "+printable(status.Enforcement))
	}
	if status.Attribution != "" {
		out = append(out, "attribution:    limited: "+printable(status.Attribution))
	}
	if status.FailClosed != "" {
		out = append(out, "fail closed:    "+printable(status.FailClosed))
	}
	return out
}
