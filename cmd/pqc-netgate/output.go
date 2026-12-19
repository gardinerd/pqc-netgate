// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/daemon"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/probe"
	"github.com/urfave/cli/v2"
)

// The exit codes the command line uses. They are named here so that the
// command line and the documentation cannot drift apart.
const (
	// ExitOK means the command ran and the answer is good.
	ExitOK = 0
	// ExitNegative means the command ran and the answer is negative: the
	// policy is invalid, the endpoint did not negotiate a post-quantum key
	// exchange, or the flow would have been blocked.
	ExitNegative = 1
	// ExitUsage means the command was used wrongly: an unknown flag, a
	// missing argument, a format the command does not know.
	ExitUsage = 2
	// ExitUnavailable means the daemon or the endpoint could not be
	// reached.
	ExitUnavailable = 3
)

// exitCode is one row of the exit code table.
type exitCode struct {
	// Code is the status the program stops with.
	Code int
	// What says what the code means.
	What string
}

// exitCodes is the whole of the table. It is the one place the codes and
// their meanings are written down.
var exitCodes = []exitCode{
	{ExitOK, "the command ran and the answer is good"},
	{ExitNegative, "the command ran and the answer is negative"},
	{ExitUsage, "the command was used wrongly"},
	{ExitUnavailable, "the daemon or the endpoint could not be reached"},
}

// The formats an answer can take.
const (
	// formatTable is the human form.
	formatTable = "table"
	// formatJSON is the machine form.
	formatJSON = "json"
	// formatSummary is the one screen form of the report.
	formatSummary = "summary"
	// formatCycloneDX is the bill of materials itself.
	formatCycloneDX = "cyclonedx-json"
)

// exitCodeOf returns the status the program should stop with.
//
// An error that carries a code of its own is trusted. The framework's own
// exit code for an unknown help topic is a usage error, not a daemon that
// could not be reached.
func exitCodeOf(err error) int {
	if err == nil {
		return ExitOK
	}
	var coded cli.ExitCoder
	if errors.As(err, &coded) {
		code := coded.ExitCode()
		if code == ExitUnavailable && strings.HasPrefix(err.Error(), "No help topic for") {
			return ExitUsage
		}
		return code
	}
	return ExitNegative
}

// exitCodeHelp renders the table for the help text and the doctor command.
func exitCodeHelp() string {
	var b strings.Builder
	b.WriteString("The exit codes are:\n")
	for _, e := range exitCodes {
		fmt.Fprintf(&b, "  %d  %s\n", e.Code, e.What)
	}
	return b.String()
}

// exitCodeAnswer is the machine form of the table.
func exitCodeAnswer() []map[string]any {
	out := make([]map[string]any, 0, len(exitCodes))
	for _, e := range exitCodes {
		out = append(out, map[string]any{"code": e.Code, "meaning": e.What})
	}
	return out
}

// usageError turns a flag or an argument the command does not know into a
// usage error.
func usageError(c *cli.Context, err error, isSubcommand bool) error {
	return cli.Exit(err.Error(), ExitUsage)
}

// unknownCommand is what the program does with a command it does not have.
func unknownCommand(c *cli.Context) error {
	if c.NArg() == 0 {
		return cli.ShowAppHelp(c)
	}
	return cli.Exit(fmt.Sprintf("unknown command %q", c.Args().First()), ExitUsage)
}

// withOutputRules gives the application the rules the answers follow: the
// usage exit code, the exit code table and the handling of an error.
//
// The error handler does nothing, because the program prints the message and
// stops with the code itself.
func withOutputRules(app *cli.App) *cli.App {
	app.ExitErrHandler = func(c *cli.Context, err error) {}
	app.OnUsageError = usageError
	app.Action = unknownCommand
	app.Description = exitCodeHelp()
	for _, command := range app.Commands {
		withUsageError(command)
	}
	return app
}

// withUsageError gives a command and its subcommands the usage exit code.
func withUsageError(command *cli.Command) {
	if command.OnUsageError == nil {
		command.OnUsageError = usageError
	}
	for _, sub := range command.Subcommands {
		withUsageError(sub)
	}
}

// formatFlag is the flag every command that answers something carries.
func formatFlag(value string, usage string) cli.Flag {
	return &cli.StringFlag{Name: "format", Value: value, Usage: usage}
}

// readFormat reads the format flag and checks that the command knows it.
func readFormat(c *cli.Context, allowed ...string) (string, error) {
	format := c.String("format")
	if format == "" {
		format = allowed[0]
	}
	for _, a := range allowed {
		if format == a {
			return format, nil
		}
	}
	return "", cli.Exit(fmt.Sprintf("unknown format %q: expected %s", format, strings.Join(allowed, ", ")), ExitUsage)
}

// printAnswer prints the answer in the machine form.
//
// The shape is the one the control plane uses, so that a pipeline and the
// control plane read the same thing.
func printAnswer(resp control.Response) error {
	data, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

// printData prints what the daemon answered when the table has nothing to
// show.
func printData(data any) error {
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	return nil
}

// negativeAnswer reports an answer that is negative, and gives the command
// the code that says so.
func negativeAnswer(format string, message string) error {
	if format == formatJSON {
		if err := printAnswer(control.Response{OK: false, Error: message}); err != nil {
			return err
		}
	}
	return cli.Exit(message, ExitNegative)
}

// askDaemon sends a request to the daemon and returns its answer.
//
// A daemon that cannot be reached is a different thing from a daemon that
// said no, and the two have different codes.
func askDaemon(c *cli.Context, req control.Request) (control.Response, error) {
	resp, err := control.Call(c.String("control-socket"), req)
	if err != nil {
		return control.Response{}, cli.Exit(err.Error(), ExitUnavailable)
	}
	return resp, nil
}

// text renders a value from an answer as a string.
func text(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return fmt.Sprintf("%d", int64(v))
	case bool:
		return fmt.Sprintf("%t", v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// policyCheckAction checks that a policy file is valid.
func policyCheckAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	compiled, err := policy.Compile(c.String("config"))
	if err != nil {
		return negativeAnswer(format, err.Error())
	}
	if format == formatJSON {
		return printAnswer(control.Response{OK: true, Data: policyAnswer(compiled)})
	}
	fmt.Print(compiled.Describe())
	fmt.Println("the policy is valid")
	for _, warning := range compiled.Warnings() {
		fmt.Fprintf(os.Stderr, "warning: %s\n", warning)
	}
	return nil
}

// policyAnswer is the machine form of a compiled policy.
func policyAnswer(compiled *policy.Compiled) map[string]any {
	zones := make([]map[string]any, 0, len(compiled.Zones))
	for _, z := range compiled.Zones {
		cidrs := make([]string, 0, len(z.Prefixes))
		for _, prefix := range z.Prefixes {
			cidrs = append(cidrs, prefix.String())
		}
		sni := z.SNI
		if sni == nil {
			sni = []string{}
		}
		process := z.Process
		if process == nil {
			process = []string{}
		}
		zone := map[string]any{
			"name":    z.Name,
			"action":  string(z.Action),
			"cidrs":   cidrs,
			"sni":     sni,
			"process": process,
		}
		if z.FailClosed {
			zone["on_failure"] = policy.FailureBlock
		}
		zones = append(zones, zone)
	}
	answer := map[string]any{
		"mode":   string(compiled.Mode),
		"zones":  zones,
		"source": compiled.Source,
	}
	if warnings := compiled.Warnings(); len(warnings) > 0 {
		answer["warnings"] = warnings
	}
	return answer
}

// printWarnings shows the warnings the daemon sent with its answer.
func printWarnings(fields map[string]any) {
	warnings, _ := fields["warnings"].([]any)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %v\n", warning)
	}
}

// policyReloadAction asks the running daemon to load its policy again.
func policyReloadAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	resp, err := askDaemon(c, control.Request{Command: "policy.reload", Path: c.String("config")})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	fields, ok := resp.Data.(map[string]any)
	if !ok {
		return printData(resp.Data)
	}
	mode, hasMode := fields["mode"].(string)
	zones, hasZones := fields["zones"]
	if !hasMode && !hasZones {
		return printData(resp.Data)
	}
	if hasMode {
		fmt.Printf("mode: %s\n", mode)
	}
	if hasZones {
		fmt.Printf("zones: %v\n", zones)
	}
	printWarnings(fields)
	return nil
}

// modeGetAction shows the global mode.
func modeGetAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	resp, err := askDaemon(c, control.Request{Command: "mode.get"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	fields, ok := resp.Data.(map[string]any)
	if !ok {
		return printData(resp.Data)
	}
	mode, ok := fields["mode"].(string)
	if !ok {
		return printData(resp.Data)
	}
	fmt.Printf("mode: %s\n", mode)
	return nil
}

// modeSetAction sets the global mode.
func modeSetAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	if c.NArg() != 1 {
		return cli.Exit("give one mode: audit, ratchet or enforce", ExitUsage)
	}
	resp, err := askDaemon(c, control.Request{Command: "mode.set", Mode: c.Args().First()})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	fields, ok := resp.Data.(map[string]any)
	if !ok {
		return printData(resp.Data)
	}
	printWarnings(fields)
	mode, ok := fields["mode"].(string)
	if !ok {
		return printData(resp.Data)
	}
	fmt.Printf("mode: %s\n", mode)
	return nil
}

// ratchetListAction lists the pinned endpoints.
func ratchetListAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	resp, err := askDaemon(c, control.Request{Command: "ratchet.list"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	entries, ok := resp.Data.([]any)
	if !ok {
		if resp.Data == nil {
			fmt.Println("no endpoints are pinned")
			return nil
		}
		return printData(resp.Data)
	}
	if len(entries) == 0 {
		fmt.Println("no endpoints are pinned")
		return nil
	}
	fmt.Printf("%-40s %-20s %-16s %s\n", "SERVER NAME", "ADDRESS", "KEY EXCHANGE", "LAST SEEN")
	for _, entry := range entries {
		fields, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		fmt.Printf("%-40s %-20s %-16s %s\n",
			text(fields["sni"]), text(fields["dst_ip"]),
			text(fields["key_exchange_group_name"]), text(fields["last_seen"]))
	}
	return nil
}

// ratchetExportAction writes the pinned endpoints out.
func ratchetExportAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	resp, err := askDaemon(c, control.Request{Command: "ratchet.export"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	entries, ok := resp.Data.([]any)
	if !ok {
		if resp.Data == nil {
			fmt.Println("no endpoints are pinned")
			return nil
		}
		return printData(resp.Data)
	}
	if len(entries) == 0 {
		fmt.Println("no endpoints are pinned")
		return nil
	}
	fmt.Printf("%-40s %-20s %-16s %s\n", "SERVER NAME", "ADDRESS", "KEY EXCHANGE", "LAST SEEN")
	for _, entry := range entries {
		fields, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		fmt.Printf("%-40s %-20s %-16s %s\n",
			text(fields["sni"]), text(fields["dst_ip"]),
			text(fields["key_exchange_group_name"]), text(fields["last_seen"]))
	}
	return nil
}

// ratchetForgetAction forgets the pins for one server name or address.
func ratchetForgetAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	if c.NArg() != 1 {
		return cli.Exit("give one server name or address", ExitUsage)
	}
	resp, err := askDaemon(c, control.Request{Command: "ratchet.forget", Host: c.Args().First()})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	fields, _ := resp.Data.(map[string]any)
	fmt.Printf("forgot %v pinned addresses for %s\n", fields["forgotten"], c.Args().First())
	return nil
}

// ratchetClearAction forgets every pinned endpoint.
func ratchetClearAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	resp, err := askDaemon(c, control.Request{Command: "ratchet.clear"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	if resp.Data != nil {
		return printData(resp.Data)
	}
	fmt.Println("the pinned endpoints were forgotten")
	return nil
}

// reportAction shows what the daemon has seen.
func reportAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatSummary, formatJSON)
	if err != nil {
		return err
	}
	if c.Bool("new") {
		return reportNew(c, format)
	}
	if format == formatSummary {
		return reportSummary(c)
	}
	resp, err := askDaemon(c, control.Request{
		Command: "report",
		Since:   c.String("since"),
		GroupBy: c.String("group-by"),
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	groups, ok := resp.Data.([]any)
	if !ok {
		return printData(resp.Data)
	}
	fmt.Printf("%-40s %8s %8s %8s\n", "GROUP", "FLOWS", "BLOCKED", "PQC")
	for _, g := range groups {
		row, ok := g.(map[string]any)
		if !ok {
			continue
		}
		fmt.Printf("%-40s %8v %8v %8v\n", row["key"], row["flows"], row["blocked"], row["pqc"])
	}
	return nil
}

// reportSummary shows the one screen form of the report.
func reportSummary(c *cli.Context) error {
	resp, err := askDaemon(c, control.Request{Command: "report.summary", Since: c.String("since")})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(formatSummary, resp.Error)
	}
	summary, err := decodeSummary(resp.Data)
	if err != nil {
		return printData(resp.Data)
	}
	printSummary(summary)
	return nil
}

// decodeSummary reads the summary the daemon answered with.
func decodeSummary(data any) (daemon.Summary, error) {
	var summary daemon.Summary
	encoded, err := json.Marshal(data)
	if err != nil {
		return summary, err
	}
	if err := json.Unmarshal(encoded, &summary); err != nil {
		return summary, err
	}
	return summary, nil
}

// printSummary writes the summary a person can read.
func printSummary(summary daemon.Summary) {
	fmt.Printf("%-31s %s to %s (%s)\n", "window:",
		summary.Window.Start.UTC().Format("2006-01-02T15:04:05Z"),
		summary.Window.End.UTC().Format("2006-01-02T15:04:05Z"),
		summary.Window.Label)
	switch from := summary.Window.CoveredFrom; {
	case from == nil:
		fmt.Printf("%-31s %s\n", "history:", "none: the daemon was not running in this period")
	case from.Sub(summary.Window.Start) > time.Minute:
		fmt.Printf("%-31s %s\n", "history:", "begins "+from.UTC().Format("2006-01-02T15:04:05Z")+", later than the period asked for")
	}
	for _, gap := range summary.Window.Gaps {
		fmt.Printf("%-31s %s to %s\n", "not running:", gap.From.UTC().Format("2006-01-02T15:04:05Z"), gap.To.UTC().Format("2006-01-02T15:04:05Z"))
	}
	fmt.Printf("%-31s %d\n", "flows seen:", summary.FlowsSeen)
	fmt.Printf("%-31s %d\n", "flows allowed:", summary.FlowsAllowed)
	fmt.Printf("%-31s %d\n", "flows blocked:", summary.FlowsBlocked)
	fmt.Printf("%-31s %d\n", "flows shed:", summary.FlowsShed)
	fmt.Printf("%-31s %d\n", "classical only flows:", summary.ClassicalOnlyFlows)
	fmt.Printf("%-31s %d\n", "pqc offered, answered classical:", summary.OfferedClassicalFlows)
	fmt.Printf("%-31s %d\n", "post-quantum flows:", summary.PQCFlows)
	fmt.Printf("%-31s %d\n", "offers with no answer seen:", summary.UnansweredOffers)
	fmt.Printf("%-31s %d\n", "pinned endpoints:", summary.PinnedEndpoints)
	fmt.Printf("%-31s %d\n", "parse errors:", summary.ParseErrors)
	fmt.Printf("%-31s %d\n", "events dropped:", summary.EventsDropped)
	fmt.Printf("%-31s %d\n", "connections not tracked:", summary.FlowsUntracked)
	fmt.Printf("%-31s %s\n", "policy age:", summary.PolicyAge)

	fmt.Println()
	fmt.Println("top programs by classical flows")
	fmt.Printf("%-24s %-16s %10s %8s\n", "PROGRAM", "UNIT", "CLASSICAL", "FLOWS")
	for _, p := range summary.TopPrograms {
		fmt.Printf("%-24s %-16s %10d %8d\n", p.Process, p.Unit, p.ClassicalFlows, p.Flows)
	}

	fmt.Println()
	fmt.Println("blast radius")
	fmt.Printf("%-24s %-16s %12s %8s\n", "PROGRAM", "UNIT", "DESTINATIONS", "FLOWS")
	for _, b := range summary.BlastRadius {
		fmt.Printf("%-24s %-16s %12d %8d\n", b.Process, b.Unit, b.Destinations, b.Flows)
	}

	fmt.Println()
	printCoverage(summary.Coverage)
}

// printCoverage writes the coverage block.
func printCoverage(block daemon.Coverage) {
	fmt.Println("coverage")
	fmt.Printf("  platform:        %s\n", block.Platform)
	if block.InterceptionComplete {
		fmt.Println("  interception:    complete on this host")
	} else {
		fmt.Printf("  interception:    not complete, %s\n", block.InterceptionReason)
	}
	fmt.Printf("  sees:            %s\n", daemon.HandshakeOnly)
	fmt.Printf("  does not count:  %s\n", daemon.SilentConnections)
	fmt.Printf("  surface:         %s\n", block.Surface)
	fmt.Printf("  does not cover:  %s\n", strings.Join(block.NotCovered, ", "))
	fmt.Printf("  window:          %s to %s\n",
		block.Window.Start.UTC().Format("2006-01-02T15:04:05Z"),
		block.Window.End.UTC().Format("2006-01-02T15:04:05Z"))
}

// cbomExportAction writes the cryptographic bill of materials out.
func cbomExportAction(c *cli.Context) error {
	format, err := readFormat(c, formatCycloneDX, formatJSON, formatTable)
	if err != nil {
		return err
	}
	resp, err := askDaemon(c, control.Request{Command: "cbom.export"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	data, err := json.MarshalIndent(resp.Data, "", "  ")
	if err != nil {
		return err
	}
	if format == formatTable {
		printCBOMTable(resp.Data)
		return nil
	}
	if out := c.String("out"); out != "" {
		return os.WriteFile(out, data, 0o600)
	}
	fmt.Println(string(data))
	return nil
}

// printCBOMTable writes what the bill of materials holds.
func printCBOMTable(data any) {
	fields, ok := data.(map[string]any)
	if !ok {
		_ = printData(data)
		return
	}
	metadata, ok := fields["metadata"].(map[string]any)
	if !ok {
		_ = printData(data)
		return
	}
	fmt.Printf("%-13s %s\n", "produced:", text(metadata["timestamp"]))
	if components, ok := fields["components"].([]any); ok {
		fmt.Printf("%-13s %d\n", "components:", len(components))
	} else {
		fmt.Printf("%-13s %d\n", "components:", 0)
	}
	component, ok := metadata["component"].(map[string]any)
	if !ok {
		return
	}
	properties, ok := component["properties"].([]any)
	if !ok {
		return
	}
	values := map[string]string{}
	for _, property := range properties {
		entry, ok := property.(map[string]any)
		if !ok {
			continue
		}
		values[text(entry["name"])] = text(entry["value"])
	}
	if surface, ok := values["pqc-netgate:surface"]; ok {
		fmt.Printf("%-13s %s\n", "surface:", surface)
	}
	complete, ok := values["pqc-netgate:coverage:interception_complete"]
	if !ok {
		return
	}
	if complete == "true" {
		fmt.Printf("%-13s %s\n", "interception:", "complete on this host")
		return
	}
	reason := values["pqc-netgate:coverage:interception_reason"]
	if reason == "" {
		reason = "the reason was not given"
	}
	fmt.Printf("%-13s %s\n", "interception:", "not complete, "+reason)
}

// probeAction checks whether an endpoint offers post-quantum key exchange.
func probeAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	if c.NArg() != 1 {
		return cli.Exit("give one address, for example example.com:443", ExitUsage)
	}
	res := probe.Probe(c.Args().First(), probe.Options{
		Timeout:            c.Duration("timeout"),
		ExpectPQC:          c.Bool("expect-pqc"),
		InsecureSkipVerify: c.Bool("insecure"),
	})
	if format == formatJSON {
		if err := printAnswer(control.Response{OK: res.Error == "", Error: res.Error, Data: probeAnswer(res)}); err != nil {
			return err
		}
	} else {
		fmt.Printf("endpoint:        %s:%s\n", res.Host, res.Port)
		if res.Address != "" {
			fmt.Printf("address:         %s\n", res.Address)
		}
		fmt.Printf("tls version:     %s\n", res.TLSVersion)
		fmt.Printf("post-quantum:    %v\n", res.PQC)
		if res.Group != "" {
			fmt.Printf("key exchange:    %s\n", res.Group)
		}
		if len(res.Offered) > 0 {
			fmt.Printf("offered groups:  %s\n", strings.Join(res.Offered, ", "))
		}
		fmt.Printf("posture:         %s\n", res.Posture)
		if res.Error != "" {
			fmt.Printf("error:           %s\n", res.Error)
		}
	}
	if !c.Bool("expect-pqc") {
		return nil
	}
	if res.Error != "" {
		if !res.Reachable {
			return cli.Exit(res.Error, ExitUnavailable)
		}
		return cli.Exit(res.Error, ExitNegative)
	}
	if !res.PQC {
		return cli.Exit(probe.ErrNotPQC.Error(), ExitNegative)
	}
	return nil
}

// probeAnswer is the machine form of a probe result.
func probeAnswer(res probe.Result) map[string]any {
	out := map[string]any{
		"endpoint":     net.JoinHostPort(res.Host, res.Port),
		"post_quantum": res.PQC,
		"posture":      res.Posture.String(),
		"reachable":    res.Reachable,
	}
	if res.Address != "" {
		out["address"] = res.Address
	}
	if res.TLSVersion != "" {
		out["tls_version"] = res.TLSVersion
	}
	if res.Group != "" {
		out["key_exchange"] = res.Group
	}
	if len(res.Offered) > 0 {
		out["offered_groups"] = res.Offered
	}
	if res.Error != "" {
		out["error"] = res.Error
	}
	return out
}

// statsAction shows the daemon's counters.
func statsAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	resp, err := askDaemon(c, control.Request{Command: "stats"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return negativeAnswer(format, resp.Error)
	}
	if format == formatJSON {
		return printAnswer(resp)
	}
	fields, ok := resp.Data.(map[string]any)
	if !ok {
		return printData(resp.Data)
	}
	if _, ok := fields["flows_seen"]; !ok {
		return printData(resp.Data)
	}
	for _, name := range []string{
		"flows_seen", "flows_allowed", "flows_blocked", "flows_shed",
		"pqc_flows", "events_written", "events_dropped", "parse_errors",
		"policy_reloads",
	} {
		value, ok := fields[name]
		if !ok {
			continue
		}
		fmt.Printf("%-16s %v\n", name, value)
	}
	return nil
}

// platformName is the operating system and architecture the binary was built
// for.
func platformName() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// goVersion is the Go runtime the binary carries.
func goVersion() string {
	return runtime.Version()
}

// The states doctor reports the daemon in.
const (
	daemonRunning       = "running"
	daemonNotRunning    = "not running"
	daemonNotResponding = "not responding"
	daemonNoAccess      = "unknown, this account cannot open the socket"
)

// daemonState asks the daemon whether it is there. The socket file says
// nothing by itself: a daemon that is killed leaves it behind, and one that
// hangs keeps it open.
func daemonState(socket string, patience time.Duration) string {
	answered := make(chan error, 1)
	go func() {
		_, err := control.Call(socket, control.Request{Command: "stats"})
		answered <- err
	}()
	select {
	case err := <-answered:
		switch {
		case err == nil:
			return daemonRunning
		case errors.Is(err, fs.ErrPermission):
			return daemonNoAccess
		default:
			return daemonNotRunning
		}
	case <-time.After(patience):
		return daemonNotResponding
	}
}

// daemonDetailsWithin is daemonDetails for as long as patience lasts. A daemon
// can answer one request and hang on the next, and the details are not worth
// waiting for.
func daemonDetailsWithin(c *cli.Context, patience time.Duration) []string {
	answered := make(chan []string, 1)
	go func() { answered <- daemonDetails(c) }()
	select {
	case details := <-answered:
		return details
	case <-time.After(patience):
		return nil
	}
}

// doctorAction checks that this host can run the daemon.
func doctorAction(c *cli.Context) error {
	format, err := readFormat(c, formatTable, formatJSON)
	if err != nil {
		return err
	}
	socket := c.String("control-socket")
	const patience = 2 * time.Second
	state := daemonState(socket, patience)
	running := state == daemonRunning
	details := describePlatform()
	if running {
		details = append(details, daemonDetailsWithin(c, patience)...)
	}
	if format == formatJSON {
		return printAnswer(control.Response{OK: true, Data: map[string]any{
			"platform":       platformName(),
			"go_version":     goVersion(),
			"control_socket": socket,
			"daemon_running": running,
			"daemon":         state,
			"details":        details,
			"exit_codes":     exitCodeAnswer(),
		}})
	}
	fmt.Printf("platform:        %s\n", platformName())
	fmt.Printf("go version:      %s\n", goVersion())
	fmt.Printf("daemon socket:   %s\n", socket)
	fmt.Printf("daemon:          %s\n", state)
	for _, line := range details {
		fmt.Printf("%-17s%s\n", "", line)
	}
	fmt.Println()
	fmt.Print(exitCodeHelp())
	return nil
}
