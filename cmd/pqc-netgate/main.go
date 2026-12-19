// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Command pqc-netgate is the host firewall, the control plane and the
// developer probe for post-quantum cryptography.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/daemon"
	"github.com/gardinerd/pqc-netgate/internal/engine"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/urfave/cli/v2"
)

// observeOnly says the operator asked the Windows interceptor to read the
// handshakes and never hold one.
var observeOnly bool //nolint:unused // read by the Windows build

func main() {
	if err := runApp(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "pqc-netgate:", err)
		os.Exit(exitCodeOf(err))
	}
}

// runApp builds the command tree and executes it.
func runApp(args []string) error {
	app := newApp()
	return app.Run(reorderArgs(app, args))
}

// reorderArgs puts the flags of a command in front of its positional
// arguments.
//
// The flag package stops parsing at the first argument that is not a flag,
// so "probe host:443 --expect-pqc" would lose the flag. People write it that
// way, so the arguments are put in the order the parser expects. The command
// names stay where they are, because a flag belongs to the command it is
// written after.
func reorderArgs(app *cli.App, args []string) []string {
	if len(args) == 0 {
		return args
	}
	path, tail := splitCommandPath(app, args[1:])
	out := append([]string{args[0]}, path...)
	return append(out, reorderFlags(app, path, tail)...)
}

// splitCommandPath walks the command names at the front of the arguments and
// returns them with the rest.
func splitCommandPath(app *cli.App, args []string) (path, rest []string) {
	commands := app.Commands
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			break
		}
		matched := false
		for _, c := range commands {
			if c.Name != arg {
				continue
			}
			path = append(path, arg)
			commands = c.Subcommands
			matched = true
			break
		}
		if !matched {
			break
		}
	}
	return path, args[len(path):]
}

// reorderFlags moves the flags in front of the positional arguments.
func reorderFlags(app *cli.App, path, args []string) []string {
	takesValue := map[string]bool{}
	known := map[string]bool{}
	remember := func(f cli.Flag) {
		value := true
		if d, ok := f.(cli.DocGenerationFlag); ok {
			value = d.TakesValue()
		}
		for _, name := range f.Names() {
			known[name] = true
			takesValue[name] = value
		}
	}
	for _, f := range app.Flags {
		remember(f)
	}
	commands := app.Commands
	for _, name := range path {
		for _, c := range commands {
			if c.Name == name {
				for _, f := range c.Flags {
					remember(f)
				}
				commands = c.Subcommands
				break
			}
		}
	}

	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if len(arg) > 1 && strings.HasPrefix(arg, "-") {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if known[name] && takesValue[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}

// versionCommand prints the version of the product.
func versionCommand() *cli.Command {
	return &cli.Command{
		Name:  "version",
		Usage: "print the version",
		Action: func(c *cli.Context) error {
			fmt.Printf("pqc-netgate version %s\n", daemon.Version)
			return nil
		},
	}
}

// defaultStateDir is where the ratchet store and the event log live on this
// platform.
func defaultStateDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("PROGRAMDATA"), "pqc-netgate", "state")
	}
	return "/var/lib/pqc-netgate"
}

// defaultConfigPath is where the policy file lives on this platform.
func defaultConfigPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("PROGRAMDATA"), "pqc-netgate", "policy.toml")
	}
	return "/etc/pqc-netgate/policy.toml"
}

// newApp builds the command tree.
func newApp() *cli.App {
	return withOutputRules(&cli.App{
		Name:    "pqc-netgate",
		Usage:   "post-quantum cryptography firewall, downgrade enforcer and CBOM sensor",
		Version: daemon.Version,
		Commands: []*cli.Command{
			daemonCommand(),
			serviceCommand(),
			policyCommand(),
			modeCommand(),
			ratchetCommand(),
			reportCommand(),
			eventsCommand(),
			whyCommand(),
			simulateCommand(),
			dashboardCommand(),
			parserWorkerCommand(),
			{
				Name:   daemon.WebhookCommand,
				Hidden: true,
				Action: func(*cli.Context) error { return daemon.RunWebhookSender(os.Stdin, os.Stderr) },
			},
			cbomCommand(),
			probeCommand(),
			statsCommand(),
			versionCommand(),
			rulesCommand(),
			doctorCommand(),
			releaseCommand(),
			watchdogCommand(),
		},
	})
}

func daemonCommand() *cli.Command {
	return &cli.Command{
		Name:  "daemon",
		Usage: "run the daemon in the foreground",
		Subcommands: []*cli.Command{
			{
				Name:  "run",
				Usage: "run the daemon",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "config", Value: defaultConfigPath(), Usage: "the policy file"},
					&cli.StringFlag{Name: "state-dir", Value: defaultStateDir(), Usage: "where the ratchet store and the event log live"},
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath(), Usage: "the control socket"},
					&cli.StringFlag{Name: "mode", Value: "", Usage: "override the mode in the policy file"},
					&cli.StringFlag{Name: "interceptor", Value: "auto", Usage: "the packet interceptor: auto, linux, windows, darwin or none"},
					&cli.BoolFlag{Name: "experimental-parser-sandbox", Usage: "on Linux, parse TLS, QUIC, SSH and STARTTLS traffic in a separate process without privileges"},
					&cli.BoolFlag{Name: "observe-only", Usage: "deprecated, use mode = \"monitor\": on Windows, read the handshakes and never hold or refuse one"},
					&cli.IntFlag{Name: "workers", Value: 4, Usage: "how many workers read the packet queue"},
					&cli.IntFlag{Name: "queue", Value: 4096, Usage: "how many packets may wait for a worker"},
					&cli.StringFlag{Name: "rules", Value: defaultRulesDir(), Usage: "the directory the rule set lives in"},
					&cli.StringFlag{Name: "rules-lock", Value: defaultRulesLock(), Usage: "the committed fingerprint of the rule set"},
					&cli.StringFlag{Name: "rules-overlay", Value: "", Usage: "the operator's own rule file"},
					&cli.StringFlag{Name: "rules-exclusions", Value: "", Usage: "the rules that are turned off"},
					&cli.BoolFlag{Name: "require-signed-rules", Usage: "refuse to start unless the operator's rule file and exclusions file carry a trusted signature"},
					&cli.IntFlag{Name: "max-tracked-connections", Value: engine.DefaultMaxTracked, Usage: "how many connections are tracked at once"},
					&cli.StringFlag{Name: "rules-trusted-keys", Value: defaultTrustedKeysPath(), Usage: "the keys whose signatures on a rule file are accepted"},
				},
				Action: runDaemon,
			},
		},
	}
}

func runDaemon(c *cli.Context) error {
	mode := policy.Action("")
	if c.String("mode") != "" {
		parsed, err := policy.ParseAction(c.String("mode"))
		if err != nil {
			return err
		}
		mode = parsed
	}

	// The rule set is loaded before the daemon starts, so that a rule file
	// that does not compile stops the daemon rather than the first flow.
	ruleSet, rulesStatus, err := loadDaemonRules(c)
	if err != nil {
		return err
	}

	opts := daemon.Options{
		ConfigPath:    c.String("config"),
		StateDir:      c.String("state-dir"),
		ControlPath:   c.String("control-socket"),
		Mode:          mode,
		QueueCapacity: c.Int("queue"),
		Workers:       c.Int("workers"),
		Rules:         ruleSet,
		RulesStatus:   rulesStatus,
		MaxTracked:    c.Int("max-tracked-connections"),
	}
	observeOnly = c.Bool("observe-only")
	if c.Bool("experimental-parser-sandbox") {
		parser, stop, err := startParserSandbox()
		if err != nil {
			return err
		}
		defer stop()
		opts.Parser = parser
	}
	opts.Interceptor = buildInterceptor(c.String("interceptor"))
	opts.AfterAttach = giveUpUnusedPrivileges

	d, err := daemon.New(opts)
	if err != nil {
		return err
	}

	// The daemon runs in the foreground, and stops when it is asked to. On
	// Windows that request comes from the service control manager when the
	// daemon runs as a service, and from a signal when it runs in a
	// terminal.
	return runAsService(d.Run)
}

func policyCommand() *cli.Command {
	return &cli.Command{
		Name:  "policy",
		Usage: "check, reload or repair the policy",
		Subcommands: []*cli.Command{
			{
				Name:  "check",
				Usage: "check that a policy file is valid",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "config", Value: defaultConfigPath()},
					formatFlag(formatTable, "the form of the answer: table or json"),
				},
				Action: policyCheckAction,
			},
			{
				Name:  "reload",
				Usage: "ask the running daemon to reload its policy",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					&cli.StringFlag{Name: "config", Value: ""},
					formatFlag(formatTable, "the form of the answer: table or json"),
				},
				Action: policyReloadAction,
			},
			{
				Name:  "migrate",
				Usage: "repair the read group of a policy that an earlier Windows package installed",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "config", Value: defaultConfigPath()},
				},
				Action: policyMigrateAction,
			},
			{
				Name:  "readers",
				Usage: "set who may use the read-only socket: a group, a security identifier, or none",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "config", Value: defaultConfigPath()},
					&cli.StringFlag{Name: "group", Usage: "a group name, a security identifier, or none"},
					&cli.StringFlag{Name: "only-if", Usage: "change the group only while the policy names this one"},
				},
				Action: policyReadersAction,
			},
		},
	}
}

func modeCommand() *cli.Command {
	return &cli.Command{
		Name:  "mode",
		Usage: "read or set the global mode",
		Subcommands: []*cli.Command{
			{
				Name:  "get",
				Usage: "show the global mode",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					formatFlag(formatTable, "the form of the answer: table or json"),
				},
				Action: modeGetAction,
			},
			{
				Name:      "set",
				Usage:     "set the global mode",
				ArgsUsage: "<audit|ratchet|enforce>",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					formatFlag(formatTable, "the form of the answer: table or json"),
				},
				Action: modeSetAction,
			},
		},
	}
}

func ratchetCommand() *cli.Command {
	return &cli.Command{
		Name:  "ratchet",
		Usage: "the endpoints that have negotiated a post-quantum key exchange",
		Subcommands: []*cli.Command{
			{
				Name:  "list",
				Usage: "list the pinned endpoints",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					formatFlag(formatTable, "the form of the answer: table or json"),
				},
				Action: ratchetListAction,
			},
			{
				Name:  "export",
				Usage: "export the pinned endpoints",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					formatFlag(formatTable, "the form of the answer: table or json"),
					&cli.StringFlag{Name: "out", Value: "", Usage: "write the export to this file"},
				},
				Action: ratchetExportAction,
			},
			{
				Name:      "forget",
				Usage:     "forget the pins for one server name or address",
				ArgsUsage: "<name|address>",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					formatFlag(formatTable, "the form of the answer: table or json"),
				},
				Action: ratchetForgetAction,
			},
			{
				Name:  "clear",
				Usage: "forget every pinned endpoint",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					formatFlag(formatTable, "the form of the answer: table or json"),
				},
				Action: ratchetClearAction,
			},
		},
	}
}

func reportCommand() *cli.Command {
	return &cli.Command{
		Name:  "report",
		Usage: "what the daemon has seen",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
			&cli.StringFlag{Name: "since", Value: "24h"},
			&cli.StringFlag{Name: "group-by", Value: "process"},
			&cli.BoolFlag{Name: "new", Usage: "list the destinations each program connected to for the first time"},
			formatFlag(formatTable, "the form of the answer: table, summary or json"),
		},
		Action: reportAction,
	}
}

func cbomCommand() *cli.Command {
	return &cli.Command{
		Name:  "cbom",
		Usage: "the cryptographic bill of materials",
		Subcommands: []*cli.Command{
			{
				Name:  "export",
				Usage: "export the cryptographic bill of materials",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
					formatFlag(formatCycloneDX, "the form of the answer: cyclonedx-json, json or table"),
					&cli.StringFlag{Name: "out", Value: ""},
				},
				Action: cbomExportAction,
			},
		},
	}
}

func probeCommand() *cli.Command {
	return &cli.Command{
		Name:      "probe",
		Usage:     "check whether an endpoint offers post-quantum key exchange",
		ArgsUsage: "<host:port>",
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "expect-pqc", Usage: "fail unless the endpoint negotiates a post-quantum key exchange"},
			&cli.DurationFlag{Name: "timeout", Value: 5 * time.Second},
			&cli.BoolFlag{Name: "insecure", Usage: "do not verify the server's certificate"},
			formatFlag(formatTable, "the form of the answer: table or json"),
		},
		Action: probeAction,
	}
}

func statsCommand() *cli.Command {
	return &cli.Command{
		Name:  "stats",
		Usage: "the daemon's counters",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
			formatFlag(formatTable, "the form of the answer: table or json"),
		},
		Action: statsAction,
	}
}

func doctorCommand() *cli.Command {
	return &cli.Command{
		Name:  "doctor",
		Usage: "check that this host can run the daemon",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
			formatFlag(formatTable, "the form of the answer: table or json"),
		},
		Action: doctorAction,
	}
}
