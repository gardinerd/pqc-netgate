// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/urfave/cli/v2"
)

// releaseRules removes the firewall rules a daemon leaves behind. A test puts
// its own here.
var releaseRules = releaseRulesHere

func releaseCommand() *cli.Command {
	return &cli.Command{
		Name:  "release",
		Usage: "remove the firewall rules that a stopped daemon leaves behind",
		Description: "A zone that sets on_failure to block stays closed while no daemon runs, whether the daemon was\n" +
			"stopped, killed or crashed: the rules that close it are left in place. This command opens those addresses\n" +
			"without starting a daemon. It refuses while a daemon is running, because the daemon would lose its rules.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "control-socket", Value: control.DefaultPath()},
			&cli.BoolFlag{Name: "force", Usage: "remove the rules even though a daemon answers"},
		},
		Action: func(c *cli.Context) error {
			if state := daemonState(c.String("control-socket"), 3*time.Second); state != daemonNotRunning && !c.Bool("force") {
				return fmt.Errorf("the daemon is %s: stop it first, for example with `pqc-netgate service stop`, or pass --force", state)
			}
			message, err := releaseRules()
			if err != nil {
				return err
			}
			fmt.Println(message)
			return nil
		},
	}
}
