// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"os"
	"os/exec"
	"strconv"

	"github.com/urfave/cli/v2"

	win "github.com/gardinerd/pqc-netgate/internal/interceptor/windows"
)

// watchdogCommand is what the Windows daemon runs beside itself. It is not
// for people to run.
func watchdogCommand() *cli.Command {
	return &cli.Command{
		Name:   "watchdog",
		Usage:  "stop the daemon if it hangs",
		Hidden: true,
		Flags: []cli.Flag{
			&cli.IntFlag{Name: "pid", Required: true, Usage: "the daemon's process id"},
		},
		Action: func(c *cli.Context) error {
			return win.RunWatchdog(c.Int("pid"), os.Stdin)
		},
	}
}

// startWatchdog starts this program again as the watchdog of this process,
// and returns the pipe the heartbeat is written to.
func startWatchdog() (io.WriteCloser, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "watchdog", "--pid", strconv.Itoa(os.Getpid())) // #nosec G204 -- the program is this daemon, run with a fixed argument
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		pipe.Close()
		return nil, err
	}
	go func() { _ = cmd.Wait() }()
	return pipe, nil
}
