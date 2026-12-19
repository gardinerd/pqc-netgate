// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package main

import (
	"os"

	"github.com/gardinerd/pqc-netgate/internal/engine"
	lin "github.com/gardinerd/pqc-netgate/internal/interceptor/linux"
	"github.com/gardinerd/pqc-netgate/internal/sandbox"
	"github.com/urfave/cli/v2"
)

// parserOptions gives the interceptors the parsers to use. It is empty unless
// the parser sandbox is on.
var parserOptions lin.Options

func startParserSandbox() (engine.Parser, func(), error) {
	p, err := sandbox.Start(nil)
	if err != nil {
		return nil, nil, err
	}
	parserOptions.Protocols, parserOptions.QUIC = p, p
	return p, p.Close, nil
}

func parserWorkerCommand() *cli.Command {
	return &cli.Command{
		Name:   sandbox.Command,
		Hidden: true,
		Action: func(*cli.Context) error { return sandbox.Serve(os.Stdin, os.Stdout) },
	}
}
