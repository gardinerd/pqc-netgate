// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux

package main

import (
	"errors"

	"github.com/gardinerd/pqc-netgate/internal/engine"
	"github.com/urfave/cli/v2"
)

func startParserSandbox() (engine.Parser, func(), error) {
	return nil, nil, errors.New("the parser sandbox is only available on Linux")
}

func parserWorkerCommand() *cli.Command {
	return &cli.Command{
		Name:   "parser-worker",
		Hidden: true,
		Action: func(*cli.Context) error {
			return errors.New("the parser sandbox is only available on Linux")
		},
	}
}
