// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/gardinerd/pqc-netgate/internal/daemon"
	"github.com/gardinerd/pqc-netgate/internal/mcp"
	"github.com/urfave/cli/v2"
)

// mcpCommandName is the name of the subcommand that runs the server.
const mcpCommandName = "mcp"

// init routes the "mcp" subcommand to the server. The rest of the command
// line is left alone, and a binary built without the "mcp" build tag carries
// no such subcommand at all.
func init() {
	if len(os.Args) < 2 || os.Args[1] != mcpCommandName {
		return
	}
	app := &cli.App{
		Name:  "pqc-netgate",
		Usage: "post-quantum cryptography firewall, downgrade enforcer and CBOM sensor",
		Commands: []*cli.Command{
			{
				Name:  mcpCommandName,
				Usage: "run the Model Context Protocol server",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "http", Usage: "serve the protocol over HTTP on this port or address"},
					&cli.StringFlag{Name: "https", Usage: "serve the protocol over HTTPS on this port or address"},
					&cli.StringFlag{Name: "tls-cert", Usage: "the certificate the HTTPS transport serves"},
					&cli.StringFlag{Name: "tls-key", Usage: "the key the HTTPS transport serves"},
					&cli.BoolFlag{Name: "list-tools", Usage: "print the tool table"},
					&cli.BoolFlag{Name: "version", Usage: "print the release banner"},
					&cli.BoolFlag{Name: "write-schema-lock", Usage: "write the lock file of the tool table"},
					&cli.BoolFlag{Name: "write-safety-annotations-lock", Usage: "write the lock file of the safety annotations"},
					&cli.BoolFlag{Name: "write-manifest", Usage: "write the distribution manifest"},
					&cli.BoolFlag{Name: "verify-manifest", Usage: "check the distribution manifest against this server"},
				},
				Action: runMCP,
			},
		},
	}
	if err := app.Run(append([]string{"pqc-netgate", mcpCommandName}, os.Args[2:]...)); err != nil {
		fmt.Fprintln(os.Stderr, "pqc-netgate:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// runMCP does what the flags of the subcommand ask for.
func runMCP(c *cli.Context) error {
	if c.Bool("version") {
		fmt.Printf("pqc-netgate %s, Model Context Protocol server %s\n", daemon.Version, mcp.ServerVersion)
		return nil
	}

	server := mcp.NewServer(mcp.LoadConfig())
	tools := server.Tools()
	surface := server.Surface()

	if c.Bool("list-tools") {
		printToolTable(tools)
		return nil
	}
	if c.Bool("write-schema-lock") {
		return mcp.WriteSchemaLock(filepath.Join(".", mcp.SchemaLockFile), surface)
	}
	if c.Bool("write-safety-annotations-lock") {
		return mcp.WriteSafetyAnnotationsLock(filepath.Join(".", mcp.SafetyAnnotationsLockFile), tools)
	}
	if c.Bool("write-manifest") {
		return mcp.WriteManifest(filepath.Join(".", mcp.ManifestFile), surface)
	}
	if c.Bool("verify-manifest") {
		return mcp.VerifyManifestFile(filepath.Join(".", mcp.ManifestFile), surface)
	}

	if err := mcp.VerifyLocks(mcp.FindLockDirectory(), surface, server.Config()); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if address := c.String("https"); address != "" {
		return serveMCPOverHTTPS(ctx, server, address, c.String("tls-cert"), c.String("tls-key"))
	}
	if address := c.String("http"); address != "" {
		return serveMCPOverHTTP(ctx, server, address)
	}
	return mcp.ServeStdio(ctx, server, os.Stdin, os.Stdout)
}

// printToolTable prints the tool table for a human. The name of each tool
// comes first, so that the table can be read by a script as well.
func printToolTable(tools []*mcp.Tool) {
	for _, tool := range tools {
		note := ""
		if tool.Annotations.DestructiveHint {
			note = " [changes state]"
		}
		fmt.Printf("%-24s %s%s\n", tool.Name, tool.Description, note)
	}
}

// serveMCPOverHTTP serves the protocol over plain HTTP.
func serveMCPOverHTTP(ctx context.Context, server *mcp.Server, address string) error {
	cfg := server.Config()
	if cfg.TokenPolicyFile == "" {
		return fmt.Errorf("the HTTP transport needs PQC_MCP_TOKEN_POLICY_FILE: it names the clients that may call the server")
	}
	policy, err := mcp.LoadTokenPolicy(cfg.TokenPolicyFile, server.Tools())
	if err != nil {
		return err
	}
	return mcp.ServeHTTP(ctx, server, mcp.HTTPOptions{
		Addr:                      listenAddress(address),
		Policy:                    policy,
		PolicyPath:                cfg.TokenPolicyFile,
		AllowedOrigins:            cfg.AllowedOrigins,
		AllowPlaintextNonLoopback: cfg.AllowPlaintextNonLoopback,
	})
}

// serveMCPOverHTTPS serves the protocol over TLS.
func serveMCPOverHTTPS(ctx context.Context, server *mcp.Server, address, certificate, key string) error {
	if certificate == "" || key == "" {
		return fmt.Errorf("the HTTPS transport needs a certificate and a key")
	}
	cfg := server.Config()
	if cfg.TokenPolicyFile == "" {
		return fmt.Errorf("the HTTP transport needs PQC_MCP_TOKEN_POLICY_FILE: it names the clients that may call the server")
	}
	policy, err := mcp.LoadTokenPolicy(cfg.TokenPolicyFile, server.Tools())
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(certificate, key)
	if err != nil {
		return err
	}
	return mcp.ServeHTTP(ctx, server, mcp.HTTPOptions{
		Addr:           listenAddress(address),
		TLSConfig:      &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		Policy:         policy,
		PolicyPath:     cfg.TokenPolicyFile,
		AllowedOrigins: cfg.AllowedOrigins,
	})
}

// listenAddress turns a port or an address into an address to listen on. The
// loopback address is the default, so that the server is not exposed to the
// network by accident.
func listenAddress(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "127.0.0.1:8765"
	}
	if strings.Contains(value, ":") {
		return value
	}
	return "127.0.0.1:" + value
}
