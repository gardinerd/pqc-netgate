// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"bufio"
	"context"
	"io"
	"strings"
	"sync"
)

// ServeStdio runs the server over the standard input and the standard
// output: one JSON object per line in, one JSON object per line out. Nothing
// but the wire is written to the standard output; the log goes to the
// standard error.
func ServeStdio(ctx context.Context, s *Server, in io.Reader, out io.Writer) error {
	reader := bufio.NewReader(in)
	writer := bufio.NewWriter(out)
	defer func() { _ = writer.Flush() }()

	// The standard transport carries the operator's own client, which the
	// server's read-only switch alone decides for.
	client := &Client{Name: "stdio", Digest: digestOf("stdio"), Unrestricted: true}

	// A request is handled while the next one is read. A slow call does not
	// hold up the calls behind it, and every answer carries the identifier
	// of the request it belongs to.
	var writeMu sync.Mutex
	var writeErr error
	write := func(raw []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if writeErr != nil {
			return writeErr
		}
		if _, err := writer.Write(raw); err != nil {
			writeErr = err
			return err
		}
		if err := writer.WriteByte('\n'); err != nil {
			writeErr = err
			return err
		}
		if err := writer.Flush(); err != nil {
			writeErr = err
			return err
		}
		return nil
	}

	var running sync.WaitGroup
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				running.Add(1)
				go func(request string) {
					defer running.Done()
					if raw := s.Handle(ctx, []byte(request), client); raw != nil {
						_ = write(raw)
					}
				}(trimmed)
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		select {
		case <-ctx.Done():
			running.Wait()
			return ctx.Err()
		default:
		}
	}

	// The requests that were still running are answered before the
	// transport reports what happened.
	running.Wait()
	writeMu.Lock()
	failed := writeErr
	writeMu.Unlock()
	if failed != nil {
		return failed
	}
	return nil
}
