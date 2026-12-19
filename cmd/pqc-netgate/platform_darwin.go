// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build darwin

package main

import (
	"fmt"
	"os"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/darwin"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
)

// buildInterceptor returns the interceptor the daemon should use.
//
// The macOS interceptor reads copies of the host's handshakes from the packet
// capture devices. It can report and record them and cannot refuse one. It
// needs permission to read /dev/bpf, so the daemon only uses it when it has
// that, and says so when it does not.
func buildInterceptor(name string) interceptor.Interceptor {
	if name == "none" {
		return synthetic.New()
	}
	if err := darwin.Available(); err != nil {
		if name == "darwin" {
			// The operator asked for it by name, so the daemon fails at
			// attach with the reason, instead of running blind.
			return darwin.New()
		}
		fmt.Fprintf(os.Stderr, "pqc-netgate: %v, so the daemon runs without interception\n", err)
		return synthetic.New()
	}
	return darwin.New()
}

// describePlatform explains what this host can do.
func describePlatform() []string {
	var lines []string
	if os.Geteuid() == 0 {
		lines = append(lines, "privileges:     root, packet capture is available")
	} else {
		lines = append(lines, "privileges:     not root, packet capture needs root or the access_bpf group")
	}
	lines = append(lines,
		"interceptor:    packet capture through /dev/bpf, which reads and reports the handshakes and cannot refuse one",
	)
	if err := darwin.Available(); err != nil {
		lines = append(lines, "capture:        not available, "+err.Error())
	} else {
		lines = append(lines, "capture:        available")
	}
	return lines
}

// releaseRulesHere has nothing to remove: the daemon on macOS only reads.
func releaseRulesHere() (string, error) {
	return "there is nothing to remove on this platform", nil
}
