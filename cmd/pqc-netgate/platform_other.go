// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux && !windows && !darwin

package main

import (
	"fmt"
	"runtime"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
)

// buildInterceptor returns the interceptor the daemon should use.
//
// The packet interception on this platform is not implemented yet, so the
// daemon runs with the in-memory interceptor and reports what it can.
func buildInterceptor(name string) interceptor.Interceptor {
	return synthetic.New()
}

// describePlatform explains what this host can do.
func describePlatform() []string {
	return []string{
		fmt.Sprintf("interceptor:    not implemented on %s yet, the daemon runs without interception", runtime.GOOS),
	}
}

// releaseRulesHere has nothing to remove on a platform the daemon cannot
// intercept on.
func releaseRulesHere() (string, error) {
	return "there is nothing to remove on this platform", nil
}
