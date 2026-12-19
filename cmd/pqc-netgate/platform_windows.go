// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	win "github.com/gardinerd/pqc-netgate/internal/interceptor/windows"
)

// buildInterceptor returns the interceptor the daemon should use.
//
// The Windows interceptor reads the host's handshakes with WinDivert. It
// needs the rights to install a service, so the daemon only uses it when it
// has them, and says so when it does not.
func buildInterceptor(name string) interceptor.Interceptor {
	switch name {
	case "none":
		return synthetic.New()
	case "windows":
		return interceptor.NewSwitchable(func(monitor bool) interceptor.Interceptor {
			return win.New(win.Options{ObserveOnly: observeOnly || monitor, StartWatchdog: startWatchdog})
		})
	default:
		if elevated() {
			return interceptor.NewSwitchable(func(monitor bool) interceptor.Interceptor {
				return win.New(win.Options{ObserveOnly: observeOnly || monitor, StartWatchdog: startWatchdog})
			})
		}
		// The daemon reads nothing without the rights to open the driver,
		// and the operator has to be told rather than left to find an empty
		// report.
		fmt.Fprintln(os.Stderr, "pqc-netgate: not an administrator, so the daemon runs without interception")
		return synthetic.New()
	}
}

// describePlatform explains what this host can do.
func describePlatform() []string {
	lines := []string{
		"interceptor:    WinDivert, which holds the opening segment of each hello until the policy has decided",
	}
	if elevated() {
		lines = append(lines, "privileges:     administrator, the WinDivert interceptor is available")
	} else {
		lines = append(lines, "privileges:     not an administrator, the WinDivert interceptor is not available")
	}
	return lines
}

// elevated reports whether the process has the rights an administrator has.
//
// The rights are read from the process token rather than guessed from the
// account name, because the same account may be an administrator on one
// host and not on another.
func elevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// releaseRulesHere removes the filters of a daemon that was killed.
func releaseRulesHere() (string, error) {
	if !elevated() {
		return "", fmt.Errorf("removing the filters needs an elevated prompt")
	}
	return "the filters of the zones that fail closed were removed", win.Release()
}
