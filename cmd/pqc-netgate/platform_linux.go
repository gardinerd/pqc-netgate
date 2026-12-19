// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	lin "github.com/gardinerd/pqc-netgate/internal/interceptor/linux"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
)

// buildInterceptor returns the interceptor the daemon should use.
func buildInterceptor(name string) interceptor.Interceptor {
	switch name {
	case "none":
		return synthetic.New()
	case "linux":
		return linuxInterceptor()
	default:
		if os.Geteuid() == 0 {
			return linuxInterceptor()
		}
		// The daemon intercepts nothing without root, and the operator has
		// to be told rather than left to find an empty report.
		fmt.Fprintln(os.Stderr, "pqc-netgate: not root, so the daemon runs without interception")
		return synthetic.New()
	}
}

// describePlatform explains what this host can do.
func describePlatform() []string {
	return describeLinux(os.Geteuid(), "/sys/module/nfnetlink_queue")
}

func describeLinux(euid int, module string) []string {
	var lines []string
	if euid == 0 {
		lines = append(lines, "privileges:     root, the nftables interceptor is available")
	} else {
		lines = append(lines, "privileges:     not root, the nftables interceptor needs root")
	}
	if _, err := os.Stat(module); err == nil {
		lines = append(lines, "netfilter queue: loaded")
	} else {
		lines = append(lines, "netfilter queue: not loaded, the kernel module nfnetlink_queue is needed")
	}
	lines = append(lines, fmt.Sprintf("interceptor:    %s", "nftables and a netfilter queue"))
	return append(lines, describeContainers(netClassDir)...)
}

// netClassDir is where the kernel lists the network interfaces.
var netClassDir = "/sys/class/net"

// describeContainers says whether there are bridged containers on the host.
// Their traffic is forwarded by the host and never passes its output hook, so
// the daemon does not see it, and a report would otherwise look complete.
func describeContainers(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var bridges []string
	attached := 0
	for _, entry := range entries {
		ports, err := os.ReadDir(filepath.Join(dir, entry.Name(), "brif"))
		if err != nil {
			continue
		}
		n := 0
		for _, port := range ports {
			if strings.HasPrefix(port.Name(), "veth") {
				n++
			}
		}
		if n > 0 {
			attached += n
			bridges = append(bridges, entry.Name())
		}
	}
	if attached == 0 {
		return nil
	}
	return []string{
		fmt.Sprintf("containers:     NOT COVERED: %d bridged container interface(s) on %s", attached, strings.Join(bridges, ", ")),
		"                connections made inside those containers are not inspected or counted",
	}
}

func linuxInterceptor() interceptor.Interceptor {
	return interceptor.NewSwitchable(func(monitor bool) interceptor.Interceptor {
		if monitor {
			return lin.NewMonitorWith(parserOptions)
		}
		return lin.New(parserOptions)
	})
}

// releaseRulesHere removes the table of a daemon that was killed.
func releaseRulesHere() (string, error) {
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("removing the firewall rules needs root")
	}
	return "the firewall table pqc_netgate was removed", lin.Release()
}
