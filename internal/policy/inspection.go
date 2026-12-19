// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultPorts are the ports inspected for TLS and QUIC when the policy does
// not name any.
func DefaultPorts() []uint16 { return []uint16{443, 8443} }

// defaultProtocolPorts are the ports of each protocol, used when the policy
// turns a protocol on without naming ports.
var defaultProtocolPorts = map[string][]int{
	"ssh":      {22},
	"smtp":     {25, 587},
	"imap":     {143},
	"postgres": {5432},
}

// maxPorts keeps the firewall rules and the driver filters to a sane size.
const maxPorts = 64

func compilePorts(what string, in []int) ([]uint16, error) {
	out := make([]uint16, 0, len(in))
	for _, port := range in {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("%s: %d is not a port number", what, port)
		}
		out = append(out, uint16(port))
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func (c *Compiled) compileInspection(file File) error {
	var err error
	if c.Logging, err = compileLogging(file.Logging); err != nil {
		return err
	}
	c.ReadGroup = file.Dashboard.ReadGroup
	if c.Alerts, err = compileAlerts(file.Alerts); err != nil {
		return err
	}
	switch {
	case file.Ports == nil:
		c.Ports = DefaultPorts()
	case len(file.Ports) == 0:
		return fmt.Errorf("ports: give at least one port, or leave the line out for 443 and 8443")
	default:
		if c.Ports, err = compilePorts("ports", file.Ports); err != nil {
			return err
		}
	}
	c.Learning = 7 * 24 * time.Hour
	if file.Learning != "" {
		if days, ok := strings.CutSuffix(file.Learning, "d"); ok {
			n, convErr := strconv.Atoi(days)
			if convErr != nil || n < 0 || n > 3650 {
				return fmt.Errorf("first_seen_learning: %q is not a period such as 7d or 12h", file.Learning)
			}
			c.Learning = time.Duration(n) * 24 * time.Hour
		} else if c.Learning, err = time.ParseDuration(file.Learning); err != nil || c.Learning < 0 {
			return fmt.Errorf("first_seen_learning: %q is not a period such as 7d or 12h", file.Learning)
		}
	}
	switch file.PinScope {
	case "", "name":
	case "address":
		c.PinByAddress = true
	default:
		return fmt.Errorf("pin_scope: unknown scope %q: expected name or address", file.PinScope)
	}
	names := make([]string, 0, len(file.Protocols))
	for name := range file.Protocols {
		names = append(names, name)
	}
	sort.Strings(names)
	owner := map[uint16]string{}
	for _, port := range c.Ports {
		owner[port] = "tls"
	}
	total := len(c.Ports)
	for _, name := range names {
		defaults, known := defaultProtocolPorts[name]
		if !known {
			return fmt.Errorf("protocols.%s: unknown protocol: expected imap, postgres, smtp or ssh", name)
		}
		cfg := file.Protocols[name]
		list := cfg.Ports
		if len(list) == 0 {
			list = defaults
		}
		ports, err := compilePorts("protocols."+name+".ports", list)
		if err != nil {
			return err
		}
		for _, port := range ports {
			if other, taken := owner[port]; taken {
				return fmt.Errorf("protocols.%s: port %d is already inspected as %s", name, port, other)
			}
			owner[port] = name
		}
		if c.Protocols == nil {
			c.Protocols = map[string]Protocol{}
		}
		c.Protocols[name] = Protocol{Ports: ports, Block: cfg.Block}
		total += len(ports)
	}
	if total > maxPorts {
		return fmt.Errorf("the policy inspects %d ports, and the most that can be inspected is %d", total, maxPorts)
	}
	return nil
}
