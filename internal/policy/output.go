// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// LoggingConfig is the [logging] table as written.
type LoggingConfig struct {
	Events    string   `toml:"events"`
	MaxSize   string   `toml:"max_size"`
	Keep      *int     `toml:"keep"`
	Forward   []string `toml:"forward"`
	Hostnames string   `toml:"hostnames"`
}

// Logging is what is written to the event log, and where else it goes.
type Logging struct {
	// Events is all, findings, blocked or off.
	Events string
	// MaxBytes and Keep control rotation. Zero means the default.
	MaxBytes int64
	Keep     int
	Forward  []string
	// Hostnames is full, hashed or omit.
	Hostnames string
}

// AlertsConfig is the [alerts] table as written.
type AlertsConfig struct {
	On      []string `toml:"on"`
	Webhook string   `toml:"webhook"`
}

// Alerts says what raises an alert and where a webhook alert is sent.
type Alerts struct {
	On      []string
	Webhook string
}

// The things that can raise an alert.
const (
	AlertRefused   = "refused"
	AlertDowngrade = "downgrade"
	AlertFirstSeen = "first-seen"
	AlertDegraded  = "degraded"
)

var alertKinds = []string{AlertRefused, AlertDowngrade, AlertFirstSeen, AlertDegraded}

func compileLogging(in LoggingConfig) (Logging, error) {
	out := Logging{Events: in.Events, Hostnames: in.Hostnames}
	switch out.Events {
	case "":
		out.Events = "all"
	case "all", "findings", "blocked", "off":
	default:
		return out, fmt.Errorf("logging.events: unknown value %q: expected all, findings, blocked or off", in.Events)
	}
	switch out.Hostnames {
	case "":
		out.Hostnames = "full"
	case "full", "hashed", "omit":
	default:
		return out, fmt.Errorf("logging.hostnames: unknown value %q: expected full, hashed or omit", in.Hostnames)
	}
	if in.MaxSize != "" {
		size, err := parseSize(in.MaxSize)
		if err != nil {
			return out, fmt.Errorf("logging.max_size: %w", err)
		}
		out.MaxBytes = size
	}
	if in.Keep != nil {
		if *in.Keep < 1 || *in.Keep > 100 {
			return out, fmt.Errorf("logging.keep: %d is not between 1 and 100", *in.Keep)
		}
		out.Keep = *in.Keep
	}
	for _, f := range in.Forward {
		if f != "journald" && f != "syslog" && f != "eventlog" {
			return out, fmt.Errorf("logging.forward: unknown destination %q: expected journald, syslog or eventlog", f)
		}
		if !slices.Contains(out.Forward, f) {
			out.Forward = append(out.Forward, f)
		}
	}
	return out, nil
}

func parseSize(s string) (int64, error) {
	upper := strings.ToUpper(strings.TrimSpace(s))
	unit := int64(1)
	for _, u := range []struct {
		suffix string
		bytes  int64
	}{{"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}} {
		if rest, ok := strings.CutSuffix(upper, u.suffix); ok {
			upper, unit = strings.TrimSpace(rest), u.bytes
			break
		}
	}
	n, err := strconv.ParseInt(upper, 10, 64)
	if err != nil || n < 1 || n > (1<<40)/unit || n*unit < 64<<10 {
		return 0, fmt.Errorf("%q is not a size between 64KB and 1024GB, such as 100MB", s)
	}
	return n * unit, nil
}

func compileAlerts(in AlertsConfig) (Alerts, error) {
	out := Alerts{Webhook: in.Webhook}
	for _, kind := range in.On {
		if !slices.Contains(alertKinds, kind) {
			return out, fmt.Errorf("alerts.on: unknown trigger %q: expected %s", kind, strings.Join(alertKinds, ", "))
		}
		if !slices.Contains(out.On, kind) {
			out.On = append(out.On, kind)
		}
	}
	if in.Webhook != "" {
		u, err := url.Parse(in.Webhook)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			// The address may contain a token, so it is not repeated here.
			return out, fmt.Errorf("alerts.webhook: expected an http or https address")
		}
		if len(out.On) == 0 {
			return out, fmt.Errorf("alerts.webhook is set but alerts.on is empty: name the triggers to send")
		}
	}
	return out, nil
}
