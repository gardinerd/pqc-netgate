// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/policy"
)

// describePolicy says which policy is in force, for the event log: its mode,
// its size, a fingerprint of the file and anything worth a warning.
func describePolicy(p *policy.Compiled, path string) string {
	noun := "zones"
	if len(p.Zones) == 1 {
		noun = "zone"
	}
	out := fmt.Sprintf("mode %s, %d %s", p.Mode, len(p.Zones), noun)
	if data, err := os.ReadFile(path); err == nil {
		sum := sha256.Sum256(data)
		out += fmt.Sprintf(", sha256 %x", sum[:])
	}
	return out + warningText(p)
}

func warningText(p *policy.Compiled) string {
	warnings := p.Warnings()
	if len(warnings) == 0 {
		return ""
	}
	return "; warning: " + strings.Join(warnings, "; warning: ")
}

func withWarnings(answer map[string]any, p *policy.Compiled) map[string]any {
	if warnings := p.Warnings(); len(warnings) > 0 {
		answer["warnings"] = warnings
	}
	return answer
}

// portsOf is what a policy asks the interceptor to inspect.
func portsOf(p *policy.Compiled) interceptor.Ports {
	out := interceptor.Ports{TLS: p.Ports}
	if len(out.TLS) == 0 {
		out.TLS = policy.DefaultPorts()
	}
	for name, protocol := range p.Protocols {
		if out.Protocols == nil {
			out.Protocols = map[string][]uint16{}
		}
		out.Protocols[name] = protocol.Ports
	}
	return out
}

func (d *Daemon) applyPorts(p *policy.Compiled) error {
	if c, ok := d.opts.Interceptor.(interceptor.Configurable); ok {
		return c.SetPorts(portsOf(p))
	}
	return nil
}

func (d *Daemon) saveHistoryPeriodically(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			d.history.save()
			d.seen.save()
			return
		case <-ticker.C:
			d.history.save()
			d.seen.save()
		}
	}
}

func transportName(t string) string {
	if t == "tcp" {
		return ""
	}
	return t
}

// loadHostID returns the random identifier events from this host carry,
// making one the first time.
func loadHostID(stateDir string) (string, error) {
	path := filepath.Join(stateDir, "host-id")
	if data, err := os.ReadFile(path); err == nil {
		if id := strings.TrimSpace(string(data)); id != "" {
			return id, nil
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	if err := replaceFile(path, []byte(id+"\n")); err != nil {
		return "", err
	}
	return id, nil
}

// applyOutput puts the policy's logging and alert settings into force, and
// records any destination that could not be opened.
func (d *Daemon) applyOutput() {
	for _, problem := range d.output.apply(d.policies.Load()) {
		d.events.Emit(telemetry.Event{Verdict: verdictDegraded, Reason: problem.Error()})
	}
}

// applyMode tells the interceptor whether the policy wants it in the packet
// path.
func (d *Daemon) applyMode(p *policy.Compiled) error {
	m, ok := d.opts.Interceptor.(interceptor.Monitorable)
	if !ok {
		return nil
	}
	if err := m.SetMonitor(p.Mode == policy.ModeMonitor); err != nil {
		return fmt.Errorf("the interceptor could not change to %s mode: %w", p.Mode, err)
	}
	return nil
}

// describeInspection says, one line per protocol, which ports are inspected
// and whether a connection on them can be refused.
func describeInspection(p *policy.Compiled) []string {
	return describeInspectionFor(p, true)
}

// describeInspectionFor is describeInspection for an interceptor that may be
// unable to refuse a connection.
func describeInspectionFor(p *policy.Compiled, canRefuse bool) []string {
	list := func(ports []uint16) string {
		parts := make([]string, len(ports))
		for n, port := range ports {
			parts[n] = strconv.Itoa(int(port))
		}
		return strings.Join(parts, ", ")
	}
	refusing := canRefuse && p.Mode != policy.ModeMonitor
	out := []string{"TLS and QUIC on ports " + list(p.Ports)}
	names := make([]string, 0, len(p.Protocols))
	for name := range p.Protocols {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		how := "recorded, never refused"
		if p.Protocols[name].Block && refusing {
			how = "can be refused"
		}
		out = append(out, fmt.Sprintf("%s on ports %s (%s)", name, list(p.Protocols[name].Ports), how))
	}
	return out
}

// listRules describes the rule set in force.
func (d *Daemon) listRules() any {
	type rule struct {
		ID          int    `json:"id"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
		Off         bool   `json:"off,omitempty"`
	}
	out := []rule{}
	if d.opts.Rules != nil {
		for _, r := range d.opts.Rules.Rules {
			out = append(out, rule{ID: r.Id, Severity: string(r.Severity), Description: r.Description, Off: d.opts.Rules.Excluded(r.Id)})
		}
	}
	return out
}

// openReadSocket opens the read-only socket if the policy names a group for
// it. A problem is recorded and does not stop the daemon.
func (d *Daemon) openReadSocket() func() {
	name := d.policies.Load().ReadGroup
	if name == "" {
		return func() {}
	}
	problem := func(err error) func() {
		d.events.Emit(telemetry.Event{Verdict: verdictDegraded, Reason: "the read-only socket is not available: " + err.Error()})
		return func() {}
	}
	server, err := control.ListenReadOnly(control.ReadPath(d.opts.ControlPath), name, d)
	if err != nil {
		return problem(err)
	}
	return func() { server.Close() }
}

// canRefuse says whether the interceptor in use is able to refuse a
// connection.
func (d *Daemon) canRefuse() bool {
	if r, ok := d.opts.Interceptor.(interceptor.Refuser); ok {
		return r.CanRefuse()
	}
	return true
}
