// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

// output applies the policy's [logging] and [alerts] settings to the event
// stream.
type output struct {
	stateDir string
	events   *telemetry.Writer

	mu         sync.Mutex
	applied    bool
	logging    policy.Logging
	alerts     policy.Alerts
	forwarders []forwarder
	webhook    *webhook
	limiter    alertLimiter
	queue      chan alert
	stop       chan struct{}
	done       chan struct{}
	once       sync.Once
}

// forwarder sends events to a log service of the operating system.
type forwarder interface {
	send(e telemetry.Event, alert string) error
	close()
}

type alert struct {
	kind  string
	event telemetry.Event
}

func newOutput(stateDir string, events *telemetry.Writer) *output {
	o := &output{
		stateDir: stateDir,
		events:   events,
		queue:    make(chan alert, 256),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	o.limiter.now = time.Now
	go o.deliver()
	return o
}

// apply puts new settings into force. Problems with a destination are
// returned to be reported; they do not stop the daemon.
func (o *output) apply(c *policy.Compiled) []error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.applied && reflect.DeepEqual(o.logging, c.Logging) && reflect.DeepEqual(o.alerts, c.Alerts) {
		return nil
	}
	var problems []error
	for _, f := range o.forwarders {
		f.close()
	}
	o.forwarders = nil
	if o.webhook != nil {
		o.webhook.close()
		o.webhook = nil
	}
	for _, name := range c.Logging.Forward {
		f, err := openForwarder(name)
		if err != nil {
			problems = append(problems, fmt.Errorf("events are not being forwarded to %s: %w", name, err))
			continue
		}
		o.forwarders = append(o.forwarders, f)
	}
	if c.Alerts.Webhook != "" {
		w, err := startWebhook(c.Alerts.Webhook)
		if err != nil {
			problems = append(problems, fmt.Errorf("alerts are not being sent to the webhook: %w", err))
		} else {
			o.webhook = w
		}
	}
	selectEvent, err := selector(c.Logging, o.stateDir)
	if err != nil {
		problems = append(problems, err)
	}
	o.logging, o.alerts, o.applied = c.Logging, c.Alerts, true
	forwarders := slices.Clone(o.forwarders)
	out := telemetry.Output{Select: selectEvent, MaxBytes: c.Logging.MaxBytes, Keep: c.Logging.Keep}
	if len(forwarders) > 0 {
		out.Forward = func(e telemetry.Event) {
			e.Replay = nil
			for _, f := range forwarders {
				_ = f.send(e, "")
			}
		}
	}
	o.events.SetOutput(out)
	return problems
}

// administrative says whether an event is about the daemon itself, such as a
// policy change, and not about a connection. Those are always logged.
func administrative(e telemetry.Event) bool {
	return e.SrcIP == "" && e.DstIP == ""
}

func isFindingWorthLogging(e telemetry.Event) bool {
	switch {
	case e.Verdict == verdictDrop, e.Verdict == verdictShed, e.FirstSeen:
		return true
	}
	switch e.Posture {
	case "PQC_NEGOTIATED", "PQC_OFFERED":
		return false
	case "UNKNOWN":
		return false
	}
	return true
}

func selector(l policy.Logging, stateDir string) (func(telemetry.Event) (telemetry.Event, bool), error) {
	rename := func(s string) string { return s }
	var problem error
	switch l.Hostnames {
	case "omit":
		rename = func(string) string { return "" }
	case "hashed":
		key, err := loadNameKey(stateDir)
		if err != nil {
			// Without the key the names are left out. Writing them in full
			// would break the promise the setting makes.
			problem = fmt.Errorf("server names are left out of the event log: %w", err)
			rename = func(string) string { return "" }
			break
		}
		rename = func(s string) string {
			if s == "" {
				return ""
			}
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte(strings.ToLower(s)))
			return "h:" + hex.EncodeToString(mac.Sum(nil)[:12])
		}
	}
	return func(e telemetry.Event) (telemetry.Event, bool) {
		if !administrative(e) {
			switch l.Events {
			case "off":
				return e, false
			case "blocked":
				if e.Verdict != verdictDrop {
					return e, false
				}
			case "findings":
				if !isFindingWorthLogging(e) {
					return e, false
				}
			}
		}
		e.SNI = rename(e.SNI)
		return e, true
	}, problem
}

func loadNameKey(stateDir string) ([]byte, error) {
	path := filepath.Join(stateDir, "name-key")
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) != 32 {
			return nil, errors.New("the name key file is damaged")
		}
		return data, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	if err := filepriv.Restrict(path); err != nil {
		return nil, err
	}
	return key, nil
}

// alertKind returns what alert an event raises, or an empty string.
func alertKind(e telemetry.Event, on []string) string {
	var kinds []string
	switch {
	case e.Verdict == verdictDrop && (e.Reason == "PQC_DOWNGRADE_BLOCKED" || e.Reason == "STARTTLS_STRIPPED"):
		kinds = []string{policy.AlertDowngrade, policy.AlertRefused}
	case e.Verdict == verdictDrop:
		kinds = []string{policy.AlertRefused}
	case e.Verdict == verdictShed, e.Verdict == verdictDegraded, e.Verdict == "restore", e.Verdict == "restore-failed":
		kinds = []string{policy.AlertDegraded}
	case e.FirstSeen:
		kinds = []string{policy.AlertFirstSeen}
	}
	for _, kind := range kinds {
		if slices.Contains(on, kind) {
			return kind
		}
	}
	return ""
}

const verdictDegraded = "degraded"

// observe raises an alert for an event if the policy asks for one. It never
// waits: an alert that cannot be queued is dropped.
func (o *output) observe(e telemetry.Event) {
	o.mu.Lock()
	kind := alertKind(e, o.alerts.On)
	hostnames := o.logging.Hostnames
	o.mu.Unlock()
	if kind == "" {
		return
	}
	key := kind + "|" + e.Process + "|" + e.SNI + "|" + remoteIP(e)
	switch {
	case e.Verdict == verdictDegraded:
		// Each cause of a degradation is its own alert, so that one that has
		// just been raised does not hide another.
		key = kind + "|" + e.Reason
	case kind == policy.AlertDegraded:
		key = kind
	}
	if !o.limiter.allow(key) {
		return
	}
	if hostnames != "full" {
		e.SNI = ""
	}
	e.Replay = nil
	select {
	case o.queue <- alert{kind, e}:
	default:
	}
}

func (o *output) deliver() {
	defer close(o.done)
	for {
		select {
		case <-o.stop:
			return
		case a := <-o.queue:
			o.mu.Lock()
			forwarders, hook := slices.Clone(o.forwarders), o.webhook
			o.mu.Unlock()
			for _, f := range forwarders {
				_ = f.send(a.event, a.kind)
			}
			if hook != nil {
				_ = hook.send(a)
			}
		}
	}
}

func (o *output) close() {
	o.once.Do(func() {
		close(o.stop)
		<-o.done
		o.mu.Lock()
		defer o.mu.Unlock()
		for _, f := range o.forwarders {
			f.close()
		}
		if o.webhook != nil {
			o.webhook.close()
		}
	})
}

// alertLimiter lets one alert through per subject in alertEvery, and at most
// alertsPerMinute in total.
type alertLimiter struct {
	now    func() time.Time
	mu     sync.Mutex
	last   map[string]time.Time
	minute time.Time
	sent   int
}

const (
	alertEvery      = 10 * time.Minute
	alertsPerMinute = 30
	alertSubjects   = 4096
)

func (l *alertLimiter) allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.last[key]; ok && now.Sub(t) < alertEvery {
		return false
	}
	if now.Sub(l.minute) >= time.Minute {
		l.minute, l.sent = now, 0
	}
	if l.sent >= alertsPerMinute {
		return false
	}
	if l.last == nil || len(l.last) >= alertSubjects {
		l.last = map[string]time.Time{}
	}
	l.last[key] = now
	l.sent++
	return true
}
