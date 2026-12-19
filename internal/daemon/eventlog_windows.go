// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package daemon

import (
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

// The event IDs. They are part of the interface that log collectors depend
// on, and do not change between releases.
const (
	eventIDAllowed   = 1000
	eventIDRefused   = 1001
	eventIDShed      = 1002
	eventIDDaemon    = 1003
	eventIDAlertBase = 1100
)

var alertEventIDs = map[string]uint32{"refused": 1101, "downgrade": 1102, "first-seen": 1103, "degraded": 1104}

type eventLog struct{ log *eventlog.Log }

func openEventLog() (forwarder, error) {
	const source = "pqc-netgate"
	// Registering the source fails when it is registered already, which is
	// the usual case.
	_ = eventlog.InstallAsEventCreate(source, eventlog.Info|eventlog.Warning|eventlog.Error)
	l, err := eventlog.Open(source)
	if err != nil {
		return nil, err
	}
	return &eventLog{l}, nil
}

func (f *eventLog) send(e telemetry.Event, alert string) error {
	message := oneLine(summaryLine(e, alert))
	switch {
	case alert != "":
		id, ok := alertEventIDs[alert]
		if !ok {
			id = eventIDAlertBase
		}
		return f.log.Warning(id, message)
	case administrative(e):
		return f.log.Info(eventIDDaemon, message)
	case e.Verdict == verdictDrop:
		return f.log.Warning(eventIDRefused, message)
	case e.Verdict == verdictShed:
		return f.log.Warning(eventIDShed, message)
	}
	return f.log.Info(eventIDAllowed, message)
}

func (f *eventLog) close() { f.log.Close() }
