// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

var (
	journaldSocket = "/run/systemd/journal/socket"
	syslogSocket   = "/dev/log"
)

func openForwarder(name string) (forwarder, error) {
	switch name {
	case "journald":
		return dialForwarder(journaldSocket, journaldMessage)
	case "syslog":
		return dialForwarder(syslogSocket, syslogMessage)
	case "eventlog":
		return openEventLog()
	}
	return nil, fmt.Errorf("unknown destination %q", name)
}

// datagramForwarder writes one datagram per event to a local socket.
type datagramForwarder struct {
	conn   net.Conn
	format func(telemetry.Event, string) []byte
}

func dialForwarder(path string, format func(telemetry.Event, string) []byte) (forwarder, error) {
	conn, err := net.Dial("unixgram", path)
	if err != nil {
		return nil, err
	}
	return &datagramForwarder{conn: conn, format: format}, nil
}

func (f *datagramForwarder) send(e telemetry.Event, alert string) error {
	f.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	_, err := f.conn.Write(f.format(e, alert))
	return err
}

func (f *datagramForwarder) close() { f.conn.Close() }

// summaryLine is the human readable form of an event.
func summaryLine(e telemetry.Event, alert string) string {
	var b strings.Builder
	if alert != "" {
		fmt.Fprintf(&b, "alert %s: ", alert)
	}
	b.WriteString(e.Verdict)
	if peer := remoteIP(e); peer != "" {
		name := e.SNI
		if name == "" {
			name = peer
		}
		fmt.Fprintf(&b, " %s %s", name, e.Posture)
	}
	if e.Reason != "" {
		b.WriteString(" " + e.Reason)
	}
	if e.Process != "" {
		b.WriteString(" by " + e.Process)
	}
	return b.String()
}

func severity(e telemetry.Event, alert string) int {
	if alert != "" || e.Verdict == verdictDrop || e.Verdict == verdictShed {
		return 4 // warning
	}
	return 6 // informational
}

// oneLine keeps a value from starting a new field or a new log line. Server
// names and program paths are chosen by other programs.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func journaldMessage(e telemetry.Event, alert string) []byte {
	var b strings.Builder
	field := func(name, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%s=%s\n", name, oneLine(value))
		}
	}
	field("MESSAGE", summaryLine(e, alert))
	field("PRIORITY", fmt.Sprint(severity(e, alert)))
	field("SYSLOG_IDENTIFIER", "pqc-netgate")
	field("PQC_ALERT", alert)
	field("PQC_VERDICT", e.Verdict)
	field("PQC_REASON", e.Reason)
	field("PQC_POSTURE", e.Posture)
	field("PQC_SNI", e.SNI)
	field("PQC_DST_IP", e.DstIP)
	field("PQC_SRC_IP", e.SrcIP)
	if e.DstPort != 0 {
		field("PQC_DST_PORT", fmt.Sprint(e.DstPort))
	}
	field("PQC_PROCESS", e.Process)
	field("PQC_PROTOCOL", e.Protocol)
	field("PQC_KEY_EXCHANGE", e.Group)
	return []byte(b.String())
}

func syslogMessage(e telemetry.Event, alert string) []byte {
	body, err := json.Marshal(e)
	if err != nil {
		body = []byte(oneLine(summaryLine(e, alert)))
	}
	const daemonFacility = 3
	prefix := ""
	if alert != "" {
		prefix = "alert " + alert + " "
	}
	return []byte(fmt.Sprintf("<%d>pqc-netgate[%d]: %s%s", daemonFacility<<3|severity(e, alert), os.Getpid(), prefix, body))
}
