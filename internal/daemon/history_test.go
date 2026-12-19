// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

func handshakePair(h *history, when time.Time, port uint16, sni, posture, verdict string) {
	h.observe(telemetry.Event{Time: when, Direction: "outbound", SrcIP: "192.0.2.1", SrcPort: port, DstIP: "203.0.113.7", DstPort: 443,
		SNI: sni, Posture: "PQC_OFFERED", Verdict: "accept", Process: "/usr/bin/curl"})
	h.observe(telemetry.Event{Time: when, Direction: "inbound", SrcIP: "203.0.113.7", SrcPort: 443, DstIP: "192.0.2.1", DstPort: port,
		SNI: sni, Posture: posture, Verdict: verdict, CipherSuite: "TLS_AES_128_GCM_SHA256", Group: "X25519MLKEM768", Version: "TLS1.3"})
}

func total(records []record) int {
	n := 0
	for _, r := range records {
		n += r.Count
	}
	return n
}

func TestHistorySurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	h, err := openHistory(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		handshakePair(h, now, uint16(40000+i), "a.example", "PQC_NEGOTIATED", "mark")
	}
	now = now.Add(time.Minute)
	handshakePair(h, now, 41000, "b.example", "PQC_OFFERED_SERVER_CLASSICAL", "drop")
	if err := h.save(); err != nil {
		t.Fatal(err)
	}

	// Nothing is closed, as after a kill.
	again, err := openHistory(dir, clock)
	if err != nil {
		t.Fatal(err)
	}
	got := again.records(now.Add(-24 * time.Hour))
	if total(got) != 6 {
		t.Fatalf("%d connections after the restart, want 6: %+v", total(got), got)
	}
	blocked := 0
	for _, r := range got {
		if r.Verdict == "drop" {
			blocked += r.Count
			if r.SNI != "b.example" || r.Process != "/usr/bin/curl" {
				t.Errorf("the refused connection is recorded as %+v", r)
			}
		}
	}
	if blocked != 1 {
		t.Fatalf("%d refused connections, want 1", blocked)
	}
}

func TestHistorySkipsATornLine(t *testing.T) {
	dir := t.TempDir()
	good := `{"hour":"2026-12-01T12:00:00Z","transport":"tcp","posture":"PQC_NEGOTIATED","class":"pqc","verdict":"accept","count":3}`
	if err := os.WriteFile(filepath.Join(dir, "2026-12-01.jsonl"), []byte(good+"\n"+good[:60]), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := openHistory(dir, func() time.Time { return time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	if n := total(h.records(time.Time{})); n != 3 {
		t.Fatalf("%d connections, want 3", n)
	}
}

func TestHistoryWindow(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 30, 0, 0, time.UTC)
	h, err := openHistory(t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	handshakePair(h, now.Add(-72*time.Hour), 1, "old.example", "PQC_NEGOTIATED", "mark")
	handshakePair(h, now.Add(-time.Minute), 2, "new.example", "PQC_NEGOTIATED", "mark")
	if err := h.save(); err != nil {
		t.Fatal(err)
	}
	if n := total(h.records(now.Add(-24 * time.Hour))); n != 1 {
		t.Fatalf("%d connections in the last day, want 1", n)
	}
	if n := total(h.records(now.Add(-7 * 24 * time.Hour))); n != 2 {
		t.Fatalf("%d connections in the last week, want 2", n)
	}
}

func TestHistoryReportsGaps(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := &history{now: func() time.Time { return base.Add(10 * time.Hour) }, running: true, spans: []span{
		{From: base.Add(1 * time.Hour), To: base.Add(3 * time.Hour)},
		{From: base.Add(6 * time.Hour), To: base.Add(10 * time.Hour)},
	}}
	from, gaps := h.covered(base, base.Add(10*time.Hour))
	if !from.Equal(base.Add(time.Hour)) {
		t.Errorf("covered from %v, want %v", from, base.Add(time.Hour))
	}
	if len(gaps) != 1 || !gaps[0].From.Equal(base.Add(3*time.Hour)) || !gaps[0].To.Equal(base.Add(6*time.Hour)) {
		t.Errorf("gaps %+v, want one from 03:00 to 06:00", gaps)
	}
	from, gaps = h.covered(base.Add(4*time.Hour), base.Add(10*time.Hour))
	if !from.Equal(base.Add(4*time.Hour)) || len(gaps) != 1 || !gaps[0].To.Equal(base.Add(6*time.Hour)) {
		t.Errorf("a window that begins while the daemon was away: from %v, gaps %+v", from, gaps)
	}
}
