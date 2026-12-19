// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

func TestFirstSeenLearning(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "seen.json")
	f := openFirstSeen(path, func() time.Time { return now })
	connect := func(f *firstSeen, sni string) bool {
		e := telemetry.Event{Direction: "outbound", DstIP: "203.0.113.7", SNI: sni, Process: "/usr/bin/backup", Verdict: "accept"}
		f.mark(&e, 7*24*time.Hour)
		return e.FirstSeen
	}
	if connect(f, "s3.example") {
		t.Fatal("a destination seen while learning was marked as new")
	}
	now = now.Add(8 * 24 * time.Hour)
	if connect(f, "s3.example") {
		t.Fatal("a known destination was marked as new")
	}
	if !connect(f, "elsewhere.example") || connect(f, "elsewhere.example") {
		t.Fatal("a new destination should be marked once")
	}
	if err := f.save(); err != nil {
		t.Fatal(err)
	}
	again := openFirstSeen(path, func() time.Time { return now })
	if connect(again, "elsewhere.example") {
		t.Fatal("a destination was forgotten over a restart")
	}
}
