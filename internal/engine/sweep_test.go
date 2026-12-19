// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"testing"
	"time"
)

func TestSweeper(t *testing.T) {
	var s sweeper
	now := time.Now()
	if s.due(sweepFrom, now) {
		t.Error("a small table was swept")
	}
	if !s.due(sweepFrom+1, now) {
		t.Error("a table was not swept the first time it was large")
	}
	s.swept(5000, now)
	if s.due(10000, now.Add(time.Second)) {
		t.Error("the table was swept again before it had doubled")
	}
	if !s.due(10001, now.Add(time.Second)) {
		t.Error("the table was not swept after it had doubled")
	}
	if !s.due(5000, now.Add(time.Minute)) {
		t.Error("the table was not swept after a minute")
	}
	if s.due(10, now.Add(time.Hour)) {
		t.Error("a table that has emptied was swept")
	}
}
