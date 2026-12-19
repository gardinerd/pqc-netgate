// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"errors"
	"testing"
)

// TestTheTableIsWatchedForDrift checks that a table that has been removed is
// noticed.
//
// A queue that another tool flushed does not raise an error on the queue
// itself: the netlink socket is still open and still quiet. The table is
// therefore looked for, and its absence is the drift.
func TestTheTableIsWatchedForDrift(t *testing.T) {
	conn, _ := testConn(t)
	i := New(Options{})
	i.conn = conn
	i.attached = true

	if !i.tableIsGone() {
		t.Error("a table that is not there should be reported as gone")
	}
}

// TestAnAttachedInterceptorIsNotDrifting checks that an interceptor that is
// not attached does not report drift, because it has no table to lose.
func TestAnAttachedInterceptorIsNotDrifting(t *testing.T) {
	i := New(Options{})
	if i.tableIsGone() {
		t.Error("an interceptor that is not attached has no table to lose")
	}
}

// TestDriftIsReported checks that the reason reaches whoever is watching.
func TestDriftIsReported(t *testing.T) {
	i := New(Options{})
	i.reportDrift(errors.New("the nftables table pqc_netgate is gone"))

	select {
	case err := <-i.Drift():
		if err == nil {
			t.Error("the drift carries no reason")
		}
	default:
		t.Error("the drift was not reported")
	}
}
