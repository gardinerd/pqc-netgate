// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

func TestTransportName(t *testing.T) {
	for in, want := range map[string]string{"tcp": "", "quic": "quic", "": ""} {
		if got := transportName(in); got != want {
			t.Errorf("transportName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDirectionOf(t *testing.T) {
	if directionOf(interceptor.Inbound) != telemetry.DirectionInbound || directionOf(interceptor.Outbound) != telemetry.DirectionOutbound {
		t.Fatal("a direction was named wrongly")
	}
}

func TestTheLongestUnseenPairsAreForgottenFirst(t *testing.T) {
	f := &firstSeen{pairs: map[string]*seenPair{}}
	start := time.Now()
	for n := 0; n < 100; n++ {
		f.pairs[fmt.Sprint(n)] = &seenPair{LastSeen: start.Add(time.Duration(n) * time.Minute)}
	}
	f.evictLocked()
	if len(f.pairs) != 89 {
		t.Fatalf("%d pairs are left, want 89", len(f.pairs))
	}
	for n := 0; n < 11; n++ {
		if _, kept := f.pairs[fmt.Sprint(n)]; kept {
			t.Fatalf("pair %d was kept, and it is among the oldest", n)
		}
	}
}
