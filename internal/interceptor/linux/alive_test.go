// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
)

func TestTheGateLetsTrafficPastWhenTheEntryIsGone(t *testing.T) {
	exprs := aliveGate(aliveSet())
	lookup, ok := exprs[1].(*expr.Lookup)
	if !ok || !lookup.Invert || lookup.SetName != "alive" {
		t.Fatalf("the second expression is %+v, want a lookup that matches when the entry is absent", exprs[1])
	}
	verdict, ok := exprs[2].(*expr.Verdict)
	if !ok || verdict.Kind != expr.VerdictAccept {
		t.Fatalf("the third expression is %+v, want an accept", exprs[2])
	}
}

func TestTheEntryExpires(t *testing.T) {
	if !aliveSet().HasTimeout {
		t.Fatal("the set has no timeouts, so a hung daemon would keep its entry")
	}
	elements := aliveElements()
	if len(elements) != 2 || elements[0].Key[0] != 6 || elements[1].Key[0] != 17 {
		t.Fatalf("the entries are %+v, want one for TCP and one for UDP", elements)
	}
	for _, e := range elements {
		if e.Timeout != aliveFor {
			t.Fatalf("the entry %+v does not expire after %v", e, aliveFor)
		}
	}
	if renewEvery*2 > aliveFor {
		t.Fatal("one late renewal would let the entry expire")
	}
}

func TestAQueueWithNothingWaitingIsHealthy(t *testing.T) {
	q := &queue{}
	if !q.healthy(time.Now()) {
		t.Fatal("an idle daemon counts as stuck")
	}
}

func TestAPacketThatIsNeverAnsweredMakesTheQueueUnhealthy(t *testing.T) {
	q := &queue{}
	start := time.Unix(1000, 0)
	q.track(&packet{id: 7}, start)
	if !q.healthy(start.Add(stallAfter - time.Millisecond)) {
		t.Fatal("a packet that is still within its time counts as a stall")
	}
	if q.healthy(start.Add(stallAfter)) {
		t.Fatal("a packet that was never answered does not count as a stall")
	}
}

func TestAnAnswerMakesTheQueueHealthyAgain(t *testing.T) {
	conn := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		return nil, nil
	})
	q := &queue{number: 4200, conn: conn}
	start := time.Unix(1000, 0)
	for _, answer := range []func(*packet) error{
		func(p *packet) error { return q.verdict(p, interceptor.VerdictAccept) },
		func(p *packet) error { return q.verdict(p, interceptor.VerdictDrop) },
		q.reject,
		func(p *packet) error { return q.replace(p, []byte{0x45}) },
	} {
		p := &packet{id: 7}
		q.track(p, start)
		if err := answer(p); err != nil {
			t.Fatal(err)
		}
		if !q.healthy(start.Add(time.Hour)) {
			t.Fatal("an answered packet still counts as waiting")
		}
	}
}
