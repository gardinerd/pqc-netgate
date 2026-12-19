// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package protoinspect

import (
	"net/netip"
	"testing"
	"time"
)

func TestAFullTableIsSweptOnceASecond(t *testing.T) {
	tr := New()
	start := time.Now()
	open := func(n int, now time.Time) {
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)}), 40000)
		tr.Segment(SSH, Segment{FromClient: true, Client: client, Server: netip.MustParseAddrPort("203.0.113.7:22"), Seq: 1, Payload: []byte("SSH-2.0-x\r\n")}, now)
	}
	for n := 0; n < maxFlows; n++ {
		open(n, start)
	}
	open(maxFlows, start)
	if !tr.swept.Equal(start) || len(tr.flows) != maxFlows {
		t.Fatalf("the first connection over the limit: swept %v, %d held", tr.swept, len(tr.flows))
	}
	open(maxFlows+1, start.Add(500*time.Millisecond))
	if !tr.swept.Equal(start) {
		t.Fatal("the table was looked through again within the second")
	}
	later := start.Add(flowFor + time.Second)
	open(maxFlows+2, later)
	if !tr.swept.Equal(later) || len(tr.flows) != 1 {
		t.Fatalf("after the old connections went quiet: swept %v, %d held, want 1", tr.swept, len(tr.flows))
	}
}
