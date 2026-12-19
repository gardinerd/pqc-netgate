// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"net/netip"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

func connectionPackets(port uint16, offered []uint16, chosen uint16) (Packet, Packet) {
	client, server := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.9")
	ch := Packet{
		Direction: tlsinspect.Outbound,
		SrcIP:     client, SrcPort: port, DstIP: server, DstPort: 443,
		Payload: clientHello("secure.gov", offered),
	}
	sh := Packet{
		Direction: tlsinspect.Inbound,
		SrcIP:     server, SrcPort: 443, DstIP: client, DstPort: port,
		Payload: wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, chosen),
	}
	return ch, sh
}

func checkCounts(t *testing.T, e *Engine, seen, allowed, blocked, pqc uint64) {
	t.Helper()
	s := e.counters.Snapshot()
	if s.FlowsSeen != seen || s.FlowsAllowed != allowed || s.FlowsBlocked != blocked || s.PQCFlows != pqc {
		t.Errorf("seen/allowed/blocked/pqc = %d/%d/%d/%d, want %d/%d/%d/%d",
			s.FlowsSeen, s.FlowsAllowed, s.FlowsBlocked, s.PQCFlows, seen, allowed, blocked, pqc)
	}
}

func TestBothHellosOfAConnectionCountOnce(t *testing.T) {
	e, _ := newEngine(t, policy.ActionAudit)
	ch, sh := connectionPackets(44444, []uint16{tlsinspect.GroupX25519MLKEM768}, tlsinspect.GroupX25519MLKEM768)
	e.handleSafely(ch)
	e.handleSafely(sh)
	checkCounts(t, e, 1, 1, 0, 1)

	ch, sh = connectionPackets(44445, []uint16{tlsinspect.GroupX25519MLKEM768}, tlsinspect.GroupX25519MLKEM768)
	e.handleSafely(ch)
	e.handleSafely(sh)
	checkCounts(t, e, 2, 2, 0, 2)
}

func TestARefusedAnswerMovesTheConnectionToBlocked(t *testing.T) {
	e, _ := newEngine(t, policy.ActionEnforce)
	ch, sh := connectionPackets(44444, []uint16{tlsinspect.GroupX25519MLKEM768}, tlsinspect.GroupX25519)
	e.handleSafely(ch)
	checkCounts(t, e, 1, 1, 0, 0)
	e.handleSafely(sh)
	checkCounts(t, e, 1, 0, 1, 0)
}

func TestARetransmittedHelloIsNotCountedAgain(t *testing.T) {
	e, _ := newEngine(t, policy.ActionEnforce)
	ch, _ := connectionPackets(44444, []uint16{tlsinspect.GroupX25519}, tlsinspect.GroupX25519)
	e.handleSafely(ch)
	e.handleSafely(ch)
	e.handleSafely(ch)
	checkCounts(t, e, 1, 0, 1, 0)
}
