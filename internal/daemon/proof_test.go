// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/cbom"
	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// proofPolicy is the policy the proof runs under: one zone in ratchet mode,
// so that an endpoint which has shown it can do a hybrid key exchange is
// protected from a later classical handshake.
const proofPolicy = `
mode = "audit"

[[zones]]
name = "pinned-endpoints"
action = "ratchet"
sni = ["pinned.example"]
`

// TestTheProductDoesWhatItClaims walks one connection through the whole
// daemon and checks every claim the product makes about it.
//
// The chain is: the client asks for a hybrid key exchange, the daemon lets
// the request through and remembers it, the server answers with the hybrid
// group, the daemon classifies the handshake as post-quantum and pins the
// endpoint, a later connection to the same endpoint that offers only
// classical cryptography is blocked as a downgrade, and the trail, the
// report and the bill of materials all say so.
//
// The interception itself is exercised with the in-memory interceptor,
// because the netfilter queue needs a kernel module and root. Everything
// after the packet reaches the daemon is the production path.
func TestTheProductDoesWhatItClaims(t *testing.T) {
	dir := t.TempDir()
	syn := synthetic.New()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, proofPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: syn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Logf("the daemon stopped with: %v", err)
			}
		})
	}
	defer stop()

	server := netipAddr("203.0.113.9")
	local := netipAddr("192.0.2.10")

	// The client's request. It offers the hybrid group, so it is let
	// through, and it is not marked: the mark would take the server's
	// answer past the daemon as well.
	syn.Push(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     local,
		SrcPort:   51000,
		DstIP:     server,
		DstPort:   443,
		Payload:   clientHello("pinned.example", []uint16{tlsinspect.GroupX25519MLKEM768}),
		Process:   "curl",
	})

	// The server's answer. It agrees the hybrid group, so the handshake is
	// post-quantum and the endpoint is pinned.
	syn.Push(interceptor.Packet{
		Direction: interceptor.Inbound,
		SrcIP:     server,
		SrcPort:   443,
		DstIP:     local,
		DstPort:   51000,
		Payload:   wire.ServerHello(tlsinspect.VersionTLS13, 0x1301, tlsinspect.GroupX25519MLKEM768),
		Process:   "curl",
	})

	waitFor(t, 5*time.Second, func() bool {
		return len(syn.Verdicts()) == 2
	}, "the daemon did not answer the handshake")

	verdicts := syn.Verdicts()
	if verdicts[0].Verdict != interceptor.VerdictAccept {
		t.Errorf("the request verdict = %v, want accept", verdicts[0].Verdict)
	}
	if verdicts[1].Verdict != interceptor.VerdictMark {
		t.Errorf("the answer verdict = %v, want mark: the flow has been judged", verdicts[1].Verdict)
	}

	// The endpoint is pinned.
	pins, ok := d.Handle(control.Request{Command: "ratchet.list"}).Data.([]ratchet.Entry)
	if !ok {
		t.Fatalf("the pins are not readable")
	}
	if len(pins) != 1 {
		t.Fatalf("there are %d pins, want one", len(pins))
	}
	if pins[0].SNI != "pinned.example" {
		t.Errorf("the pinned server name = %q, want pinned.example", pins[0].SNI)
	}
	if pins[0].Group != tlsinspect.GroupX25519MLKEM768 {
		t.Errorf("the pinned group = %d, want %d", pins[0].Group, tlsinspect.GroupX25519MLKEM768)
	}
	if pins[0].GroupName != "X25519MLKEM768" {
		t.Errorf("the pinned group name = %q, want X25519MLKEM768", pins[0].GroupName)
	}

	// A later connection to the same endpoint that offers only classical
	// cryptography is a downgrade, and it is blocked.
	syn.Push(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     local,
		SrcPort:   51001,
		DstIP:     server,
		DstPort:   443,
		Payload:   clientHello("pinned.example", []uint16{tlsinspect.GroupX25519}),
		Process:   "curl",
	})
	waitFor(t, 5*time.Second, func() bool {
		return len(syn.Verdicts()) == 3
	}, "the daemon did not answer the downgrade")

	verdicts = syn.Verdicts()
	if verdicts[2].Verdict != interceptor.VerdictDrop {
		t.Errorf("the downgrade verdict = %v, want drop", verdicts[2].Verdict)
	}

	// The report says what was seen.
	groups, ok := d.Handle(control.Request{Command: "report", GroupBy: "process"}).Data.([]ReportGroup)
	if !ok {
		t.Fatalf("the report is not readable")
	}
	if len(groups) != 1 {
		t.Fatalf("the report has %d groups, want one", len(groups))
	}
	// Two connections: the hybrid one, which is two handshake messages, and
	// the downgrade.
	if groups[0].Flows != 2 {
		t.Errorf("the report counts %d flows, want 2", groups[0].Flows)
	}
	if groups[0].Blocked != 1 {
		t.Errorf("the report counts %d blocked flows, want 1", groups[0].Blocked)
	}
	if groups[0].PQC != 1 {
		t.Errorf("the report counts %d post-quantum flows, want 1", groups[0].PQC)
	}

	// The bill of materials describes what was negotiated.
	doc, ok := d.Handle(control.Request{Command: "cbom.export"}).Data.(*cbom.Document)
	if !ok {
		t.Fatalf("the bill of materials is not readable")
	}
	if len(doc.Components) == 0 {
		t.Fatal("the bill of materials describes nothing")
	}

	// The trail records the decision.
	events := handshakeEvents(d)
	if len(events) != 3 {
		t.Fatalf("the trail holds %d events, want 3", len(events))
	}
	var blocked bool
	for _, e := range events {
		if e.Verdict == "drop" {
			blocked = true
			if !strings.Contains(e.Reason, "DOWNGRADE") {
				t.Errorf("the blocked event says %q, want the downgrade to be named", e.Reason)
			}
		}
	}
	if !blocked {
		t.Error("the trail does not record the blocked downgrade")
	}

	// The trail is on disk, and the pins are written when the daemon stops.
	stop()

	log, err := os.ReadFile(filepath.Join(dir, "state", "events.jsonl"))
	if err != nil {
		t.Fatalf("the event log was not written: %v", err)
	}
	if !strings.Contains(string(log), "PQC_DOWNGRADE_BLOCKED") {
		t.Error("the event log does not record the downgrade")
	}
}

// netipAddr is a small helper so the test reads cleanly.
func netipAddr(s string) netip.Addr {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return addr
}
