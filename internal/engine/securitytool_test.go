// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// An enforce zone can cut off a security agent. When it does, the event has
// to say so, and the name must not buy the connection an exemption.
func TestARefusedSecurityToolIsLabelled(t *testing.T) {
	compiled, err := policy.CompileBytes([]byte(`
mode = "audit"
[[zones]]
name = "harmless"
action = "enforce"
sni = ["*.cloudsink.net", "*.example"]
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	events, err := telemetry.NewWriter(telemetry.Options{Path: path, Capacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	pins, err := ratchet.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	e := New(Options{Policies: policy.NewStore(compiled), Ratchet: pins, Events: events})
	e.Start()
	for i, sni := range []string{"agent.cloudsink.net", "shop.example"} {
		d, ok := e.Submit(Packet{
			Direction: tlsinspect.Outbound,
			SrcIP:     netip.MustParseAddr("192.0.2.1"),
			SrcPort:   uint16(40000 + i),
			DstIP:     netip.MustParseAddr("203.0.113.7"),
			DstPort:   443,
			Payload:   clientHello(sni, []uint16{0x001d}),
		})
		if !ok || d.Verdict != VerdictDrop {
			t.Fatalf("%s: verdict %v, want drop", sni, d.Verdict)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); events.Written() < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d events were written, want 2", events.Written())
		}
	}
	e.Stop()
	if err := events.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := map[string]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var ev telemetry.Event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		got[ev.SNI] = ev.SecurityTool
	}
	if got["agent.cloudsink.net"] != "CrowdStrike Falcon" {
		t.Errorf("the refused agent is labelled %q", got["agent.cloudsink.net"])
	}
	if label, seen := got["shop.example"]; !seen || label != "" {
		t.Errorf("an ordinary refusal: seen %v, label %q", seen, label)
	}
}
