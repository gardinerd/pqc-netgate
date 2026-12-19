// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

func TestStoppingTheDaemonKeepsTheLastEvents(t *testing.T) {
	dir := t.TempDir()
	syn := synthetic.New()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: syn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	const handshakes = 50
	for i := 0; i < handshakes; i++ {
		syn.Push(interceptor.Packet{
			Direction: interceptor.Outbound,
			SrcPort:   uint16(40000 + i),
			DstPort:   443,
			Payload:   clientHello("last.example", []uint16{tlsinspect.GroupX25519}),
		})
	}
	waitFor(t, 5*time.Second, func() bool {
		return len(syn.Verdicts()) == handshakes
	}, "the daemon did not answer every packet")

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon did not stop")
	}

	data, err := os.ReadFile(filepath.Join(dir, "state", "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "last.example"); got != handshakes {
		t.Fatalf("the event log holds %d of the %d handshakes", got, handshakes)
	}
}
