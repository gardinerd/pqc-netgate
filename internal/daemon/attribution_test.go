// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/procinfo"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// stubAttributor names a program for the local addresses it is given.
type stubAttributor struct {
	// info is what it answers for every address.
	info procinfo.Info
	// known is the set of local addresses it answers for. An address that is
	// not in it is left unattributed, which is what the operating system
	// does when it cannot place a connection.
	known map[string]bool
}

// Lookup returns the program that owns the local address and port.
func (a *stubAttributor) Lookup(addr netip.Addr, port uint16) (procinfo.Info, bool) {
	if !a.known[addr.String()] {
		return procinfo.Info{}, false
	}
	return a.info, true
}

// newStubAttributor returns an attributor that names one program for the
// given local address.
func newStubAttributor(local netip.Addr, info procinfo.Info) *stubAttributor {
	return &stubAttributor{info: info, known: map[string]bool{local.String(): true}}
}

// attributedDaemon builds a daemon that attributes its flows through the
// given attributor.
func attributedDaemon(t *testing.T, a Attributor) *Daemon {
	t.Helper()
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: synthetic.New(),
		Attributor:  a,
	})
	if err != nil {
		t.Fatalf("the daemon could not be built: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// TestAnOutboundPacketIsAttributedToTheLocalProcess checks that a message
// the host sent is attributed to the program that opened the connection.
func TestAnOutboundPacketIsAttributedToTheLocalProcess(t *testing.T) {
	local := netip.MustParseAddr("10.0.0.5")
	a := newStubAttributor(local, procinfo.Info{PID: 4242, Process: "/usr/bin/curl"})

	d := attributedDaemon(t, a)
	got := d.attribute(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     local,
		SrcPort:   8080,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
	})
	if got.PID != 4242 {
		t.Errorf("the process id is %d, want 4242", got.PID)
	}
	if got.Process != "/usr/bin/curl" {
		t.Errorf("the process is %q, want /usr/bin/curl", got.Process)
	}
}

// TestAnInboundPacketIsAttributedThroughItsDestination checks that a message
// the host received is attributed through the local address it arrived at.
func TestAnInboundPacketIsAttributedThroughItsDestination(t *testing.T) {
	local := netip.MustParseAddr("10.0.0.5")
	a := newStubAttributor(local, procinfo.Info{PID: 4242, Process: "/usr/bin/curl"})

	d := attributedDaemon(t, a)
	got := d.attribute(interceptor.Packet{
		Direction: interceptor.Inbound,
		SrcIP:     netip.MustParseAddr("203.0.113.9"),
		SrcPort:   443,
		DstIP:     local,
		DstPort:   8080,
	})
	if got.PID != 4242 {
		t.Errorf("the process id is %d, want 4242", got.PID)
	}
	if got.Process != "/usr/bin/curl" {
		t.Errorf("the process is %q, want /usr/bin/curl", got.Process)
	}
}

// TestAPacketThatIsNotInTheSocketTableIsLeftUnattributed checks that a
// connection the operating system cannot place is not given to a process.
func TestAPacketThatIsNotInTheSocketTableIsLeftUnattributed(t *testing.T) {
	local := netip.MustParseAddr("10.0.0.5")
	a := newStubAttributor(local, procinfo.Info{PID: 4242, Process: "/usr/bin/curl"})

	d := attributedDaemon(t, a)
	got := d.attribute(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     netip.MustParseAddr("192.0.2.77"),
		SrcPort:   45678,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
	})
	if got.PID != 0 {
		t.Errorf("the process id is %d, want none", got.PID)
	}
	if got.Process != "" {
		t.Errorf("the process is %q, want none", got.Process)
	}
	if got.Unit != "" {
		t.Errorf("the unit is %q, want none", got.Unit)
	}
}

// TestAKnownProcessIsNotLookedUpAgain checks that a process the operating
// system already named is kept as it is.
func TestAKnownProcessIsNotLookedUpAgain(t *testing.T) {
	local := netip.MustParseAddr("10.0.0.5")
	a := newStubAttributor(local, procinfo.Info{PID: 4242, Process: "/usr/bin/curl"})

	d := attributedDaemon(t, a)
	got := d.attribute(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     local,
		SrcPort:   8080,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Process:   "/usr/bin/wget",
		PID:       99,
	})
	if got.Process != "/usr/bin/wget" {
		t.Errorf("the process is %q, want the one the operating system named", got.Process)
	}
	if got.PID != 99 {
		t.Errorf("the process id is %d, want the one the operating system named", got.PID)
	}
}

// TestTheRecordedEventsCarryTheProcess checks that the events the daemon
// writes say which program each flow came from.
func TestTheRecordedEventsCarryTheProcess(t *testing.T) {
	local := netip.MustParseAddr("10.0.0.5")
	a := newStubAttributor(local, procinfo.Info{PID: 4242, Process: "/usr/bin/curl"})

	dir := t.TempDir()
	syn := synthetic.New()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: syn,
		Attributor:  a,
	})
	if err != nil {
		t.Fatalf("the daemon could not be built: %v", err)
	}
	t.Cleanup(func() { d.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	syn.Push(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     local,
		SrcPort:   8080,
		DstIP:     netip.MustParseAddr("203.0.113.9"),
		DstPort:   443,
		Payload:   clientHello("allowed.example", []uint16{tlsinspect.GroupX25519}),
	})

	waitFor(t, 5*time.Second, func() bool { return len(handshakeEvents(d)) > 0 }, "the daemon did not record the handshake")

	events := handshakeEvents(d)
	if events[0].Process != "/usr/bin/curl" {
		t.Errorf("the event names the process %q, want /usr/bin/curl", events[0].Process)
	}
	if events[0].PID != 4242 {
		t.Errorf("the event names the process id %d, want 4242", events[0].PID)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the daemon returned an error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon did not stop when its context was cancelled")
	}
}
