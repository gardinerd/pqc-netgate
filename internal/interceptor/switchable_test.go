// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package interceptor

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fake struct {
	monitor    bool
	failAttach bool
	mu         sync.Mutex
	attached   bool
	verdicts   []any
	in         chan Packet
}

func (f *fake) Attach(context.Context) error {
	if f.failAttach {
		return errors.New("no")
	}
	f.mu.Lock()
	f.attached = true
	f.mu.Unlock()
	return nil
}
func (f *fake) Detach(context.Context) error {
	f.mu.Lock()
	f.attached = false
	f.mu.Unlock()
	return nil
}
func (f *fake) Packets(context.Context) <-chan Packet { return f.in }
func (f *fake) Describe() []string                    { return nil }
func (f *fake) Verdict(_ context.Context, p Packet, _ Verdict) error {
	f.mu.Lock()
	f.verdicts = append(f.verdicts, p.Handle)
	f.mu.Unlock()
	return nil
}

func TestSwitchable(t *testing.T) {
	var built []*fake
	fail := false
	s := NewSwitchable(func(monitor bool) Interceptor {
		f := &fake{monitor: monitor, failAttach: fail && monitor, in: make(chan Packet, 1)}
		built = append(built, f)
		return f
	})
	ctx := context.Background()
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	out := s.Packets(ctx)
	receive := func(from *fake, handle string) Packet {
		t.Helper()
		from.in <- Packet{Handle: handle}
		select {
		case p := <-out:
			return p
		case <-time.After(2 * time.Second):
			t.Fatal("no packet arrived")
		}
		return Packet{}
	}
	p := receive(built[0], "one")
	if err := s.Verdict(ctx, p, VerdictAccept); err != nil || built[0].verdicts[0] != "one" {
		t.Fatalf("the verdict did not reach the owner: %v %v", err, built[0].verdicts)
	}

	if err := s.SetMonitor(true); err != nil {
		t.Fatal(err)
	}
	if built[0].attached || !built[1].attached || !built[1].monitor {
		t.Fatal("switching to monitor did not swap the implementations")
	}
	receive(built[1], "two")

	if err := s.SetMonitor(false); err != nil {
		t.Fatal(err)
	}
	fail = true
	if err := s.SetMonitor(true); err == nil {
		t.Fatal("a switch that could not attach reported success")
	}
	last := built[len(built)-1]
	if last.monitor || !last.attached {
		t.Fatal("a failed switch did not put the old mode back")
	}
	receive(last, "three")
	if err := s.Detach(ctx); err != nil {
		t.Fatal(err)
	}
}

// plain implements only what every interceptor must.
type plain struct {
	in        chan Packet
	attachErr error
	detachErr error
	verdicts  int
}

func (p *plain) Attach(context.Context) error          { return p.attachErr }
func (p *plain) Detach(context.Context) error          { return p.detachErr }
func (p *plain) Packets(context.Context) <-chan Packet { return p.in }
func (p *plain) Describe() []string                    { return []string{"plain"} }
func (p *plain) Verdict(context.Context, Packet, Verdict) error {
	p.verdicts++
	return nil
}

// capable implements the optional interfaces as well.
type capable struct {
	plain
	drift      chan error
	ports      []Ports
	portsErr   error
	restored   int
	remembered int
}

func (c *capable) SetPorts(p Ports) error {
	if c.portsErr != nil {
		return c.portsErr
	}
	c.ports = append(c.ports, p)
	return nil
}
func (c *capable) Drift() <-chan error { return c.drift }
func (c *capable) Restore() error      { c.restored++; return nil }
func (c *capable) Complete() bool      { return false }
func (c *capable) Reason() string      { return "only watching" }
func (c *capable) RememberFlow(netip.Addr, uint16, netip.Addr, uint16) error {
	c.remembered++
	return nil
}

func TestSwitchablePassesOnTheOptionalCalls(t *testing.T) {
	c := &capable{}
	s := NewSwitchable(func(bool) Interceptor { return c })
	if got := s.Describe(); len(got) != 1 || got[0] != "plain" {
		t.Fatalf("describe: %v", got)
	}
	if s.Complete() || s.Reason() != "only watching" {
		t.Fatal("coverage was not passed on")
	}
	if err := s.Restore(); err != nil || c.restored != 1 {
		t.Fatalf("restore: %v, %d", err, c.restored)
	}
	a := netip.MustParseAddr("192.0.2.1")
	if err := s.RememberFlow(a, 1, a, 2); err != nil || c.remembered != 1 {
		t.Fatalf("remember: %v, %d", err, c.remembered)
	}
	if err := s.Verdict(context.Background(), Packet{}, VerdictAccept); err != nil || c.verdicts != 1 {
		t.Fatalf("a verdict on a packet with no owner: %v, %d", err, c.verdicts)
	}
}

func TestSwitchableWithoutTheOptionalInterfaces(t *testing.T) {
	s := NewSwitchable(func(bool) Interceptor { return &plain{} })
	a := netip.MustParseAddr("192.0.2.1")
	if !s.Complete() || s.Reason() != "" || s.Restore() != nil || s.RememberFlow(a, 1, a, 2) != nil {
		t.Fatal("an interceptor with none of the optional interfaces got the wrong defaults")
	}
	if err := s.SetPorts(DefaultPorts()); err != nil {
		t.Fatal(err)
	}
}

func TestSwitchablePortsFollowTheMode(t *testing.T) {
	built := map[bool]*capable{false: {}, true: {}}
	s := NewSwitchable(func(monitor bool) Interceptor { return built[monitor] })
	if err := s.SetPorts(DefaultPorts()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMonitor(true); err != nil {
		t.Fatal(err)
	}
	if len(built[true].ports) != 1 || !built[true].ports[0].Equal(DefaultPorts()) {
		t.Fatalf("the new mode was given %v", built[true].ports)
	}

	refused := errors.New("no")
	built[false].portsErr = refused
	if err := s.SetMonitor(false); !errors.Is(err, refused) {
		t.Fatalf("a mode that cannot take the ports: %v", err)
	}
	built[true].portsErr = refused
	if err := s.SetPorts(Ports{TLS: []uint16{1}}); !errors.Is(err, refused) {
		t.Fatalf("ports the current mode refuses: %v", err)
	}
}

func TestSwitchableFailures(t *testing.T) {
	broken := errors.New("broken")

	s := NewSwitchable(func(bool) Interceptor { return &plain{attachErr: broken} })
	if err := s.Attach(context.Background()); !errors.Is(err, broken) {
		t.Fatalf("attach: %v", err)
	}

	s = NewSwitchable(func(bool) Interceptor { return &plain{detachErr: broken} })
	if err := s.Attach(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMonitor(true); !errors.Is(err, broken) {
		t.Fatalf("a mode that cannot be left: %v", err)
	}

	var restored *capable
	s = NewSwitchable(func(monitor bool) Interceptor {
		if monitor {
			return &plain{attachErr: broken}
		}
		restored = &capable{}
		return restored
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.SetPorts(DefaultPorts()); err != nil {
		t.Fatal(err)
	}
	s.Packets(ctx)
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	first := restored
	if err := s.SetMonitor(true); !errors.Is(err, broken) {
		t.Fatalf("a mode that cannot be entered: %v", err)
	}
	if restored == first || s.inUse() != Interceptor(restored) || len(restored.ports) != 1 {
		t.Fatal("the previous mode was not put back with its ports")
	}
	if err := s.Detach(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSwitchableReportsDrift(t *testing.T) {
	c := &capable{drift: make(chan error)}
	s := NewSwitchable(func(bool) Interceptor { return c })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	s.Packets(ctx)
	flushed := errors.New("flushed")
	select {
	case c.drift <- flushed:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing is listening for drift")
	}
	select {
	case err := <-s.Drift():
		if !errors.Is(err, flushed) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the drift was not passed on")
	}
	close(c.drift)
	if err := s.Detach(ctx); err != nil {
		t.Fatal(err)
	}
}
