// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package interceptor

import (
	"context"
	"net/netip"
	"slices"
	"sync"
)

// Monitorable is implemented by interceptors that can switch between sitting
// in the packet path and only reading a copy of the traffic.
type Monitorable interface {
	SetMonitor(on bool) error
}

// Switchable is an interceptor that uses one implementation while the daemon
// is in the packet path and another while it is only watching.
type Switchable struct {
	build func(monitor bool) Interceptor
	out   chan Packet
	drift chan error

	mu       sync.Mutex
	monitor  bool
	current  Interceptor
	ports    *Ports
	pinned   []netip.Addr
	attached bool
	ctx      context.Context
	cancel   context.CancelFunc
	pump     sync.WaitGroup
}

// NewSwitchable returns an interceptor that calls build for the
// implementation to use in each mode.
func NewSwitchable(build func(monitor bool) Interceptor) *Switchable {
	return &Switchable{build: build, current: build(false), out: make(chan Packet, 1024), drift: make(chan error, 1)}
}

// owned is the handle of a packet, with the implementation that has to be
// given its verdict.
type owned struct {
	owner  Interceptor
	handle any
}

// Attach installs the implementation for the current mode.
func (s *Switchable) Attach(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.current.Attach(ctx); err != nil {
		return err
	}
	s.attached = true
	if s.ctx != nil {
		s.startLocked()
	}
	return nil
}

// Packets yields the packets of whichever implementation is in use.
func (s *Switchable) Packets(ctx context.Context) <-chan Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		s.ctx = ctx
		if s.attached {
			s.startLocked()
		}
	}
	return s.out
}

func (s *Switchable) startLocked() {
	ctx, cancel := context.WithCancel(s.ctx)
	s.cancel = cancel
	owner := s.current
	in := owner.Packets(ctx)
	var drift <-chan error
	if n, ok := owner.(Notifier); ok {
		drift = n.Drift()
	}
	s.pump.Add(1)
	go func() {
		defer s.pump.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case err, open := <-drift:
				if !open {
					drift = nil
					continue
				}
				select {
				case s.drift <- err:
				default:
				}
			case p, open := <-in:
				if !open {
					return
				}
				p.Handle = owned{owner, p.Handle}
				select {
				case s.out <- p:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
}

// SetMonitor changes mode. When the daemon is running, the rules of the old
// mode are removed and those of the new one installed.
func (s *Switchable) SetMonitor(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if on == s.monitor {
		return nil
	}
	next := s.build(on)
	if c, ok := next.(Configurable); ok && s.ports != nil {
		if err := c.SetPorts(*s.ports); err != nil {
			return err
		}
	}
	if c, ok := next.(PinnedCapable); ok && s.pinned != nil {
		_ = c.SetPinned(s.pinned)
	}
	if !s.attached {
		s.current, s.monitor = next, on
		return nil
	}
	if s.cancel != nil {
		s.cancel()
		s.pump.Wait()
	}
	ctx := context.Background()
	if err := s.current.Detach(ctx); err != nil {
		return err
	}
	if err := next.Attach(ctx); err != nil {
		// The old mode is put back, so that a failed switch does not leave
		// the daemon seeing nothing.
		previous := s.build(s.monitor)
		if c, ok := previous.(Configurable); ok && s.ports != nil {
			_ = c.SetPorts(*s.ports)
		}
		if c, ok := previous.(PinnedCapable); ok && s.pinned != nil {
			_ = c.SetPinned(s.pinned)
		}
		if previous.Attach(ctx) == nil {
			s.current = previous
			if s.ctx != nil {
				s.startLocked()
			}
		}
		return err
	}
	s.current, s.monitor = next, on
	if s.ctx != nil {
		s.startLocked()
	}
	return nil
}

func (s *Switchable) inUse() Interceptor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

// Verdict gives a decision to the implementation the packet came from.
func (s *Switchable) Verdict(ctx context.Context, p Packet, v Verdict) error {
	if o, ok := p.Handle.(owned); ok {
		p.Handle = o.handle
		return o.owner.Verdict(ctx, p, v)
	}
	return s.inUse().Verdict(ctx, p, v)
}

// Leave stops the interceptor in use for good, leaving behind what keeps the
// zones that fail closed shut, where it can.
func (s *Switchable) Leave(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.pump.Wait()
		s.cancel = nil
	}
	s.attached = false
	return Leave(ctx, s.current)
}

// Detach removes whatever is installed.
func (s *Switchable) Detach(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.pump.Wait()
		s.cancel = nil
	}
	s.attached = false
	return s.current.Detach(ctx)
}

// Describe explains what is installed.
func (s *Switchable) Describe() []string { return s.inUse().Describe() }

// FailsClosed says whether the implementation in use can keep a packet from
// passing while the daemon is not answering. Reading a copy of the traffic
// cannot.
func (s *Switchable) FailsClosed() bool {
	c, ok := s.inUse().(FailClosedCapable)
	return ok && c.FailsClosed()
}

// FailsClosedPinned says whether the implementation in use can hold individual
// addresses while the daemon is not answering.
func (s *Switchable) FailsClosedPinned() bool {
	c, ok := s.inUse().(PinnedCapable)
	return ok && c.FailsClosedPinned()
}

// SetPinned gives the addresses to hold to the implementation in use, and to
// the one that follows it if the mode changes.
func (s *Switchable) SetPinned(addrs []netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pinned = slices.Clone(addrs)
	if c, ok := s.current.(PinnedCapable); ok {
		return c.SetPinned(addrs)
	}
	return nil
}

// FailClosedReason says why the implementation in use cannot do that.
func (s *Switchable) FailClosedReason() string {
	if r, ok := s.inUse().(FailClosedReasoner); ok {
		if reason := r.FailClosedReason(); reason != "" {
			return reason
		}
	}
	return "the daemon is only watching the traffic and is not in the packet path"
}

// SetPorts sets the inspected ports, for this mode and any later one.
func (s *Switchable) SetPorts(ports Ports) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.current.(Configurable); ok {
		if err := c.SetPorts(ports); err != nil {
			return err
		}
	}
	s.ports = &ports
	return nil
}

// Drift reports that the rules were changed underneath the daemon.
func (s *Switchable) Drift() <-chan error { return s.drift }

// Restore reinstalls the rules, where the current mode has any.
func (s *Switchable) Restore() error {
	if r, ok := s.inUse().(Restorer); ok {
		return r.Restore()
	}
	return nil
}

// RememberFlow passes a judged flow on to implementations that keep one.
func (s *Switchable) RememberFlow(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) error {
	if r, ok := s.inUse().(FlowRememberer); ok {
		return r.RememberFlow(src, srcPort, dst, dstPort)
	}
	return nil
}

// Complete reports whether the interception covers the whole host.
func (s *Switchable) Complete() bool {
	if c, ok := s.inUse().(Coverage); ok {
		return c.Complete()
	}
	return true
}

// Reason explains why the interception is not complete.
func (s *Switchable) Reason() string {
	if c, ok := s.inUse().(Coverage); ok {
		return c.Reason()
	}
	return ""
}
