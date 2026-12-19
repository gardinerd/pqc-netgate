// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

// fakeSession is a diversion handle that hands over the packets it was given.
type fakeSession struct {
	mu      sync.Mutex
	packets [][]byte
	// params are the queue bounds the handle was given.
	params map[uint32]uint64
	// closed says whether the handle has been released.
	closed bool
	// stopped says whether the handle has been stopped reading.
	stopped bool
	// refuseQueue says the handle refuses to have its queue set.
	refuseQueue bool
	// sent is closed when the handle is shut down, so that a blocked read
	// returns.
	sent chan struct{}
	once sync.Once
}

// newFakeSession returns a handle that hands over the given packets.
func newFakeSession(packets ...[]byte) *fakeSession {
	return &fakeSession{packets: packets, params: map[uint32]uint64{}, sent: make(chan struct{})}
}

// recv returns the next packet.
func (s *fakeSession) recv() ([]byte, error) {
	s.mu.Lock()
	if len(s.packets) == 0 {
		s.mu.Unlock()
		<-s.sent
		return nil, errClosed
	}
	packet := s.packets[0]
	s.packets = s.packets[1:]
	s.mu.Unlock()
	return packet, nil
}

// setParam records a queue bound.
func (s *fakeSession) setParam(param uint32, value uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuseQueue {
		return errFakeClosed{}
	}
	s.params[param] = value
	return nil
}

// shutdown stops the handle reading.
func (s *fakeSession) shutdown() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.once.Do(func() { close(s.sent) })
}

// close releases the handle.
func (s *fakeSession) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.once.Do(func() { close(s.sent) })
}

// fakeDiverter opens handles that hand over the packets it was given.
type fakeDiverter struct {
	mu       sync.Mutex
	sessions []*fakeSession
	// filters are the expressions the handles were opened with.
	filters []string
	// fail is the error the diverter refuses with, when it refuses.
	fail error
	// failQueue says the handle refuses to have its queue set.
	failQueue bool
}

// open opens a handle.
func (d *fakeDiverter) open(filter string) (session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail != nil {
		return nil, d.fail
	}
	d.filters = append(d.filters, filter)
	s := newFakeSession()
	d.sessions = append(d.sessions, s)
	if d.failQueue {
		s.refuseQueue = true
	}
	return s, nil
}

// errClosed says a handle has nothing more to give.
var errClosed = errFakeClosed{}

type errFakeClosed struct{}

func (errFakeClosed) Error() string { return "the handle was shut down" }

// attach attaches the interceptor to a diverter that hands over the given
// packets.
//
// It does what the interceptor's own attach does, so that the paths under
// test are the ones the daemon takes.
func attach(t *testing.T, i *Interceptor, d *fakeDiverter) {
	t.Helper()
	i.mu.Lock()
	i.diverter = d
	i.mu.Unlock()
	for n, filter := range i.filters() {
		h, err := d.open(filter)
		if err != nil {
			t.Fatalf("the handle could not be opened: %v", err)
		}
		if err := h.setParam(paramQueueLength, uint64(i.opts.QueueLength)); err != nil {
			t.Fatalf("the queue length could not be set: %v", err)
		}
		i.handles[n] = h
	}
	i.mu.Lock()
	i.attached = true
	i.mu.Unlock()
}

func TestTheInterceptorReadsTheHandshakes(t *testing.T) {
	i := New(Options{})
	d := &fakeDiverter{}
	attach(t, i, d)

	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.7")
	client := ipv4TCP(src, dst, 51000, 443, 1000, 0x18,
		handshake(handshakeClientHello, []byte("the client hello")))
	server := ipv4TCP(dst, src, 443, 51000, 5000, 0x18,
		handshake(handshakeServerHello, []byte("the server hello")))

	d.sessions[0].packets = [][]byte{client}
	d.sessions[1].packets = [][]byte{server}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	packets := i.Packets(ctx)

	// The two directions are read at the same time, so the two messages
	// arrive in whichever order the reads happen to finish.
	got := map[interceptor.Direction]interceptor.Packet{}
	for n := 0; n < 2; n++ {
		select {
		case packet := <-packets:
			got[packet.Direction] = packet
		case <-time.After(10 * time.Second):
			t.Fatal("the handshake messages did not arrive")
		}
	}

	outbound, ok := got[interceptor.Outbound]
	if !ok {
		t.Fatal("the client's hello did not arrive")
	}
	if outbound.SrcIP != src || outbound.DstPort != 443 {
		t.Errorf("the packet is %v:%d to %v:%d", outbound.SrcIP, outbound.SrcPort, outbound.DstIP, outbound.DstPort)
	}

	inbound, ok := got[interceptor.Inbound]
	if !ok {
		t.Fatal("the server's hello did not arrive")
	}
	if inbound.SrcIP != dst || inbound.DstPort != 51000 {
		t.Errorf("the packet is %v:%d to %v:%d", inbound.SrcIP, inbound.SrcPort, inbound.DstIP, inbound.DstPort)
	}
}

func TestTheInterceptorOpensOneHandleForEachDirection(t *testing.T) {
	i := New(Options{Ports: []uint16{443}})
	d := &fakeDiverter{}
	attach(t, i, d)

	if len(d.filters) != 2 {
		t.Fatalf("the diverter opened %d handles, want 2", len(d.filters))
	}
	if !contains(d.filters[0], "outbound") {
		t.Errorf("the first filter is %q, want it to select the traffic the host sends", d.filters[0])
	}
	if !contains(d.filters[1], "inbound") {
		t.Errorf("the second filter is %q, want it to select the traffic the host receives", d.filters[1])
	}
}

func TestTheInterceptorClosesTheHandlesWhenItCannotOpenOne(t *testing.T) {
	i := New(Options{})
	d := &fakeDiverter{fail: errFakeClosed{}}

	if err := i.attachTo(d); err == nil {
		t.Fatal("the attach succeeded although the diverter refused")
	}
	for n := range i.handles {
		if i.handles[n] != nil {
			t.Errorf("the handle %d was left open", n)
		}
	}
}

func TestTheInterceptorClosesTheHandlesWhenTheQueueCannotBeSet(t *testing.T) {
	i := New(Options{})
	d := &fakeDiverter{failQueue: true}

	if err := i.attachTo(d); err == nil {
		t.Fatal("the attach succeeded although the queue could not be set")
	}
	for n := range i.handles {
		if i.handles[n] != nil {
			t.Errorf("the handle %d was left open", n)
		}
	}
}

func TestTheInterceptorClosesTheHandlesWhenItIsDetached(t *testing.T) {
	i := New(Options{})
	d := &fakeDiverter{}
	attach(t, i, d)

	if err := i.Detach(context.Background()); err != nil {
		t.Fatalf("Detach returned %v", err)
	}
	for n, s := range i.handles {
		if s != nil {
			t.Errorf("the handle %d was left open", n)
		}
	}
	// Detaching twice is harmless.
	if err := i.Detach(context.Background()); err != nil {
		t.Fatalf("the second Detach returned %v", err)
	}
}

func TestTheInterceptorGivesTheQueueItsLength(t *testing.T) {
	i := New(Options{QueueLength: 512})
	d := &fakeDiverter{}
	attach(t, i, d)

	for n, s := range i.handles {
		session, ok := s.(*fakeSession)
		if !ok {
			continue
		}
		if got := session.params[paramQueueLength]; got != 512 {
			t.Errorf("the handle %d has a queue length of %d, want 512", n, got)
		}
	}
}

// contains says whether a string holds another.
func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (haystack == needle || indexOf(haystack, needle) >= 0)
}

// indexOf says where a string holds another.
func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
