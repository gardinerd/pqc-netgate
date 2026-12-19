// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

// holdFake is a diversion handle that records what was put back on its way.
type holdFake struct {
	mu   sync.Mutex
	sent [][]byte
	// resets are the TCP resets that were injected, with their addresses.
	resets []heldPacket
	in     chan []byte
	done   chan struct{}
	once   sync.Once
	fail   bool
}

func newHoldFake() *holdFake {
	return &holdFake{in: make(chan []byte, 16), done: make(chan struct{})}
}

func (f *holdFake) recvHeld() ([]byte, []byte, error) {
	select {
	case d := <-f.in:
		return d, driverAddr(d), nil
	case <-f.done:
		return nil, nil, errors.New("shut down")
	}
}

func (f *holdFake) send(data, addr []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("the driver refused")
	}
	if len(data) == 40 && data[0] == 0x45 && data[33] == 0x14 {
		f.resets = append(f.resets, heldPacket{data: data, addr: addr})
		return nil
	}
	f.sent = append(f.sent, data)
	return nil
}

func (f *holdFake) setParam(uint32, uint64) error { return nil }
func (f *holdFake) shutdown()                     { f.once.Do(func() { close(f.done) }) }
func (f *holdFake) close()                        { f.shutdown() }

func (f *holdFake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func (f *holdFake) resetCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.resets)
}

// driverAddr is the address the driver would attach to a segment: outbound
// when it is addressed to port 443.
func driverAddr(segment []byte) []byte {
	addr := make([]byte, 80)
	if len(segment) >= 24 && segment[22] == 0x01 && segment[23] == 0xbb {
		addr[10] = 0x02
	}
	return addr
}

var (
	clientAddr = netip.MustParseAddr("192.0.2.10")
	serverAddr = netip.MustParseAddr("198.51.100.7")
)

// clientHelloSegment is the segment that opens a client hello.
func clientHelloSegment(seq uint32) []byte {
	return ipv4TCP(clientAddr, serverAddr, 51000, 443, seq, 0x18,
		[]byte{0x16, 0x03, 0x01, 0x05, 0x00, 0x01, 0x00, 0x04, 0xfc})
}

// serverHelloSegment is the segment that opens a server hello.
func serverHelloSegment(seq uint32) []byte {
	return ipv4TCP(serverAddr, clientAddr, 443, 51000, seq, 0x18,
		[]byte{0x16, 0x03, 0x03, 0x04, 0x00, 0x02, 0x00, 0x04, 0x00})
}

func testEnforcer() (*enforcer, *holdFake, *time.Time) {
	f := newHoldFake()
	e := newEnforcer(f, []uint16{443, 8443})
	now := time.Unix(1000, 0)
	e.now = func() time.Time { return now }
	return e, f, &now
}

func clientKey(seq uint32) holdKey {
	return makeKey(interceptor.Outbound, clientAddr, 51000, serverAddr, 443, seq)
}

func TestAHelloIsHeldUntilTheVerdict(t *testing.T) {
	e, f, _ := testEnforcer()
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	if f.count() != 0 {
		t.Fatal("the hello went on its way before it was judged")
	}
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictAccept)
	if f.count() != 1 {
		t.Fatalf("%d segments were sent, want the held one", f.count())
	}
}

func TestADroppedHelloIsNeverSent(t *testing.T) {
	e, f, _ := testEnforcer()
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictDrop)
	if f.count() != 0 {
		t.Fatal("a refused hello was sent")
	}
}

func TestTheSegmentSentAgainFindsTheVerdict(t *testing.T) {
	e, f, _ := testEnforcer()
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictDrop)
	// The client sends the segment again after its timer runs out.
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	if f.count() != 0 {
		t.Fatal("a refused hello got through when it was sent again")
	}

	e.receive(clientHelloSegment(5001), driverAddr(clientHelloSegment(5001)))
	e.verdict(holdRef{clientKey(5001)}, interceptor.VerdictAccept)
	before := f.count()
	e.receive(clientHelloSegment(5001), driverAddr(clientHelloSegment(5001)))
	if f.count() != before+1 {
		t.Fatal("an accepted hello was not let through when it was sent again")
	}
}

func TestAVerdictThatArrivesFirstIsKept(t *testing.T) {
	e, f, _ := testEnforcer()
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictAccept)
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	if f.count() != 1 {
		t.Fatalf("%d segments were sent, want 1: the verdict was already known", f.count())
	}
}

func TestAMarkIsAnAccept(t *testing.T) {
	e, f, _ := testEnforcer()
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictMark)
	if f.count() != 1 {
		t.Fatal("a marked hello was not sent")
	}
}

func TestAServerHelloIsHeldToo(t *testing.T) {
	e, f, _ := testEnforcer()
	e.receive(serverHelloSegment(9001), driverAddr(serverHelloSegment(9001)))
	if f.count() != 0 {
		t.Fatal("the server hello went on its way before it was judged")
	}
	key := makeKey(interceptor.Inbound, serverAddr, 443, clientAddr, 51000, 9001)
	e.verdict(holdRef{key}, interceptor.VerdictDrop)
	if f.count() != 0 {
		t.Fatal("a refused server hello was sent")
	}
}

func TestOtherSegmentsGoStraightThrough(t *testing.T) {
	e, f, _ := testEnforcer()
	cases := map[string][]byte{
		"an acknowledgement":      ipv4TCP(clientAddr, serverAddr, 51000, 443, 1, 0x10, nil),
		"application data":        ipv4TCP(clientAddr, serverAddr, 51000, 443, 1, 0x18, []byte{0x17, 3, 3, 0, 4, 1, 2, 3, 4}),
		"a hello on another port": ipv4TCP(clientAddr, serverAddr, 51000, 25, 1, 0x18, []byte{0x16, 3, 1, 0, 4, 1, 0, 0, 0}),
		"a certificate":           ipv4TCP(serverAddr, clientAddr, 443, 51000, 1, 0x18, []byte{0x16, 3, 3, 0, 4, 11, 0, 0, 0}),
		"something unreadable":    {0x01, 0x02},
	}
	n := 0
	for name, packet := range cases {
		e.receive(packet, nil)
		n++
		if f.count() != n {
			t.Fatalf("%s was held, want it sent at once", name)
		}
	}
}

func TestAHelloThatWaitsTooLongIsReleased(t *testing.T) {
	e, f, now := testEnforcer()
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	*now = now.Add(holdTimeout / 2)
	e.sweep()
	if f.count() != 0 {
		t.Fatal("a young hello was released")
	}
	*now = now.Add(holdTimeout)
	e.sweep()
	if f.count() != 1 {
		t.Fatalf("%d segments were sent, want the held one: the daemon fails open", f.count())
	}
	// And the segment sent again is let through, not held again.
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	if f.count() != 2 {
		t.Fatal("the segment sent again was held after a timeout")
	}
}

func TestOldVerdictsAreForgotten(t *testing.T) {
	e, _, now := testEnforcer()
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictDrop)
	*now = now.Add(decidedTTL + time.Second)
	e.sweep()
	if e.holder.size() != 0 {
		t.Fatalf("%d verdicts are still kept", e.holder.size())
	}
}

func TestTheTableIsBounded(t *testing.T) {
	e, f, _ := testEnforcer()
	for n := 0; n < maxHolds+10; n++ {
		e.receive(clientHelloSegment(uint32(1000+n)), nil)
	}
	if e.holder.size() > maxHolds {
		t.Fatalf("%d handshakes are kept, want at most %d", e.holder.size(), maxHolds)
	}
	if f.count() != 10 {
		t.Fatalf("%d segments were let through when the table was full, want 10", f.count())
	}
}

func TestStoppingReleasesEverythingHeld(t *testing.T) {
	e, f, _ := testEnforcer()
	e.start(t.Context())
	f.in <- clientHelloSegment(1001)
	f.in <- clientHelloSegment(2001)
	deadline := time.Now().Add(2 * time.Second)
	for e.holder.size() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	e.stop()
	if f.count() != 2 {
		t.Fatalf("%d segments were sent on stopping, want both: the daemon leaving must not strand a connection", f.count())
	}
	e.stop()
}

func TestAFailedSendIsCounted(t *testing.T) {
	e, f, _ := testEnforcer()
	f.fail = true
	e.receive(ipv4TCP(clientAddr, serverAddr, 51000, 443, 1, 0x10, nil), nil)
	if e.errs != 1 {
		t.Fatalf("%d failed sends were counted, want 1", e.errs)
	}
}

func TestTheFilterHoldsOnlyTheOpeningOfAHello(t *testing.T) {
	filter := holdFilter([]uint16{443, 8443})
	for _, want := range []string{
		"outbound", "inbound",
		"tcp.DstPort == 443", "tcp.DstPort == 8443",
		"tcp.SrcPort == 443", "tcp.SrcPort == 8443",
		"tcp.Payload[0] == 0x16", "tcp.Payload[5] == 0x01", "tcp.Payload[5] == 0x02",
	} {
		if !strings.Contains(filter, want) {
			t.Fatalf("the filter %q does not say %q", filter, want)
		}
	}
}

// wiredDiverter opens the handles of a whole interceptor: two that read,
// preloaded with the segments of the hello, and one that holds.
type wiredDiverter struct {
	mu      sync.Mutex
	reads   [][][]byte
	opened  int
	hold    *holdFake
	quic    *holdFake
	holdErr error
}

func (d *wiredDiverter) open(filter string) (session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var packets [][]byte
	if d.opened < len(d.reads) {
		packets = d.reads[d.opened]
	}
	d.opened++
	return newFakeSession(packets...), nil
}

func (d *wiredDiverter) openHold(filter string) (holdSession, error) {
	if d.holdErr != nil {
		return nil, d.holdErr
	}
	if strings.Contains(filter, "udp") {
		if d.quic == nil {
			d.quic = newHoldFake()
		}
		return d.quic, nil
	}
	return d.hold, nil
}

// plainDiverter cannot hold packets.
type plainDiverter struct{ fakeDiverter }

// helloRecord is a whole client hello as it travels in one segment.
func helloRecord() []byte {
	return handshake(handshakeClientHello, make([]byte, 40))
}

// runWired runs a client hello through a whole interceptor and returns what
// the daemon would be handed, with the hold handle that holds the segment.
func runWired(t *testing.T, opts Options) (*Interceptor, *holdFake, *interceptor.Packet) {
	t.Helper()
	segment := ipv4TCP(clientAddr, serverAddr, 51000, 443, 1001, 0x18, helloRecord())
	hold := newHoldFake()
	d := &wiredDiverter{reads: [][][]byte{{segment}, nil}, hold: hold}
	opts.Ports = []uint16{443}
	i := New(opts)
	if err := i.attachTo(d); err != nil {
		t.Fatalf("attach returned %v", err)
	}
	ctx := t.Context()
	ch := i.Packets(ctx)
	hold.in <- segment

	select {
	case p := <-ch:
		return i, hold, &p
	case <-time.After(3 * time.Second):
		t.Fatal("the daemon was not handed the hello")
	}
	return nil, nil, nil
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAWholeHelloIsHeldJudgedAndSentOn(t *testing.T) {
	i, hold, p := runWired(t, Options{})
	defer func() { _ = i.Detach(t.Context()) }()
	if p.Handle == nil {
		t.Fatal("the packet carries nothing to find the held segment by")
	}
	if err := i.Verdict(t.Context(), *p, interceptor.VerdictAccept); err != nil {
		t.Fatalf("Verdict returned %v", err)
	}
	waitFor(t, "the held hello to be sent", func() bool { return hold.count() == 1 })
}

func TestAWholeHelloThatIsRefusedIsNeverSent(t *testing.T) {
	i, hold, p := runWired(t, Options{})
	defer func() { _ = i.Detach(t.Context()) }()
	_ = i.Verdict(t.Context(), *p, interceptor.VerdictDrop)
	waitFor(t, "the segment to be held", func() bool { return i.holdingEnforcer().holder.size() == 1 })
	time.Sleep(100 * time.Millisecond)
	if hold.count() != 0 {
		t.Fatal("a refused hello was sent")
	}
	// The client sends it again and it is refused again.
	hold.in <- ipv4TCP(clientAddr, serverAddr, 51000, 443, 1001, 0x18, helloRecord())
	time.Sleep(100 * time.Millisecond)
	if hold.count() != 0 {
		t.Fatal("a refused hello got through when it was sent again")
	}
}

func TestDetachingSendsOnWhatIsHeld(t *testing.T) {
	i, hold, _ := runWired(t, Options{})
	waitFor(t, "the segment to be held", func() bool { return i.holdingEnforcer().holder.size() == 1 })
	_ = i.Detach(t.Context())
	if hold.count() != 1 {
		t.Fatalf("%d segments were sent on detaching, want the held one", hold.count())
	}
}

func TestObservingOnlyNeverHolds(t *testing.T) {
	segment := ipv4TCP(clientAddr, serverAddr, 51000, 443, 1001, 0x18, helloRecord())
	d := &wiredDiverter{reads: [][][]byte{{segment}, nil}, hold: newHoldFake()}
	i := New(Options{Ports: []uint16{443}, ObserveOnly: true})
	if err := i.attachTo(d); err != nil {
		t.Fatalf("attach returned %v", err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	if i.holdingEnforcer() != nil {
		t.Fatal("the daemon holds packets although it was asked only to observe")
	}
	if i.Complete() {
		t.Fatal("an observing daemon says its interception is complete")
	}
	ch := i.Packets(t.Context())
	select {
	case p := <-ch:
		if p.Handle != nil {
			t.Fatal("an observing daemon gave the packet a hold key")
		}
		if err := i.Verdict(t.Context(), p, interceptor.VerdictDrop); err != nil {
			t.Fatalf("Verdict returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the daemon was not handed the hello")
	}
}

func TestADriverThatCannotHoldFallsBackToObserving(t *testing.T) {
	for name, d := range map[string]diverter{
		"the driver refuses":     &wiredDiverter{reads: [][][]byte{nil, nil}, holdErr: errors.New("cannot open")},
		"the driver cannot hold": &plainDiverter{},
	} {
		i := New(Options{})
		if err := i.attachTo(d); err != nil {
			t.Fatalf("%s: attach returned %v", name, err)
		}
		if i.holdingEnforcer() != nil || i.Complete() {
			t.Fatalf("%s: the daemon says it holds packets", name)
		}
		if i.holdNote == "" || !strings.Contains(i.Reason(), i.holdNote) {
			t.Fatalf("%s: the reason %q does not say why", name, i.Reason())
		}
		_ = i.Detach(t.Context())
	}
}

func TestAHoldingDaemonSaysItIsComplete(t *testing.T) {
	i, _, _ := runWired(t, Options{})
	defer func() { _ = i.Detach(t.Context()) }()
	if !i.Complete() {
		t.Fatal("a holding daemon says its interception is not complete")
	}
	if !strings.Contains(strings.Join(i.Describe(), " "), "holding") {
		t.Fatalf("the description %v does not say the daemon holds", i.Describe())
	}
}

func TestARefusedClientHelloResetsTheClient(t *testing.T) {
	e, f, _ := testEnforcer()
	segment := clientHelloSegment(1001)
	e.receive(segment, driverAddr(segment))
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictDrop)
	if f.count() != 0 || f.resetCount() != 1 {
		t.Fatalf("%d segments and %d resets were sent, want only a reset", f.count(), f.resetCount())
	}
	reset := f.resets[0]
	got, err := parsePacket(reset.data)
	if err != nil {
		t.Fatal(err)
	}
	if got.src != serverAddr || got.srcPort != 443 || got.dst != clientAddr || got.dstPort != 51000 {
		t.Errorf("the reset goes %s:%d > %s:%d, want it to go from the server to the client", got.src, got.srcPort, got.dst, got.dstPort)
	}
	if reset.addr[10]&0x02 != 0 {
		t.Error("the reset is injected outbound, want inbound")
	}
	if reset.addr[10]&0x60 != 0x60 {
		t.Error("the address does not say the checksums are right")
	}
}

func TestARefusedServerHelloResetsTheClient(t *testing.T) {
	e, f, _ := testEnforcer()
	segment := serverHelloSegment(9001)
	e.receive(segment, driverAddr(segment))
	key := makeKey(interceptor.Inbound, serverAddr, 443, clientAddr, 51000, 9001)
	e.verdict(holdRef{key}, interceptor.VerdictDrop)
	if f.count() != 0 || f.resetCount() != 1 {
		t.Fatalf("%d segments and %d resets were sent, want only a reset", f.count(), f.resetCount())
	}
	got, err := parsePacket(f.resets[0].data)
	if err != nil {
		t.Fatal(err)
	}
	if got.src != serverAddr || got.dst != clientAddr || got.seq != 9001 {
		t.Errorf("the reset goes %s > %s at %d, want it in place of the server's segment", got.src, got.dst, got.seq)
	}
}

func TestASegmentSentAgainAfterARefusalIsResetAgain(t *testing.T) {
	e, f, _ := testEnforcer()
	e.verdict(holdRef{clientKey(1001)}, interceptor.VerdictDrop)
	segment := clientHelloSegment(1001)
	e.receive(segment, driverAddr(segment))
	e.receive(segment, driverAddr(segment))
	if f.count() != 0 || f.resetCount() != 2 {
		t.Fatalf("%d segments and %d resets were sent, want two resets", f.count(), f.resetCount())
	}
}

func TestHealthFollowsTheHeldSegments(t *testing.T) {
	e, _, now := testEnforcer()
	if !e.healthy() {
		t.Fatal("an idle daemon counts as stuck")
	}
	segment := clientHelloSegment(1001)
	e.receive(segment, driverAddr(segment))
	if !e.healthy() {
		t.Fatal("a segment that was only just held counts as a stall")
	}
	*now = now.Add(3 * holdTimeout)
	if e.healthy() {
		t.Fatal("a segment that was never released does not count as a stall")
	}
	e.sweep()
	if !e.healthy() {
		t.Fatal("the daemon still counts as stuck after the segment was released")
	}
}

func TestAReadLoopStuckOnASegmentIsUnhealthy(t *testing.T) {
	e, _, now := testEnforcer()
	e.setBusy(*now)
	*now = now.Add(2 * holdTimeout)
	if e.healthy() {
		t.Fatal("a read loop that is stuck does not count as a stall")
	}
}

type fakeWatchdog struct {
	mu     sync.Mutex
	beats  int
	closed bool
}

func (w *fakeWatchdog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.beats++
	return len(p), nil
}

func (w *fakeWatchdog) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func TestAHoldingDaemonBeatsUntilItDetaches(t *testing.T) {
	w := &fakeWatchdog{}
	i, _, _ := runWired(t, Options{StartWatchdog: func() (io.WriteCloser, error) { return w, nil }})
	waitFor(t, "a heartbeat", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.beats > 0
	})
	_ = i.Detach(t.Context())
	if !w.closed {
		t.Fatal("the watchdog was not told that the daemon is leaving")
	}
}

func TestWithoutAWatchdogNothingIsHeld(t *testing.T) {
	d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
	i := New(Options{StartWatchdog: func() (io.WriteCloser, error) { return nil, errors.New("no") }})
	if err := i.attachTo(d); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	if i.holdingEnforcer() != nil || !strings.Contains(i.Reason(), "watchdog") {
		t.Fatalf("the daemon holds packets with nothing to stop it if it hangs: %s", i.Reason())
	}
}

// strictTestEnforcer is an enforcer for a zone that refuses what the daemon
// cannot judge, which holds the server address of the tests.
func strictTestEnforcer() (*enforcer, *holdFake, *time.Time) {
	e, f, now := testEnforcer()
	e.strict = func(a netip.Addr) bool { return a == serverAddr }
	return e, f, now
}

func TestAHelloThatIsNotJudgedInTimeIsRefusedInAStrictZone(t *testing.T) {
	e, f, now := strictTestEnforcer()
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	*now = now.Add(holdTimeout)
	e.sweep()
	if f.count() != 0 {
		t.Fatal("a hello to a zone that refuses what it cannot judge was sent on after the hold ran out")
	}
	if f.resetCount() != 1 {
		t.Fatalf("%d resets were sent, want the program told at once", f.resetCount())
	}
	// The client sends the segment again, and finds the refusal.
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	if f.count() != 0 {
		t.Fatal("the segment sent again got through")
	}
}

func TestAHelloThatIsNotJudgedInTimeIsSentOnAnywhereElse(t *testing.T) {
	e, f, now := strictTestEnforcer()
	other := ipv4TCP(clientAddr, netip.MustParseAddr("203.0.113.5"), 51000, 443, 1001, 0x18,
		[]byte{0x16, 0x03, 0x01, 0x05, 0x00, 0x01, 0x00, 0x04, 0xfc})
	e.receive(other, driverAddr(other))
	*now = now.Add(holdTimeout)
	e.sweep()
	if f.count() != 1 {
		t.Fatalf("%d segments were sent, want the one hello let through", f.count())
	}
}

func TestAHelloThatHasNoRoomToBeHeldIsRefusedInAStrictZone(t *testing.T) {
	e, f, _ := strictTestEnforcer()
	for n := 0; n < maxHolds; n++ {
		e.holder.entries[holdKey(fmt.Sprint("filler", n))] = &holdEntry{since: time.Unix(1000, 0)}
	}
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	if f.count() != 0 {
		t.Error("a hello with no room to be held was sent on, in a zone that refuses what it cannot judge")
	}
	if f.resetCount() != 1 {
		t.Errorf("%d resets were sent, want 1", f.resetCount())
	}
}

func TestAHelloThatIsHeldWhenTheDaemonStopsIsRefusedInAStrictZone(t *testing.T) {
	e, f, _ := strictTestEnforcer()
	e.receive(clientHelloSegment(1001), driverAddr(clientHelloSegment(1001)))
	e.stop()
	if f.count() != 0 {
		t.Error("a hello that was held when the daemon stopped was sent on")
	}
	if f.resetCount() != 1 {
		t.Errorf("%d resets were sent, want 1", f.resetCount())
	}
}
