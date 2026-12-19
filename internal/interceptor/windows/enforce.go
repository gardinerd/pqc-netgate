// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/tcpreset"
)

// The daemon can refuse a handshake on Windows because it holds the first
// segment of it. Two handles are open. One only reads: it copies every packet
// of the connection to the daemon, which puts the handshake together and
// judges it. The other is the one that holds: it diverts only the segment
// that opens a ClientHello going out or a ServerHello coming in, and keeps
// that segment until the verdict is known. A verdict of accept sends the
// segment on its way. A verdict of drop discards it and resets the local end
// of the connection, so that the program fails at once. A segment that is
// sent again finds the verdict waiting and is refused again.
//
// Only the opening segment of a hello is ever held. Every other packet of the
// connection goes past the driver untouched, so a daemon that is slow or
// stuck can stall the start of a new TLS connection and nothing else. A
// segment that has been held for too long is sent on its way, so the daemon
// fails open, except for a connection to a zone that refuses what the daemon
// cannot judge, which is refused instead.

const (
	// holdTimeout is how long a segment is held for a verdict. A daemon that
	// has not decided by then is not going to, and holding a connection is
	// worse than missing one handshake.
	holdTimeout = time.Second

	// decidedTTL is how long a verdict is remembered, so that the segment
	// the peer sends again is answered at once.
	decidedTTL = 30 * time.Second

	// maxHolds bounds the handshakes that are held or remembered at once.
	maxHolds = 4096

	// recordHandshake and the two hello types are what the held segment
	// starts with: the record header is five bytes and the handshake type is
	// the sixth.
	minHelloSegment = 6

	// driverQueueTime is how long, in milliseconds, the driver keeps a
	// segment for the daemon before it gives up on it. It is the backstop for
	// a daemon that is stuck so hard that its own release does not run.
	driverQueueTime = 2000

	sweepEvery = holdTimeout / 4
)

// holdKey names one handshake: the direction, the two ends, and the sequence
// number of the first byte the connection sent.
type holdKey string

// makeKey builds the key of a handshake from the end that sent it.
func makeKey(direction interceptor.Direction, src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, seq uint32) holdKey {
	return holdKey(fmt.Sprintf("%d|%s:%d|%s:%d|%d", direction, src, srcPort, dst, dstPort, seq))
}

// holdRef is what the daemon hands back with a verdict, so that the verdict
// finds the segment that was held for it.
type holdRef struct {
	key holdKey
}

// heldPacket is one segment the daemon is holding.
type heldPacket struct {
	data []byte
	addr []byte
}

// holdEntry is the state of one handshake.
type holdEntry struct {
	held    []heldPacket
	decided bool
	verdict interceptor.Verdict
	since   time.Time
}

// action says what to do with a segment that has just arrived.
type action int

const (
	// actionHold keeps the segment until the verdict is known.
	actionHold action = iota
	// actionSend sends the segment on its way.
	actionSend
	// actionDiscard throws the segment away.
	actionDiscard
)

// holder keeps the segments that are waiting for a verdict.
type holder struct {
	mu      sync.Mutex
	entries map[holdKey]*holdEntry
}

func newHolder() *holder {
	return &holder{entries: map[holdKey]*holdEntry{}}
}

// arrive takes a segment and says what to do with it. A verdict that is
// already known is applied at once. A verdict that is not known yet holds the
// segment.
func (h *holder) arrive(k holdKey, pkt heldPacket, now time.Time, failsClosed bool) action {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[k]
	if !ok {
		if len(h.entries) >= maxHolds {
			// The table is full. The segment goes on its way rather than
			// the daemon holding more than it can account for, unless the
			// connection is to a zone that refuses what the daemon cannot
			// judge.
			if failsClosed {
				return actionDiscard
			}
			return actionSend
		}
		e = &holdEntry{since: now}
		h.entries[k] = e
	}
	if e.decided {
		if e.verdict == interceptor.VerdictDrop {
			return actionDiscard
		}
		return actionSend
	}
	e.held = append(e.held, pkt)
	return actionHold
}

// decide records a verdict and gives back the segments that were waiting for
// it. A verdict that arrives before its segment is kept, and the segment is
// answered when it comes.
func (h *holder) decide(k holdKey, v interceptor.Verdict, now time.Time) []heldPacket {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.entries[k]
	if !ok {
		if len(h.entries) >= maxHolds {
			return nil
		}
		e = &holdEntry{}
		h.entries[k] = e
	}
	e.decided = true
	e.verdict = v
	e.since = now
	held := e.held
	e.held = nil
	return held
}

// expire gives back the segments that waited too long, and forgets the
// verdicts that are old. A handshake that timed out is remembered as accepted,
// so that the segment sent again goes on its way, and one to a zone that
// refuses what the daemon cannot judge is remembered as refused, for the same
// reason. The second list is the segments to refuse.
func (h *holder) expire(now time.Time, failsClosed func(heldPacket) bool) (release, refuse []heldPacket) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, e := range h.entries {
		age := now.Sub(e.since)
		switch {
		case !e.decided && len(e.held) > 0 && age >= holdTimeout:
			e.decided = true
			e.verdict = interceptor.VerdictAccept
			if failsClosed != nil && failsClosed(e.held[0]) {
				e.verdict = interceptor.VerdictDrop
				refuse = append(refuse, e.held...)
			} else {
				release = append(release, e.held...)
			}
			e.held = nil
			e.since = now
		case age >= decidedTTL:
			delete(h.entries, k)
		}
	}
	return release, refuse
}

// overdue reports whether a segment is still held long after it should have
// been released.
func (h *holder) overdue(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.entries {
		if !e.decided && len(e.held) > 0 && now.Sub(e.since) >= 3*holdTimeout {
			return true
		}
	}
	return false
}

// size says how many handshakes are kept.
func (h *holder) size() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.entries)
}

// drain gives back every segment that is held, whatever the verdict.
func (h *holder) drain() []heldPacket {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []heldPacket
	for k, e := range h.entries {
		out = append(out, e.held...)
		delete(h.entries, k)
	}
	return out
}

// holdSession is the diversion handle that holds segments.
type holdSession interface {
	// recvHeld reads the next diverted segment, with the address the driver
	// attached to it. It blocks until a segment arrives or the handle is shut
	// down.
	recvHeld() (data []byte, addr []byte, err error)
	// send puts a segment back on its way.
	send(data []byte, addr []byte) error
	// setParam gives the handle's queue a bound.
	setParam(param uint32, value uint64) error
	// shutdown stops the handle reading.
	shutdown()
	// close releases the handle.
	close()
}

// holdOpener is implemented by a diverter that can open a handle that holds.
type holdOpener interface {
	openHold(filter string) (holdSession, error)
}

// enforcer holds the first segment of each hello until the daemon has
// decided.
type enforcer struct {
	holder  *holder
	session holdSession
	ports   []uint16
	now     func() time.Time
	wg      sync.WaitGroup
	done    chan struct{}
	once    sync.Once
	// errs counts the segments that could not be put back, which an operator
	// can see in the daemon's own trail.
	mu   sync.Mutex
	errs int
	// busy is when the read loop took the segment it is working on, and zero
	// while it is waiting for one.
	busy time.Time
	// strict says whether connections to an address are refused when the
	// daemon cannot judge them. It is nil when no zone asks for it.
	strict func(netip.Addr) bool
}

func newEnforcer(s holdSession, ports []uint16) *enforcer {
	return &enforcer{holder: newHolder(), session: s, ports: ports, now: time.Now, done: make(chan struct{})}
}

// holdFilter builds the expression that selects the segments to hold: the
// segment that starts a client hello going out, and the one that starts a
// server hello coming in. Nothing else is diverted, so the rest of the
// connection never passes through the daemon.
func holdFilter(ports []uint16) string {
	side := func(field string) string {
		parts := make([]string, 0, len(ports))
		for _, port := range ports {
			parts = append(parts, fmt.Sprintf("tcp.%s == %d", field, port))
		}
		return "(" + strings.Join(parts, " or ") + ")"
	}
	return fmt.Sprintf(
		"(outbound and tcp and %s and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01) or "+
			"(inbound and tcp and %s and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x02)",
		side("DstPort"), side("SrcPort"))
}

// start runs the loops that read the held segments and release the ones that
// waited too long.
func (e *enforcer) start(ctx context.Context) {
	e.wg.Add(2)
	go func() {
		defer e.wg.Done()
		e.readLoop()
	}()
	go func() {
		defer e.wg.Done()
		e.sweepLoop(ctx)
	}()
}

// readLoop takes the segments the driver diverts.
func (e *enforcer) readLoop() {
	for {
		data, addr, err := e.session.recvHeld()
		if err != nil {
			return
		}
		e.setBusy(e.now())
		e.receive(data, addr)
		e.setBusy(time.Time{})
	}
}

func (e *enforcer) setBusy(t time.Time) {
	e.mu.Lock()
	e.busy = t
	e.mu.Unlock()
}

// healthy reports whether segments are moving: the read loop is not stuck on
// one, and nothing has been held well past the point where it should have
// been released.
func (e *enforcer) healthy() bool {
	now := e.now()
	e.mu.Lock()
	busy := e.busy
	e.mu.Unlock()
	if !busy.IsZero() && now.Sub(busy) >= 2*holdTimeout {
		return false
	}
	return !e.holder.overdue(now)
}

// sweepLoop releases the segments that waited too long.
func (e *enforcer) sweepLoop(ctx context.Context) {
	ticker := time.NewTicker(sweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.done:
			return
		case <-ticker.C:
			e.sweep()
		}
	}
}

// sweep releases the segments that waited too long.
func (e *enforcer) sweep() {
	release, refuse := e.holder.expire(e.now(), e.heldFailsClosed)
	for _, p := range release {
		e.release(p)
	}
	for _, p := range refuse {
		e.refuse(p)
	}
}

// failsClosed says whether a segment is one that has to be refused when the
// daemon cannot judge it, because it is to or from an address of a zone that
// asks for that.
func (e *enforcer) failsClosed(data []byte) bool {
	if e.strict == nil {
		return false
	}
	p, err := parsePacket(data)
	if err != nil {
		return false
	}
	peer := p.src
	if e.inspected(p.dstPort) {
		peer = p.dst
	}
	return e.strict(peer)
}

func (e *enforcer) heldFailsClosed(p heldPacket) bool { return e.failsClosed(p.data) }

// receive decides what to do with one diverted segment.
func (e *enforcer) receive(data, addr []byte) {
	pkt := heldPacket{data: data, addr: addr}
	key, ok := e.classify(data)
	if !ok {
		// Not the opening segment of a hello, so there is nothing to wait
		// for.
		e.release(pkt)
		return
	}
	switch e.holder.arrive(key, pkt, e.now(), e.failsClosed(data)) {
	case actionSend:
		e.release(pkt)
	case actionDiscard:
		e.refuse(pkt)
	}
}

// classify says whether a segment opens a hello, and names the handshake it
// belongs to.
func (e *enforcer) classify(data []byte) (holdKey, bool) {
	p, err := parsePacket(data)
	if err != nil || len(p.payload) < minHelloSegment || p.payload[0] != recordHandshake {
		return "", false
	}
	switch {
	case e.inspected(p.dstPort) && p.payload[5] == handshakeClientHello:
		return makeKey(interceptor.Outbound, p.src, p.srcPort, p.dst, p.dstPort, p.seq), true
	case e.inspected(p.srcPort) && p.payload[5] == handshakeServerHello:
		return makeKey(interceptor.Inbound, p.src, p.srcPort, p.dst, p.dstPort, p.seq), true
	}
	return "", false
}

// inspected says whether a port is one of the inspected ports.
func (e *enforcer) inspected(port uint16) bool {
	for _, p := range e.ports {
		if p == port {
			return true
		}
	}
	return false
}

// verdict applies the daemon's decision to the segment held for it.
func (e *enforcer) verdict(ref holdRef, v interceptor.Verdict) {
	held := e.holder.decide(ref.key, v, e.now())
	for _, p := range held {
		if v == interceptor.VerdictDrop {
			e.refuse(p)
		} else {
			e.release(p)
		}
	}
}

// The bits of the driver's address that say which way a packet travels and
// which of its checksums are already right.
const (
	addrFlags       = 10
	addrOutbound    = 0x02
	addrIPChecksum  = 0x20
	addrTCPChecksum = 0x40
)

// refuse answers a held segment with a TCP reset for the local program. The
// segment itself is never sent. A segment that cannot be answered is dropped
// in silence, which still blocks it.
func (e *enforcer) refuse(p heldPacket) {
	if len(p.addr) <= addrFlags {
		return
	}
	// The local program sent a segment going out, and is the receiver of one
	// coming in. Either way the reset is injected inbound.
	build := tcpreset.ToReceiver
	if p.addr[addrFlags]&addrOutbound != 0 {
		build = tcpreset.ToSender
	}
	reset, ok := build(p.data)
	if !ok {
		return
	}
	addr := append([]byte(nil), p.addr...)
	addr[addrFlags] &^= addrOutbound
	addr[addrFlags] |= addrIPChecksum | addrTCPChecksum
	e.release(heldPacket{data: reset, addr: addr})
}

// release puts a segment back on its way.
func (e *enforcer) release(p heldPacket) {
	if err := e.session.send(p.data, p.addr); err != nil {
		e.mu.Lock()
		e.errs++
		e.mu.Unlock()
	}
}

// stop lets every held segment go and closes the handle, so that the daemon
// leaving never leaves a connection waiting.
func (e *enforcer) stop() {
	e.once.Do(func() { close(e.done) })
	e.session.shutdown()
	e.wg.Wait()
	for _, p := range e.holder.drain() {
		if e.heldFailsClosed(p) {
			e.refuse(p)
			continue
		}
		e.release(p)
	}
	e.session.close()
}
