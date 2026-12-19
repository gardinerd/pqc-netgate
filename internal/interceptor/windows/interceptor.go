// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Package windows intercepts TLS handshakes on Windows with WinDivert.
//
// WinDivert is a packet diversion driver that ships as a redistributable
// package. The daemon opens it in its sniff mode, which copies the matching
// packets to the daemon and lets them continue on their way untouched. The
// daemon can therefore be killed at any moment without the host losing a
// packet, which is what makes the observation tier safe to ship.
//
// The driver hands over raw IP packets. The work of turning them into
// handshake messages is the work of this package: the packets are parsed into
// their five-tuple, the TCP stream is reassembled, the TLS records are taken
// apart, and the handshake messages are what the daemon is handed.
package windows

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/quic"
)

// Options configure a Windows interceptor.
type Options struct {
	// Ports are the ports that are inspected. The traffic to a server on one
	// of these ports is where the handshake is.
	Ports []uint16
	// QueueLength is how many packets the driver may hold for the daemon
	// before it starts dropping them.
	QueueLength uint32
	// ObserveOnly keeps the daemon from holding anything. It reads the
	// handshakes and records the decision, and never refuses a connection.
	// The default is to hold the opening segment of each hello until the
	// policy has decided, which is what lets the daemon refuse one.
	ObserveOnly bool
	// StartWatchdog starts the process that stops the daemon if it hangs, and
	// returns where the daemon's heartbeat is written. Closing it tells the
	// watchdog that the daemon is leaving. When it is nil there is no
	// watchdog.
	StartWatchdog func() (io.WriteCloser, error)
}

// Interceptor is the Windows interceptor.
type Interceptor struct {
	opts Options
	// ports is what is inspected. It is guarded by mu.
	ports interceptor.Ports
	// readers counts what is writing to out, and ctx is the context they
	// run under. out is closed when the last reader ends and no change of
	// ports is in progress.
	readers       int
	ctx           context.Context
	reconfiguring bool
	outClosed     bool
	out           chan interceptor.Packet
	// streams holds the reassembly state of the connections in flight.
	streams *streamTable
	// protos follows the unencrypted start of SSH and STARTTLS connections.
	protos *protoinspect.Tracker
	// diverter is where the packets come from.
	diverter diverter
	// handles are the open diversion handles, one for each direction.
	handles [2]session
	mu      sync.Mutex
	// attached says whether the handles are open.
	attached bool
	// enforcer holds the opening segment of each hello until the daemon has
	// decided. It is nil when the daemon only observes.
	enforcer *enforcer
	// holdNote says why the daemon is not holding, when it was asked to.
	holdNote string
	// quic follows the QUIC handshakes, and quicNote says why it is not doing
	// all of what it should.
	quic     *quicWatcher
	quicNote string
	// watchdog is where the heartbeat is written, and stopBeating ends the
	// loop that writes it.
	watchdog    io.WriteCloser
	stopBeating chan struct{}
	beating     sync.WaitGroup
	// guard holds the filters of the zones that fail closed. It is nil until
	// the interceptor is attached, and where the platform has none. strictErr
	// is why they could not be installed, and strictRules is how many rules
	// are held.
	guard strictGuard
	// held is the ranges that the filters hold, while they are in place. The
	// readers look at it without taking the lock.
	held        atomic.Pointer[[]netip.Prefix]
	strictErr   error
	strictRules int
}

// New returns an interceptor for Windows.
func New(opts Options) *Interceptor {
	ports := interceptor.DefaultPorts()
	if len(opts.Ports) > 0 {
		ports.TLS = opts.Ports
	}
	opts.Ports = ports.TLS
	if opts.QueueLength == 0 {
		opts.QueueLength = 4096
	}
	return &Interceptor{
		opts:    opts,
		ports:   ports,
		out:     make(chan interceptor.Packet, 1024),
		streams: newStreamTable(),
		protos:  protoinspect.New(),
	}
}

// start opens the diversion handles and puts the filters of the zones that
// fail closed in place.
func (i *Interceptor) start(d diverter) error {
	if err := i.attachTo(d); err != nil {
		return err
	}
	i.syncStrict()
	return nil
}

// attachTo opens the diversion handles through the given diverter.
func (i *Interceptor) attachTo(d diverter) error {
	i.mu.Lock()
	i.diverter = d
	i.mu.Unlock()
	for n, filter := range i.filters() {
		h, err := d.open(filter)
		if err != nil {
			i.closeHandles()
			return err
		}
		// The queue is given the whole of its length, because a daemon that
		// cannot keep up must not lose the handshake it was waiting for.
		if err := h.setParam(paramQueueLength, uint64(i.opts.QueueLength)); err != nil {
			h.close()
			i.closeHandles()
			return err
		}
		if err := h.setParam(paramQueueTime, uint64(queueTimeMax)); err != nil {
			h.close()
			i.closeHandles()
			return err
		}
		i.handles[n] = h
	}
	i.openHold(d)
	i.openQUIC(d)
	i.mu.Lock()
	i.attached = true
	i.mu.Unlock()
	return nil
}

// openHold opens the handle that holds the opening segment of each hello.
//
// A daemon that cannot open it keeps reading and says why, so that an
// operator is told that nothing is being refused rather than left to find
// out. Observing is always safe.
func (i *Interceptor) openHold(d diverter) {
	if i.opts.ObserveOnly {
		return
	}
	opener, ok := d.(holdOpener)
	if !ok {
		i.holdNote = "the driver cannot hold packets"
		return
	}
	// Nothing is held unless something is there to stop the daemon if it
	// hangs while holding it.
	if i.opts.StartWatchdog != nil {
		w, err := i.opts.StartWatchdog()
		if err != nil {
			i.holdNote = "the watchdog cannot be started: " + err.Error()
			return
		}
		i.watchdog = w
		defer func() {
			if i.holdingEnforcer() == nil {
				w.Close()
				i.watchdog = nil
			}
		}()
	}
	s, err := opener.openHold(holdFilter(i.currentPorts().TCP()))
	if err != nil {
		i.holdNote = err.Error()
		return
	}
	// The driver drops a packet the daemon has not read within this time,
	// which is the backstop for a daemon that is stuck so hard that its own
	// release does not run.
	if err := s.setParam(paramQueueLength, uint64(i.opts.QueueLength)); err != nil {
		s.close()
		i.holdNote = err.Error()
		return
	}
	if err := s.setParam(paramQueueTime, uint64(driverQueueTime)); err != nil {
		s.close()
		i.holdNote = err.Error()
		return
	}
	ports := i.currentPorts().TCP()
	i.mu.Lock()
	i.enforcer = newEnforcer(s, ports)
	i.enforcer.strict = i.failsClosedFor
	i.mu.Unlock()
}

// openQUIC opens the handle for the QUIC handshake packets. It holds them when
// the daemon is holding TCP hellos, and only reads them otherwise. A daemon
// that cannot open it at all still inspects TCP, and says why.
func (i *Interceptor) openQUIC(d diverter) {
	opener, ok := d.(holdOpener)
	if !ok {
		return
	}
	filter := quicFilter(i.currentPorts().TLS)
	if i.holdingEnforcer() != nil {
		s, err := opener.openHold(filter)
		if err == nil {
			if err = s.setParam(paramQueueTime, uint64(driverQueueTime)); err == nil {
				i.setQUIC(newQUICWatcher(s, i.currentPorts().TLS))
				i.quicWatcher().strict = i.failsClosedFor
				return
			}
			s.close()
		}
		i.quicNote = "QUIC handshakes are read and not refused: " + err.Error()
	}
	h, err := d.open(filter)
	if err != nil {
		i.quicNote = "QUIC handshakes are not inspected: " + err.Error()
		return
	}
	i.setQUIC(newQUICWatcher(sniffed{h}, i.currentPorts().TLS))
	i.quicWatcher().strict = i.failsClosedFor
}

func (i *Interceptor) setQUIC(w *quicWatcher) {
	i.mu.Lock()
	i.quic = w
	i.mu.Unlock()
}

func (i *Interceptor) quicWatcher() *quicWatcher {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.quic
}

// startBeating keeps the watchdog told that the daemon is well. A watchdog
// that has gone away is replaced.
func (i *Interceptor) startBeating(e *enforcer) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.watchdog == nil || i.stopBeating != nil {
		return
	}
	stop := make(chan struct{})
	i.stopBeating = stop
	w := i.watchdog
	i.beating.Add(1)
	go func() {
		defer i.beating.Done()
		ticker := time.NewTicker(beatEvery)
		defer ticker.Stop()
		for {
			if w != nil {
				stopped := beat(w, ticker.C, stop, func() bool {
					q := i.quicWatcher()
					return e.healthy() && (q == nil || q.healthy())
				})
				w.Close()
				if stopped {
					return
				}
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
			var err error
			if w, err = i.opts.StartWatchdog(); err != nil {
				w = nil
			}
		}
	}()
}

// stopWatchdog ends the heartbeat, which lets the watchdog exit.
func (i *Interceptor) stopWatchdog() {
	i.mu.Lock()
	stop, w := i.stopBeating, i.watchdog
	i.stopBeating, i.watchdog = nil, nil
	i.mu.Unlock()
	switch {
	case stop != nil:
		close(stop)
		i.beating.Wait()
	case w != nil:
		w.Close()
	}
}

// filters builds the expressions that select the traffic to inspect.
//
// One handle carries the traffic the host sends and the other the traffic it
// receives. The two halves of a handshake are told apart by the port they
// use: the client sends to the server's port and the server answers from it.
func (i *Interceptor) filters() [2]string {
	outbound := "tcp and outbound and ("
	inbound := "tcp and inbound and ("
	for n, port := range i.currentPorts().TCP() {
		if n > 0 {
			outbound += " or "
			inbound += " or "
		}
		outbound += fmt.Sprintf("tcp.DstPort == %d", port)
		inbound += fmt.Sprintf("tcp.SrcPort == %d", port)
	}
	return [2]string{outbound + ")", inbound + ")"}
}

// closeHandles releases the handles that are open.
func (i *Interceptor) closeHandles() {
	for n := range i.handles {
		if i.handles[n] != nil {
			i.handles[n].shutdown()
			i.handles[n].close()
			i.handles[n] = nil
		}
	}
}

// Detach closes the diversion handles. Everything the daemon is holding goes
// on its way first, so that stopping the daemon never strands a connection.
func (i *Interceptor) Detach(ctx context.Context) error {
	i.detach()
	i.releaseStrict()
	return nil
}

// Leave closes the diversion handles like Detach, and keeps the filters of the
// zones that fail closed, so that those addresses stay closed while no daemon
// runs.
func (i *Interceptor) Leave(ctx context.Context) error {
	i.detach()
	i.leaveStrict()
	return nil
}

// detach releases the driver handles and stops what was reading from them.
func (i *Interceptor) detach() {
	i.mu.Lock()
	attached := i.attached
	i.attached = false
	e, q := i.enforcer, i.quic
	i.enforcer, i.quic = nil, nil
	i.mu.Unlock()
	if !attached {
		return
	}
	if e != nil {
		e.stop()
	}
	if q != nil {
		q.stop()
	}
	i.closeHandles()
	i.stopWatchdog()
}

// Packets yields the handshake messages the driver hands over.
func (i *Interceptor) Packets(ctx context.Context) <-chan interceptor.Packet {
	i.mu.Lock()
	i.ctx = ctx
	i.mu.Unlock()
	i.startReaders(ctx)
	return i.out
}

// startReaders starts one reader for each open handle. The last reader to end
// closes the output, unless the handles are only being replaced.
func (i *Interceptor) startReaders(ctx context.Context) {
	if e := i.holdingEnforcer(); e != nil {
		e.start(ctx)
		i.startBeating(e)
	}
	var run []func()
	if q := i.quicWatcher(); q != nil {
		q.wg.Add(1)
		go q.sweepLoop(ctx)
		run = append(run, func() { q.run(ctx, i.out) })
	}
	for n := range i.handles {
		if h := i.handles[n]; h != nil {
			n := n
			run = append(run, func() { i.read(ctx, n, h) })
		}
	}
	i.mu.Lock()
	i.readers += len(run)
	i.closeOutLocked()
	i.mu.Unlock()
	for _, fn := range run {
		go func(fn func()) {
			defer func() {
				i.mu.Lock()
				i.readers--
				i.closeOutLocked()
				i.mu.Unlock()
			}()
			fn()
		}(fn)
	}
}

func (i *Interceptor) closeOutLocked() {
	if i.readers == 0 && !i.reconfiguring && !i.outClosed {
		i.outClosed = true
		close(i.out)
	}
}

func (i *Interceptor) currentPorts() interceptor.Ports {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.ports
}

// SetPorts changes what is inspected. When the interceptor is attached the
// driver handles are replaced: what is being held is released first, and the
// daemon keeps reading from the same channel.
func (i *Interceptor) SetPorts(ports interceptor.Ports) error {
	i.mu.Lock()
	previous := i.ports
	i.ports = ports
	attached, d, ctx := i.attached, i.diverter, i.ctx
	if !attached || previous.Equal(ports) {
		i.mu.Unlock()
		return nil
	}
	i.reconfiguring = true
	i.mu.Unlock()
	defer func() {
		i.mu.Lock()
		i.reconfiguring = false
		i.closeOutLocked()
		i.mu.Unlock()
	}()

	i.detach()
	err := i.attachTo(d)
	if err != nil {
		i.mu.Lock()
		i.ports = previous
		i.mu.Unlock()
		err = fmt.Errorf("cannot inspect the new ports: %w", err)
		if again := i.attachTo(d); again != nil {
			return fmt.Errorf("%w, and the previous ports could not be restored: %v", err, again)
		}
	}
	if ctx != nil {
		i.startReaders(ctx)
	}
	// The ranges of the zones that fail closed may have changed with the
	// ports, and the daemon may or may not be holding packets now.
	i.syncStrict()
	return err
}

// holdingEnforcer returns the enforcer, or nil when the daemon only observes.
func (i *Interceptor) holdingEnforcer() *enforcer {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.enforcer
}

// read takes the packets of one direction and hands over the handshake
// messages they carry.
func (i *Interceptor) read(ctx context.Context, n int, h session) {
	direction := interceptor.Outbound
	if n == 1 {
		direction = interceptor.Inbound
	}
	for {
		raw, err := h.recv()
		if err != nil {
			return
		}
		packets := i.process(direction, raw)
		for _, packet := range packets {
			select {
			case i.out <- packet:
			case <-ctx.Done():
				return
			}
		}
	}
}

// process turns one diverted packet into the handshake messages it carries.
//
// A packet that carries nothing the daemon can use is dropped, and a
// connection that cannot be followed is forgotten so that the memory it holds
// is released.
func (i *Interceptor) process(direction interceptor.Direction, raw []byte) []interceptor.Packet {
	p, err := parsePacket(raw)
	if err != nil {
		return nil
	}
	if len(p.payload) == 0 {
		return nil
	}
	var protocol string
	client, server := netip.AddrPortFrom(p.src, p.srcPort), netip.AddrPortFrom(p.dst, p.dstPort)
	if direction == interceptor.Inbound {
		client, server = server, client
	}
	if protocol = i.currentPorts().ProtocolFor(server.Port()); protocol != "" {
		action, finding := i.protos.Segment(protocol, protoinspect.Segment{
			FromClient: direction == interceptor.Outbound, Client: client, Server: server, Seq: p.seq, Payload: p.payload,
		}, time.Now())
		switch action {
		case protoinspect.TLS:
		case protoinspect.Judge:
			i.protos.Resolve(protocol, client, server, direction == interceptor.Outbound, false)
			// Only the TLS hello of a connection is ever held, so what is
			// learned before it has already gone by.
			return []interceptor.Packet{{
				Direction: direction,
				SrcIP:     p.src,
				SrcPort:   p.srcPort,
				DstIP:     p.dst,
				DstPort:   p.dstPort,
				Protocol:  protocol,
				Finding:   &finding,
				Passive:   true,
			}}
		default:
			return nil
		}
	}
	messages, err := i.streams.add(direction, p)
	if err != nil {
		i.streams.forget(direction, p)
		return nil
	}
	out := make([]interceptor.Packet, 0, len(messages))
	for _, message := range messages {
		packet := i.packetFor(direction, p, message)
		packet.Protocol = protocol
		out = append(out, packet)
	}
	return out
}

// packetFor turns a handshake message into the packet the daemon reads.
//
// When the daemon is holding the opening segment of the hello, the packet
// carries the key of that segment, so that the verdict finds it.
func (i *Interceptor) packetFor(direction interceptor.Direction, p packet, message handshakeMessage) interceptor.Packet {
	out := interceptor.Packet{
		Direction: direction,
		SrcIP:     p.src,
		SrcPort:   p.srcPort,
		DstIP:     p.dst,
		DstPort:   p.dstPort,
		Payload:   message.bytes(),
	}
	if i.holdingEnforcer() != nil {
		if origin, ok := i.streams.origin(direction, p); ok {
			out.Handle = holdRef{makeKey(direction, p.src, p.srcPort, p.dst, p.dstPort, origin)}
		}
	}
	return out
}

// Verdict applies a decision to a packet.
//
// When the daemon holds the opening segment of the hello, the verdict sends it
// on its way or discards it. When the daemon only observes there is nothing
// left to decide, and the decision is recorded in the daemon's own trail,
// which is where an operator reads it.
func (i *Interceptor) Verdict(ctx context.Context, p interceptor.Packet, v interceptor.Verdict) error {
	if ref, ok := p.Handle.(quic.Ref); ok {
		if q := i.quicWatcher(); q != nil {
			q.verdict(ref, v)
		}
		return nil
	}
	e := i.holdingEnforcer()
	if e == nil {
		return nil
	}
	if ref, ok := p.Handle.(holdRef); ok {
		e.verdict(ref, v)
	}
	return nil
}

// Describe explains what is installed.
func (i *Interceptor) Describe() []string {
	if i.holdingEnforcer() != nil {
		lines := []string{
			fmt.Sprintf("interceptor: WinDivert, holding the opening segment of each hello, TCP and QUIC, ports %v", i.currentPorts().TCP()),
			"a hello waits for the policy and is refused or sent on its way, and a daemon that stops sends it on",
		}
		if i.quicNote != "" {
			lines = append(lines, i.quicNote)
		}
		if note := i.strictDescription(); note != "" {
			lines = append(lines, note)
		}
		return lines
	}
	lines := []string{
		fmt.Sprintf("interceptor: WinDivert in the sniff mode, ports %v", i.currentPorts().TCP()),
		"the packets are copied to the daemon and continue on their way",
	}
	if i.holdNote != "" {
		lines = append(lines, "the daemon is not holding packets: "+i.holdNote)
	}
	return lines
}

// Complete reports whether the interception sees every connection the host
// makes.
//
// The daemon reads the handshakes and never refuses a connection, so the
// interception is not complete in the sense that matters to an operator: a
// connection the policy would have refused is allowed.
func (i *Interceptor) Complete() bool {
	return i.holdingEnforcer() != nil
}

// Reason explains why the interception is not complete.
func (i *Interceptor) Reason() string {
	if i.holdNote != "" {
		return "the daemon reads the handshakes and cannot refuse a connection: " + i.holdNote
	}
	return "the daemon reads the handshakes and never refuses a connection"
}
