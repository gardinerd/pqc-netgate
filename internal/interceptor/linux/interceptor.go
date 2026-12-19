// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

// Package linux intercepts TLS handshakes on Linux with nftables and a
// netfilter queue.
//
// The queue is bound with the fail open flag, so that if the daemon is
// killed, hung or too slow to answer, the kernel lets the packet through
// rather than blackholing the connection.
package linux

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/tcpreset"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/quic"
	"github.com/google/nftables"
)

// Options configure the Linux interceptor.
type Options struct {
	// QueueNumber is the netfilter queue number to bind.
	QueueNumber uint16
	// Ports are the destination ports that are inspected.
	Ports []uint16
	// QueueLength is how many packets the kernel may hold for the daemon.
	QueueLength uint32
	// Protocols follows SSH and STARTTLS connections, and QUIC reads QUIC
	// Initial packets. Either one left nil runs in this process.
	Protocols protoinspect.Inspector
	QUIC      quic.Decoder
}

// Interceptor is the Linux interceptor.
type Interceptor struct {
	opts Options
	// ports is what is inspected. It is guarded by mu.
	ports    interceptor.Ports
	conn     *nftables.Conn
	queue    *queue
	out      chan interceptor.Packet
	drift    chan error
	mu       sync.Mutex
	reasm    *reassembler
	protos   protoinspect.Inspector
	quic     *quic.Tracker
	attached bool
	// watching says the drift watch is running.
	watching bool
	// resets says the reset chain is installed, so a refused hello can be
	// answered with a TCP reset.
	resets atomic.Bool
	// stopRenewing ends the loop that keeps the rules in force, and renewed
	// is closed once it has ended.
	stopRenewing chan struct{}
	renewed      chan struct{}
}

// How the interceptor reaches the kernel. The tests put fakes here.
var (
	newNftConn = func() (*nftables.Conn, error) { return nftables.New() }
	openQueue  = newQueue
)

// New returns an interceptor for Linux.
func New(opts Options) *Interceptor {
	if opts.QueueNumber == 0 {
		opts.QueueNumber = 4200
	}
	ports := interceptor.DefaultPorts()
	if len(opts.Ports) > 0 {
		ports.TLS = opts.Ports
	}
	opts.Ports = ports.TLS
	if opts.QueueLength == 0 {
		opts.QueueLength = 4096
	}
	return &Interceptor{
		opts:   opts,
		ports:  ports,
		out:    make(chan interceptor.Packet, 1024),
		drift:  make(chan error, 1),
		reasm:  newReassembler(),
		protos: inspectorOr(opts.Protocols),
		quic:   quic.NewTrackerWith(opts.QUIC),
	}
}

func inspectorOr(p protoinspect.Inspector) protoinspect.Inspector {
	if p == nil {
		return protoinspect.New()
	}
	return p
}

// Attach binds the queue and installs the firewall rules.
//
// The queue is bound first. A rule that sends traffic to a queue nobody is
// listening on drops the traffic, so the rules go in only once there is
// something on the other end.
func (i *Interceptor) Attach(ctx context.Context) error {
	conn, err := newNftConn()
	if err != nil {
		return fmt.Errorf("cannot reach nftables: %w", err)
	}
	i.conn = conn
	q, err := openQueue(familyAny, i.opts.QueueNumber)
	if err != nil {
		return err
	}
	i.queue = q
	// A daemon that was killed leaves its table behind. It is replaced, in
	// the same transaction as the new rules, so that none of the old ones
	// survive.
	i.conn.AddTable(table())
	i.conn.DelTable(table())
	if err := install(i.conn, i.opts.QueueNumber, i.currentPorts()); err != nil {
		q.close()
		i.queue = nil
		return err
	}
	i.stopRenewing = make(chan struct{})
	i.renewed = make(chan struct{})
	go i.keepAlive(ctx, q, i.stopRenewing, i.renewed)
	// Without the reset chain a refused hello is dropped in silence, which
	// still blocks it, so a kernel that cannot reject is not an error.
	i.resets.Store(installReset(i.conn) == nil)
	// The table is watched, so that a flush by another tool is noticed.
	go i.watchForDrift(ctx)
	i.mu.Lock()
	i.attached = true
	i.mu.Unlock()
	return nil
}

// Detach removes the firewall rules and unbinds the queue.
func (i *Interceptor) Detach(ctx context.Context) error {
	i.mu.Lock()
	i.attached = false
	stop, renewed := i.stopRenewing, i.renewed
	i.stopRenewing = nil
	i.mu.Unlock()
	if stop != nil {
		close(stop)
		<-renewed
	}
	if i.queue != nil {
		i.queue.close()
	}
	if i.conn != nil {
		removeTable(i.conn)
	}
	return nil
}

// keepAlive renews the entry that keeps the daemon's rules in force, for as
// long as the daemon is answering the packets it is given. When the process
// hangs the renewals stop with it, and when only the packet path hangs they
// stop here. Either way the kernel expires the entry and traffic flows.
func (i *Interceptor) keepAlive(ctx context.Context, q *queue, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	// A connection of its own, so that a renewal is never batched with rules
	// another goroutine is halfway through writing.
	conn, err := newNftConn()
	if err != nil {
		i.reportDrift(fmt.Errorf("cannot keep the firewall rules in force: %w", err))
		return
	}
	ticker := time.NewTicker(renewEvery)
	defer ticker.Stop()
	// A renewal that fails because the table is gone is noticed by the drift
	// watch.
	renewWhileHealthy(ctx, stop, ticker.C, q.healthy, func() { _ = renewAlive(conn) })
}

// renewWhileHealthy renews on every tick on which the daemon is answering
// its packets, until it is told to stop.
func renewWhileHealthy(ctx context.Context, stop <-chan struct{}, tick <-chan time.Time, healthy func(time.Time) bool, renew func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case now := <-tick:
			if healthy(now) {
				renew()
			}
		}
	}
}

// Packets yields the handshake messages the kernel hands over.
func (i *Interceptor) Packets(ctx context.Context) <-chan interceptor.Packet {
	go i.releaseStale(ctx)
	go i.releaseStaleQUIC(ctx)
	go func() {
		defer close(i.out)
		for {
			messages, err := i.queue.receive()
			if err != nil {
				select {
				case i.drift <- err:
				default:
				}
				return
			}
			for _, m := range messages {
				if m.Header.Type != queueMessageType(msgPacket) {
					continue
				}
				p, err := parsePacket(m.Data)
				if err != nil {
					continue
				}
				i.queue.track(p, time.Now())
				if p.udp {
					packet, judge := i.quicPacket(p, time.Now())
					if !judge {
						continue
					}
					select {
					case <-ctx.Done():
						return
					case i.out <- packet:
					}
					continue
				}
				var protocol string
				if len(p.tcpPayload) > 0 {
					var handled bool
					var finding *interceptor.Packet
					if protocol, handled, finding = i.protocolSegment(p, time.Now()); handled {
						if finding != nil {
							select {
							case <-ctx.Done():
								return
							case i.out <- *finding:
							}
						}
						continue
					}
				}
				// Only a segment that carries part of a TLS handshake record is
				// of interest. The rest of the connection, the acknowledgements
				// and the application data, is let go at once, so that it is
				// neither counted as a parse error nor held up. A hello that
				// spans several segments is held until it is whole.
				result, whole, release := i.reasm.add(p, time.Now())
				switch result {
				case outcomeIgnore:
					i.queue.verdict(p, interceptor.VerdictAccept)
					continue
				case outcomeHeld:
					continue
				case outcomeRelease:
					for _, r := range release {
						i.queue.verdict(r, interceptor.VerdictAccept)
					}
					continue
				}
				p.tcpPayload = whole
				packet := interceptor.Packet{
					Direction: p.direction,
					SrcIP:     p.src,
					SrcPort:   p.srcPort,
					DstIP:     p.dst,
					DstPort:   p.dstPort,
					Payload:   p.tcpPayload,
					Protocol:  protocol,
					Handle:    p,
				}
				select {
				case <-ctx.Done():
					return
				case i.out <- packet:
				}
			}
		}
	}()
	return i.out
}

// quicPacket takes one QUIC handshake datagram. It answers the kernel for the
// datagrams that need no decision, and reports true when the datagram
// completed a hello for the daemon to judge.
func (i *Interceptor) quicPacket(p *packet, now time.Time) (interceptor.Packet, bool) {
	fromClient := p.direction == interceptor.Outbound
	flow := quic.Flow{
		Client: netip.AddrPortFrom(p.src, p.srcPort),
		Server: netip.AddrPortFrom(p.dst, p.dstPort),
	}
	if !fromClient {
		flow.Client, flow.Server = flow.Server, flow.Client
	}
	result := i.quic.Add(flow, fromClient, p.udpPayload, p, now)
	i.acceptAll(result.Release)
	switch result.Action {
	case quic.Pass:
		i.queue.verdict(p, interceptor.VerdictAccept)
	case quic.Drop:
		i.queue.verdict(p, interceptor.VerdictDrop)
	case quic.Judge:
		return interceptor.Packet{
			Direction: p.direction,
			SrcIP:     p.src,
			SrcPort:   p.srcPort,
			DstIP:     p.dst,
			DstPort:   p.dstPort,
			Payload:   result.Record,
			Transport: interceptor.TransportQUIC,
			Handle:    result.Ref,
		}, true
	}
	return interceptor.Packet{}, false
}

func (i *Interceptor) acceptAll(held []any) {
	for _, h := range held {
		i.queue.verdict(h.(*packet), interceptor.VerdictAccept)
	}
}

// releaseStaleQUIC lets through the datagrams of a hello that never became
// whole, or that was not judged in time.
func (i *Interceptor) releaseStaleQUIC(ctx context.Context) {
	ticker := time.NewTicker(quic.SweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			i.acceptAll(i.quic.Expire(now))
		}
	}
}

// Verdict applies the daemon's decision to a packet.
func (i *Interceptor) Verdict(ctx context.Context, p interceptor.Packet, v interceptor.Verdict) error {
	if i.queue == nil {
		return fmt.Errorf("the interceptor is not attached")
	}
	if ref, ok := p.Handle.(quic.Ref); ok {
		drop := v == interceptor.VerdictDrop
		kernel := interceptor.VerdictAccept
		if drop {
			kernel = interceptor.VerdictDrop
		}
		var first error
		for _, h := range i.quic.Decide(ref, drop, time.Now()) {
			if err := i.queue.verdict(h.(*packet), kernel); err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	raw, ok := p.Handle.(*packet)
	if !ok || raw == nil {
		return fmt.Errorf("the packet carries no handle")
	}
	if p.Finding != nil {
		// The tracker learns the verdict before the packet is answered for,
		// so that what the answer provokes finds it already known.
		client, server := netip.AddrPortFrom(raw.src, raw.srcPort), netip.AddrPortFrom(raw.dst, raw.dstPort)
		outbound := raw.direction == interceptor.Outbound
		if !outbound {
			client, server = server, client
		}
		i.protos.Resolve(p.Protocol, client, server, outbound, v == interceptor.VerdictDrop)
	}
	if v == interceptor.VerdictDrop {
		return i.refuse(raw)
	}
	// The earlier segments of a hello that spans several get the same
	// verdict.
	for _, peer := range raw.peers {
		i.queue.verdict(peer, v)
	}
	return i.queue.verdict(raw, v)
}

// refuse keeps a hello from arriving, every segment of it, and resets the
// local end of the connection where it can.
//
// A hello the host sent is answered by the reset chain. A hello the host
// received cannot be, because a reject there would answer the server, so its
// first segment is replaced by a reset: that segment carries the sequence
// number the local program is waiting for.
func (i *Interceptor) refuse(last *packet) error {
	segments := append(append([]*packet{}, last.peers...), last)
	chosen := -1
	var reset []byte
	switch {
	case last.direction == interceptor.Outbound && i.resets.Load():
		chosen = len(segments) - 1
	case last.direction == interceptor.Inbound:
		if r, ok := tcpreset.ToReceiver(segments[0].payload); ok {
			chosen, reset = 0, r
		}
	}
	var first error
	for n, p := range segments {
		var err error
		switch {
		case n != chosen:
			err = i.queue.verdict(p, interceptor.VerdictDrop)
		case reset != nil:
			err = i.queue.replace(p, reset)
		default:
			err = i.queue.reject(p)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Describe explains what is installed.
func (i *Interceptor) Describe() []string {
	return []string{
		fmt.Sprintf("interceptor: linux nftables table %s, netfilter queue %d, ports %v", TableName, i.opts.QueueNumber, i.currentPorts().TCP()),
		"fail open: the queue is bound with the fail open flag",
	}
}

// watchForDrift checks that the daemon's own table is still there.
//
// A queue that another tool flushed does not raise an error on the queue
// itself: the netlink socket is still open and still quiet. The table is
// therefore looked for, and its absence is the drift.
func (i *Interceptor) watchForDrift(ctx context.Context) {
	ticker := time.NewTicker(driftInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if i.tableIsGone() {
				i.reportDrift(fmt.Errorf("the nftables table %s is gone", TableName))
			}
		}
	}
}

// driftInterval is how often the table is looked for.
const driftInterval = 5 * time.Second

// tableIsGone reports whether the daemon's table has been removed.
func (i *Interceptor) tableIsGone() bool {
	i.mu.Lock()
	conn := i.conn
	attached := i.attached
	i.mu.Unlock()
	if !attached || conn == nil {
		return false
	}
	tables, err := conn.ListTables()
	if err != nil {
		// The listing could not be read. That is a drift in its own right,
		// because the rules cannot be relied on.
		return true
	}
	for _, table := range tables {
		if table.Name == TableName {
			return false
		}
	}
	return true
}

// reportDrift hands an error to whoever is watching for drift.
func (i *Interceptor) reportDrift(err error) {
	select {
	case i.drift <- err:
	default:
	}
}

// Drift reports that the firewall rules were changed underneath the daemon.
func (i *Interceptor) Drift() <-chan error {
	return i.drift
}

// Complete reports whether the interceptor sees every connection the host
// makes. It does once the queue is bound.
func (i *Interceptor) Complete() bool {
	return i.queue != nil
}

// Reason explains why the interceptor does not see the whole host.
func (i *Interceptor) Reason() string {
	if i.queue != nil {
		return ""
	}
	return "the netfilter queue is not bound, so the daemon is not intercepting"
}

// Restore reinstalls the firewall rules, which is what the watchdog calls
// after something else has flushed them.
func (i *Interceptor) Restore() error {
	if i.conn == nil {
		return fmt.Errorf("the interceptor is not attached")
	}
	// The chains may not exist, if the whole table was removed. They are
	// declared first, so that emptying them cannot fail the transaction.
	i.conn.AddTable(table())
	i.conn.AddChain(&nftables.Chain{Table: table(), Name: OutputChain})
	i.conn.AddChain(&nftables.Chain{Table: table(), Name: PreroutingChain})
	_ = i.conn.Flush()
	flushChain(i.conn, OutputChain)
	flushChain(i.conn, PreroutingChain)
	if err := install(i.conn, i.opts.QueueNumber, i.currentPorts()); err != nil {
		return err
	}
	i.resets.Store(installReset(i.conn) == nil)
	return nil
}

func (i *Interceptor) currentPorts() interceptor.Ports {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.ports
}

// SetPorts changes what is inspected. When the interceptor is attached the
// rules are replaced in one transaction.
func (i *Interceptor) SetPorts(ports interceptor.Ports) error {
	i.mu.Lock()
	previous := i.ports
	i.ports = ports
	attached := i.attached
	conn := i.conn
	i.mu.Unlock()
	if !attached || previous.Equal(ports) {
		return nil
	}
	flushChain(conn, OutputChain)
	flushChain(conn, PreroutingChain)
	if err := install(conn, i.opts.QueueNumber, ports); err != nil {
		i.mu.Lock()
		i.ports = previous
		i.mu.Unlock()
		return fmt.Errorf("cannot inspect the new ports: %w", err)
	}
	return nil
}

// releaseStale lets through the segments of a hello that never became whole.
func (i *Interceptor) releaseStale(ctx context.Context) {
	ticker := time.NewTicker(helloHold / 4)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, p := range i.reasm.expire(time.Now()) {
				i.queue.verdict(p, interceptor.VerdictAccept)
			}
		}
	}
}
