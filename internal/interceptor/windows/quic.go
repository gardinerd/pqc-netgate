// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/quic"
)

const protocolUDP = 17

// quicFilter selects the QUIC handshake packets on the inspected ports. A QUIC
// packet with a long header has the top bit of its first byte set, and only
// the packets of the handshake have one, so the rest of a connection never
// passes through the daemon.
func quicFilter(ports []uint16) string {
	side := func(field string) string {
		parts := make([]string, 0, len(ports))
		for _, port := range ports {
			parts = append(parts, fmt.Sprintf("udp.%s == %d", field, port))
		}
		return "(" + strings.Join(parts, " or ") + ")"
	}
	return fmt.Sprintf(
		"(outbound and udp and %s and udp.PayloadLength > 0 and udp.Payload[0] >= 0x80) or "+
			"(inbound and udp and %s and udp.PayloadLength > 0 and udp.Payload[0] >= 0x80)",
		side("DstPort"), side("SrcPort"))
}

// datagram is a UDP packet read down to its ends and its payload.
type datagram struct {
	src, dst netip.AddrPort
	payload  []byte
}

func parseDatagram(raw []byte) (datagram, bool) {
	if len(raw) < 20 {
		return datagram{}, false
	}
	var src, dst netip.Addr
	var offset int
	switch raw[0] >> 4 {
	case 4:
		offset = int(raw[0]&0x0f) * 4
		if offset < 20 || raw[9] != protocolUDP || binary.BigEndian.Uint16(raw[6:8])&0x1fff != 0 {
			return datagram{}, false
		}
		src, dst = netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20]))
	case 6:
		if len(raw) < 40 {
			return datagram{}, false
		}
		next := raw[6]
		offset = 40
		for next == 0 || next == 43 || next == 60 {
			if len(raw) < offset+8 {
				return datagram{}, false
			}
			next = raw[offset]
			offset += (int(raw[offset+1]) + 1) * 8
		}
		if next != protocolUDP {
			return datagram{}, false
		}
		src, dst = netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
	default:
		return datagram{}, false
	}
	if len(raw) < offset+8 {
		return datagram{}, false
	}
	udp := raw[offset:]
	return datagram{
		src:     netip.AddrPortFrom(src, binary.BigEndian.Uint16(udp[0:2])),
		dst:     netip.AddrPortFrom(dst, binary.BigEndian.Uint16(udp[2:4])),
		payload: udp[8:],
	}, true
}

// sniffed adapts a handle that only reads. The packets it sees are already on
// their way, so there is nothing to send.
type sniffed struct{ session }

func (s sniffed) recvHeld() ([]byte, []byte, error) {
	data, err := s.recv()
	return data, nil, err
}

func (sniffed) send([]byte, []byte) error { return nil }

// quicWatcher follows the QUIC handshakes that one driver handle hands over.
// With a handle that holds, a refused hello is never sent. With a handle that
// only reads, the hellos are judged and recorded and nothing is refused.
type quicWatcher struct {
	session holdSession
	ports   []uint16
	tracker *quic.Tracker
	now     func() time.Time
	wg      sync.WaitGroup
	done    chan struct{}
	once    sync.Once

	mu sync.Mutex
	// busy is when the read loop took the datagram it is working on, and zero
	// while it is waiting for one.
	busy time.Time
	// strict says whether connections to an address are refused when the
	// daemon cannot judge them. It is nil when no zone asks for it.
	strict func(netip.Addr) bool
}

func newQUICWatcher(s holdSession, ports []uint16) *quicWatcher {
	return &quicWatcher{session: s, ports: ports, tracker: quic.NewTracker(), now: time.Now, done: make(chan struct{})}
}

// run reads datagrams until the handle is shut down, and hands each hello
// that is ready for a verdict to out.
func (w *quicWatcher) run(ctx context.Context, out chan<- interceptor.Packet) {
	for {
		data, addr, err := w.session.recvHeld()
		if err != nil {
			return
		}
		w.setBusy(w.now())
		packet, judge := w.receive(data, addr)
		w.setBusy(time.Time{})
		if !judge {
			continue
		}
		select {
		case out <- packet:
		case <-ctx.Done():
			return
		}
	}
}

func (w *quicWatcher) receive(data, addr []byte) (interceptor.Packet, bool) {
	held := heldPacket{data: data, addr: addr}
	d, ok := parseDatagram(data)
	if !ok {
		w.release(held)
		return interceptor.Packet{}, false
	}
	fromClient := slices.Contains(w.ports, d.dst.Port())
	flow := quic.Flow{Client: d.src, Server: d.dst}
	direction := interceptor.Outbound
	if !fromClient {
		flow.Client, flow.Server = d.dst, d.src
		direction = interceptor.Inbound
	}
	result := w.tracker.Add(flow, fromClient, d.payload, held, w.now())
	w.giveUpAll(result.Release)
	switch result.Action {
	case quic.Pass:
		if result.Full {
			w.giveUpAll([]any{held})
			break
		}
		w.release(held)
	case quic.Judge:
		return interceptor.Packet{
			Direction: direction,
			SrcIP:     d.src.Addr(),
			SrcPort:   d.src.Port(),
			DstIP:     d.dst.Addr(),
			DstPort:   d.dst.Port(),
			Payload:   result.Record,
			Transport: interceptor.TransportQUIC,
			Handle:    result.Ref,
		}, true
	}
	return interceptor.Packet{}, false
}

func (w *quicWatcher) verdict(ref quic.Ref, v interceptor.Verdict) {
	drop := v == interceptor.VerdictDrop
	held := w.tracker.Decide(ref, drop, w.now())
	if !drop {
		w.releaseAll(held)
	}
}

func (w *quicWatcher) release(p heldPacket) {
	// A datagram that cannot be put back is one the peer sends again.
	_ = w.session.send(p.data, p.addr)
}

func (w *quicWatcher) releaseAll(held []any) {
	for _, h := range held {
		w.release(h.(heldPacket))
	}
}

// giveUpAll answers for datagrams that were held and are no longer wanted, which
// the tracker could not judge. They go on their way, except those of a zone
// that refuses what the daemon cannot judge, which are dropped.
func (w *quicWatcher) giveUpAll(held []any) {
	for _, h := range held {
		p := h.(heldPacket)
		if w.failsClosed(p.data) {
			continue
		}
		w.release(p)
	}
}

// failsClosed says whether a datagram is to or from an address of a zone that
// refuses what the daemon cannot judge.
func (w *quicWatcher) failsClosed(data []byte) bool {
	if w.strict == nil {
		return false
	}
	d, ok := parseDatagram(data)
	if !ok {
		return false
	}
	peer := d.src.Addr()
	if slices.Contains(w.ports, d.dst.Port()) {
		peer = d.dst.Addr()
	}
	return w.strict(peer)
}

func (w *quicWatcher) sweep() {
	w.giveUpAll(w.tracker.Expire(w.now()))
}

func (w *quicWatcher) sweepLoop(ctx context.Context) {
	defer w.wg.Done()
	ticker := time.NewTicker(quic.SweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case <-ticker.C:
			w.sweep()
		}
	}
}

func (w *quicWatcher) setBusy(t time.Time) {
	w.mu.Lock()
	w.busy = t
	w.mu.Unlock()
}

// healthy reports whether datagrams are moving.
func (w *quicWatcher) healthy() bool {
	now := w.now()
	w.mu.Lock()
	busy := w.busy
	w.mu.Unlock()
	if !busy.IsZero() && now.Sub(busy) >= 2*holdTimeout {
		return false
	}
	return !w.tracker.Overdue(now)
}

// stop closes the handle and lets every held datagram go.
func (w *quicWatcher) stop() {
	w.once.Do(func() { close(w.done) })
	w.session.shutdown()
	w.wg.Wait()
	w.giveUpAll(w.tracker.Drain())
	w.session.close()
}
