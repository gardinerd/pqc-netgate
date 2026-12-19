// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"encoding/binary"
	"strconv"
	"sync"
	"time"
)

// A post-quantum hello is longer than one TCP segment: the key share of a
// hybrid group alone is more than a thousand bytes. The handshake is only
// understood once the whole record is in hand, so the segments that carry it
// are held in the queue until the last one arrives. The daemon then judges
// the hello once, and its verdict applies to every segment that was held.

const (
	// helloHold is how long the segments of one hello are held. A hello
	// that is not whole by then is let through, because holding a
	// connection is worse than missing one handshake.
	helloHold = time.Second

	// maxHelloFlows bounds the connections held at once.
	maxHelloFlows = 1024

	// maxHelloBytes bounds one hello. A TLS record carries at most 16 KB.
	maxHelloBytes = 16*1024 + 5
)

// outcome says what the reassembler decided for a packet.
type outcome int

const (
	// outcomeIgnore means the packet is not part of a handshake and is let
	// through at once.
	outcomeIgnore outcome = iota
	// outcomeHeld means the packet is kept until the rest of the hello
	// arrives.
	outcomeHeld
	// outcomeWhole means the hello is complete and the daemon can judge it.
	outcomeWhole
	// outcomeRelease means the hello could not be put together, so the packet
	// and every packet held for it are let through.
	outcomeRelease
	// outcomeOverflow means the packet opens a hello and there is no room to
	// hold it, so it is let through unread.
	outcomeOverflow
)

// held is one hello that is being put together.
type held struct {
	started time.Time
	next    uint32
	need    int
	data    []byte
	packets []*packet
}

// reassembler puts the segments of a handshake record back together.
type reassembler struct {
	mu    sync.Mutex
	flows map[string]*held
}

func newReassembler() *reassembler {
	return &reassembler{flows: map[string]*held{}}
}

// flowKey names a connection in the direction a packet travels.
func (p *packet) flowKey() string {
	return p.src.String() + ":" + strconv.Itoa(int(p.srcPort)) + ">" +
		p.dst.String() + ":" + strconv.Itoa(int(p.dstPort))
}

// add takes one packet. For outcomeWhole it returns the whole record, and
// the earlier segments are in the packet's peers. For outcomeRelease it
// returns the packets to let through, this one included.
func (r *reassembler) add(p *packet, now time.Time) (outcome, []byte, []*packet) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := p.flowKey()
	if h, ok := r.flows[key]; ok {
		if len(p.tcpPayload) == 0 {
			return outcomeIgnore, nil, nil
		}
		if p.seq != h.next || len(h.data)+len(p.tcpPayload) > maxHelloBytes {
			delete(r.flows, key)
			return outcomeRelease, nil, append(h.packets, p)
		}
		h.data = append(h.data, p.tcpPayload...)
		h.next += uint32(len(p.tcpPayload))
		if len(h.data) < h.need {
			h.packets = append(h.packets, p)
			return outcomeHeld, nil, nil
		}
		delete(r.flows, key)
		p.peers = h.packets
		return outcomeWhole, h.data, nil
	}

	if len(p.tcpPayload) < 5 || p.tcpPayload[0] != tlsHandshakeRecord {
		return outcomeIgnore, nil, nil
	}
	need := 5 + int(binary.BigEndian.Uint16(p.tcpPayload[3:5]))
	if len(p.tcpPayload) >= need {
		return outcomeWhole, p.tcpPayload, nil
	}
	if len(r.flows) >= maxHelloFlows {
		return outcomeOverflow, nil, nil
	}
	r.flows[key] = &held{
		started: now,
		next:    p.seq + uint32(len(p.tcpPayload)),
		need:    need,
		data:    append([]byte(nil), p.tcpPayload...),
		packets: []*packet{p},
	}
	return outcomeHeld, nil, nil
}

// expire gives back the packets of every hello that has waited too long, one
// list for each hello.
func (r *reassembler) expire(now time.Time) [][]*packet {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][]*packet
	for key, h := range r.flows {
		if now.Sub(h.started) >= helloHold {
			out = append(out, h.packets)
			delete(r.flows, key)
		}
	}
	return out
}
