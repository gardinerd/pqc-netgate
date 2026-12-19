// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package darwin

import (
	"encoding/binary"
	"strconv"
	"sync"
	"time"
)

// A post-quantum hello is longer than one TCP segment, and the handshake is
// only understood once the whole record is in hand, so the segments that carry
// it are kept until the last one arrives.
const (
	// helloHold is how long the segments of one hello are kept. A hello that
	// is not whole by then is dropped from the table: one handshake is missed.
	helloHold = time.Second
	// maxHelloFlows bounds the connections kept at once.
	maxHelloFlows = 1024
	// maxHelloBytes bounds one hello. A TLS record carries at most 16 KB.
	maxHelloBytes = 16*1024 + 5
	// recordHandshake is the TLS record type that carries a handshake message.
	recordHandshake = 0x16
)

type held struct {
	started time.Time
	next    uint32
	need    int
	data    []byte
}

// reassembler puts the segments of a handshake record back together.
type reassembler struct {
	mu    sync.Mutex
	flows map[string]*held
}

func newReassembler() *reassembler {
	return &reassembler{flows: map[string]*held{}}
}

func (p *packet) flowKey() string {
	return p.src.String() + ":" + strconv.Itoa(int(p.srcPort)) + ">" +
		p.dst.String() + ":" + strconv.Itoa(int(p.dstPort))
}

// add takes one TCP segment. It returns the whole record when the segment
// completes one.
func (r *reassembler) add(p *packet, now time.Time) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := p.flowKey()
	if h, ok := r.flows[key]; ok {
		if len(p.payload) == 0 {
			return nil, false
		}
		// A segment out of order, or one that would make the hello longer
		// than a record can be, ends the attempt.
		if p.seq != h.next || len(h.data)+len(p.payload) > maxHelloBytes {
			delete(r.flows, key)
			return nil, false
		}
		h.data = append(h.data, p.payload...)
		h.next += uint32(len(p.payload))
		if len(h.data) < h.need {
			return nil, false
		}
		delete(r.flows, key)
		return h.data, true
	}
	if len(p.payload) < 5 || p.payload[0] != recordHandshake {
		return nil, false
	}
	need := 5 + int(binary.BigEndian.Uint16(p.payload[3:5]))
	if len(p.payload) >= need {
		return p.payload, true
	}
	if len(r.flows) >= maxHelloFlows {
		return nil, false
	}
	r.flows[key] = &held{
		started: now,
		next:    p.seq + uint32(len(p.payload)),
		need:    need,
		data:    append([]byte(nil), p.payload...),
	}
	return nil, false
}

// expire forgets every hello that has waited too long.
func (r *reassembler) expire(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, h := range r.flows {
		if now.Sub(h.started) >= helloHold {
			delete(r.flows, key)
		}
	}
}

// size is the number of hellos that are being put together.
func (r *reassembler) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.flows)
}
