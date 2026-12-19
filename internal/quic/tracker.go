// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

const (
	// holdFor is how long datagrams are held for a hello to become whole and
	// be judged. After that they are let through.
	holdFor = time.Second
	// rememberFor is how long a connection is remembered, so that the
	// datagrams it sends again get the same answer.
	rememberFor = 30 * time.Second
	// SweepEvery is how often a caller should call Expire.
	SweepEvery = holdFor / 4

	maxFlows   = 4096
	maxHeld    = 32
	maxMessage = 16 * 1024

	clientHello = 1
	serverHello = 2
)

// Flow names a QUIC connection by its two ends.
type Flow struct {
	Client netip.AddrPort
	Server netip.AddrPort
}

// Ref names a hello that is waiting for a verdict.
type Ref struct {
	Flow       Flow
	generation uint64
}

// Action says what to do with a datagram that was given to the tracker.
type Action int

const (
	// Pass means the datagram goes on its way now.
	Pass Action = iota
	// Hold means the tracker has kept the datagram. It comes back from
	// Decide or Expire.
	Hold
	// Judge means the datagram completed a hello. The tracker has kept it,
	// and the caller asks for a verdict and passes it to Decide.
	Judge
	// Drop means the datagram belongs to a connection that was refused.
	Drop
)

// Result is the tracker's answer for one datagram.
type Result struct {
	Action Action
	// Record is the hello, framed as a TLS handshake record. It is set for
	// Judge.
	Record []byte
	// Ref is what the verdict is given back with. It is set for Judge.
	Ref Ref
	// Release holds datagrams kept earlier that are no longer wanted and go
	// on their way now.
	Release []any
	// Full says the datagram is let through because the tracker holds as many
	// connections as it can, and not because it was judged to need no
	// decision.
	Full bool
}

type state int

const (
	readingClient state = iota
	judgingClient
	readingServer
	judgingServer
	finished
	refused
)

type stream struct {
	chunks []Chunk
}

// add takes more of the stream, and returns the first handshake message once
// all of it has arrived. Pieces may arrive in any order and may overlap.
func (s *stream) add(more []Chunk) (message []byte, tooLong bool) {
	for _, c := range more {
		if c.Offset+uint64(len(c.Data)) > maxMessage || len(s.chunks) >= 256 {
			return nil, true
		}
		s.chunks = append(s.chunks, Chunk{Offset: c.Offset, Data: append([]byte(nil), c.Data...)})
	}
	var whole []byte
	for grew := true; grew; {
		grew = false
		for _, c := range s.chunks {
			have := uint64(len(whole))
			if c.Offset <= have && c.Offset+uint64(len(c.Data)) > have {
				whole = append(whole, c.Data[have-c.Offset:]...)
				grew = true
			}
		}
	}
	if len(whole) < 4 {
		return nil, false
	}
	need := 4 + int(whole[1])<<16 + int(whole[2])<<8 + int(whole[3])
	if need > maxMessage {
		return nil, true
	}
	if len(whole) < need {
		return nil, false
	}
	return whole[:need], false
}

type connection struct {
	dcid       []byte
	state      state
	stream     stream
	held       []any
	since      time.Time
	generation uint64
}

// Tracker follows the handshakes of the QUIC connections of a host. It says
// which datagrams to hold, hands over each hello once it is whole, and
// remembers the verdict. It is safe for use from several goroutines.
type Tracker struct {
	mu          sync.Mutex
	decoder     Decoder
	flows       map[Flow]*connection
	generations uint64
}

// NewTracker returns a tracker with no connections, which reads Initial
// packets in this process.
func NewTracker() *Tracker {
	return NewTrackerWith(nil)
}

// NewTrackerWith returns a tracker that has Initial packets read by d. A nil
// d reads them in this process.
func NewTrackerWith(d Decoder) *Tracker {
	if d == nil {
		d = localDecoder{}
	}
	return &Tracker{decoder: d, flows: map[Flow]*connection{}}
}

// Add takes one UDP payload. fromClient says whether it travels towards the
// server. The handle is the caller's own name for the datagram, and is what
// Decide and Expire give back if the datagram is held.
func (t *Tracker) Add(f Flow, fromClient bool, datagram []byte, handle any, now time.Time) Result {
	t.mu.Lock()
	defer t.mu.Unlock()

	c := t.flows[f]

	var chunks []Chunk
	if fromClient {
		var known, fresh []byte
		if c != nil {
			known = c.dcid
		}
		chunks, fresh = t.decoder.Decode(datagram, known, true)
		if fresh != nil {
			// The client has started over: a new connection from the same
			// port, or the same one again after a Retry.
			var release []any
			if c != nil {
				release = c.held
			} else if len(t.flows) >= maxFlows {
				return Result{Action: Pass, Full: true}
			}
			t.generations++
			c = &connection{dcid: fresh, since: now, generation: t.generations}
			t.flows[f] = c
			r := t.read(f, c, chunks, clientHello, handle, now)
			r.Release = append(r.Release, release...)
			return r
		}
	}
	if c == nil {
		return Result{Action: Pass}
	}

	switch c.state {
	case refused:
		c.since = now
		return Result{Action: Drop}
	case finished:
		return Result{Action: Pass}
	case judgingClient:
		if fromClient {
			return t.hold(c, handle)
		}
		return Result{Action: Pass}
	case judgingServer:
		if !fromClient {
			return t.hold(c, handle)
		}
		return Result{Action: Pass}
	case readingClient:
		if fromClient {
			return t.read(f, c, chunks, clientHello, handle, now)
		}
		return Result{Action: Pass}
	default: // readingServer
		if fromClient {
			return Result{Action: Pass}
		}
		chunks, _ = t.decoder.Decode(datagram, c.dcid, false)
		if len(chunks) == 0 {
			// An acknowledgement, or a packet that comes after the hello.
			return Result{Action: Pass}
		}
		if len(c.held) == 0 {
			c.since = now
		}
		return t.read(f, c, chunks, serverHello, handle, now)
	}
}

func (t *Tracker) hold(c *connection, handle any) Result {
	if len(c.held) >= maxHeld {
		release := c.held
		c.held, c.state = nil, finished
		return Result{Action: Pass, Release: release}
	}
	c.held = append(c.held, handle)
	return Result{Action: Hold}
}

func (t *Tracker) read(f Flow, c *connection, chunks []Chunk, want byte, handle any, now time.Time) Result {
	message, tooLong := c.stream.add(chunks)
	if tooLong || message != nil && message[0] != want {
		release := c.held
		c.held, c.state, c.stream = nil, finished, stream{}
		return Result{Action: Pass, Release: release}
	}
	r := t.hold(c, handle)
	if r.Action != Hold || message == nil {
		return r
	}
	if want == clientHello {
		c.state = judgingClient
	} else {
		c.state = judgingServer
	}
	c.stream = stream{}
	record := []byte{0x16, 0x03, 0x03}
	record = binary.BigEndian.AppendUint16(record, uint16(len(message)))
	return Result{Action: Judge, Record: append(record, message...), Ref: Ref{Flow: f, generation: c.generation}}
}

// Decide records the verdict for a hello and returns the datagrams that were
// held for it. The caller sends them on if drop is false and discards them
// if it is true. A verdict that comes too late returns nothing.
func (t *Tracker) Decide(ref Ref, drop bool, now time.Time) []any {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.flows[ref.Flow]
	if c == nil || c.generation != ref.generation || c.state != judgingClient && c.state != judgingServer {
		return nil
	}
	held := c.held
	c.held, c.since = nil, now
	switch {
	case drop:
		c.state = refused
	case c.state == judgingClient:
		c.state = readingServer
	default:
		c.state = finished
	}
	return held
}

// Expire returns the datagrams that have been held for too long, which the
// caller sends on, and forgets the connections that have gone quiet.
func (t *Tracker) Expire(now time.Time) []any {
	t.mu.Lock()
	defer t.mu.Unlock()
	var release []any
	for f, c := range t.flows {
		age := now.Sub(c.since)
		switch {
		case len(c.held) > 0 && age >= holdFor:
			release = append(release, c.held...)
			c.held, c.state, c.since, c.stream = nil, finished, now, stream{}
		case len(c.held) == 0 && age >= rememberFor:
			delete(t.flows, f)
		}
	}
	return release
}

// Drain returns every datagram that is held and forgets all connections. It
// is for a daemon that is stopping.
func (t *Tracker) Drain() []any {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []any
	for _, c := range t.flows {
		out = append(out, c.held...)
	}
	t.flows = map[Flow]*connection{}
	return out
}

// Overdue reports whether datagrams are still held long after they should
// have been released, which means the caller has stopped calling Expire.
func (t *Tracker) Overdue(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.flows {
		if len(c.held) > 0 && now.Sub(c.since) >= 3*holdFor {
			return true
		}
	}
	return false
}
