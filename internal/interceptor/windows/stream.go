// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"fmt"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

// The bounds on what the daemon holds for the connections in flight.
const (
	// maxStreamBytes is how much of one connection the reassembler holds. A
	// handshake that claims to be larger than this is not a handshake, and
	// holding it would let one connection use all the memory the daemon has.
	maxStreamBytes = 32 * 1024
	// maxPendingSegments is how many out of order segments the reassembler
	// holds while it waits for the gap in front of them to fill.
	maxPendingSegments = 64
	// maxConnections is how many connections the daemon reassembles at once.
	maxConnections = 4096
	// streamIdle is how long a connection is held after its last packet. A
	// segment that is repeated arrives well inside this, and the repeated
	// bytes are then dropped rather than given again.
	streamIdle = 30 * time.Second
)

// streamTable holds the reassembly state of the connections in flight.
type streamTable struct {
	// swept is when the table was last looked through for idle connections.
	swept time.Time
	mu    sync.Mutex
	// streams is keyed by the connection and the direction, because the two
	// directions of a connection carry their own bytes and their own sequence
	// numbers.
	streams map[string]*stream
}

// newStreamTable returns an empty table.
func newStreamTable() *streamTable {
	return &streamTable{streams: map[string]*stream{}}
}

// key names one direction of one connection.
func key(direction interceptor.Direction, p packet) string {
	return fmt.Sprintf("%d|%s:%d|%s:%d", direction, p.src, p.srcPort, p.dst, p.dstPort)
}

// wantedMessage names the handshake message a direction carries.
//
// The daemon reads the client's hello from the traffic the host sends and the
// server's hello from the traffic it receives. The other messages of a
// handshake carry nothing the daemon uses, and passing them on would count as
// a message the daemon could not read.
func wantedMessage(direction interceptor.Direction) uint8 {
	if direction == interceptor.Inbound {
		return handshakeServerHello
	}
	return handshakeClientHello
}

// add puts a packet into the stream of its connection and returns the
// handshake messages that are now whole.
func (t *streamTable) add(direction interceptor.Direction, p packet) ([]handshakeMessage, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.expire()
	name := key(direction, p)
	s, ok := t.streams[name]
	if !ok {
		if len(t.streams) >= maxConnections {
			return nil, fmt.Errorf("too many connections are in flight")
		}
		s = newStream(wantedMessage(direction))
		t.streams[name] = s
	}
	return s.add(p)
}

// origin returns the sequence number the data of a connection starts at.
func (t *streamTable) origin(direction interceptor.Direction, p packet) (uint32, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.streams[key(direction, p)]
	if !ok || !s.started {
		return 0, false
	}
	return s.origin, true
}

// forget releases the state of a connection.
func (t *streamTable) forget(direction interceptor.Direction, p packet) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.streams, key(direction, p))
}

// expire releases the connections that have gone quiet.
func (t *streamTable) expire() {
	// This is called for every packet, and looks at every connection, so it
	// does its work at most once a second.
	now := time.Now()
	if now.Sub(t.swept) < time.Second {
		return
	}
	t.swept = now
	cutoff := now.Add(-streamIdle)
	for name, s := range t.streams {
		if s.seen.Before(cutoff) {
			delete(t.streams, name)
		}
	}
}

// stream holds the reassembly state of one direction of one connection.
//
// TCP delivers the bytes of a connection in order, but the packets arrive in
// whatever order the network chose, and a segment may be repeated. The
// stream therefore keeps the bytes that arrived early and puts them back
// together as the gap in front of them is filled.
type stream struct {
	// want is the handshake message this direction carries.
	want uint8
	// next is the sequence number the stream expects next.
	next uint32
	// started says whether the stream has seen a packet yet.
	started bool
	// origin is the sequence number of the first byte of data the stream
	// expected, which is where the opening segment of a hello starts. It is
	// what ties the handshake the daemon judges to the segment that was held
	// for it.
	origin uint32
	// pending holds the segments that arrived before the one the stream was
	// waiting for, keyed by their sequence number.
	pending map[uint32][]byte
	// held is how many bytes the pending segments hold.
	held int
	// reader takes the handshake messages out of the reassembled bytes.
	reader *recordReader
	// delivered says whether the message this direction carries has been
	// given.
	delivered bool
	// seen is when the stream last received a packet.
	seen time.Time
}

// newStream returns an empty stream.
func newStream(want uint8) *stream {
	return &stream{
		want:    want,
		pending: map[uint32][]byte{},
		reader:  newRecordReader(maxStreamBytes),
	}
}

// add puts a packet into the stream and returns the handshake messages that
// are now whole.
func (s *stream) add(p packet) ([]handshakeMessage, error) {
	s.seen = time.Now()
	if s.delivered {
		// The message this direction carries has been given. The bytes that
		// follow it are of no use to the daemon, so they are dropped rather
		// than held.
		return nil, nil
	}
	if !s.started {
		s.started = true
		// The first sequence number the stream sees is the one it starts
		// from, unless the connection opened with a synchronisation packet,
		// which carries a sequence number of its own.
		s.next = p.seq
		if p.syn {
			s.next = p.seq + 1
		}
		s.origin = s.next
	}
	if p.syn && len(p.payload) == 0 {
		// The synchronisation packet carries no data.
		return nil, nil
	}
	// A segment that arrives before the one the stream is waiting for is
	// kept until the gap in front of it is filled.
	if p.seq != s.next {
		if seqLess(p.seq, s.next) {
			// The segment repeats bytes the stream already has.
			trimmed, ok := trimTo(s.next, p)
			if !ok {
				return nil, nil
			}
			p = trimmed
		} else {
			if len(s.pending) >= maxPendingSegments {
				return nil, fmt.Errorf("too many segments are waiting for a gap to fill")
			}
			if _, held := s.pending[p.seq]; !held {
				s.pending[p.seq] = p.payload
				s.held += len(p.payload)
			}
			if s.held > maxStreamBytes {
				return nil, fmt.Errorf("the connection is holding more than the daemon will allow")
			}
			return nil, nil
		}
	}
	s.next = p.seq + uint32(len(p.payload))
	messages, err := s.reader.push(p.payload)
	if err != nil {
		return nil, err
	}
	// The segment that arrived may have filled the gap in front of others
	// that were waiting.
	for {
		next, ok := s.pending[s.next]
		if !ok {
			break
		}
		delete(s.pending, s.next)
		s.held -= len(next)
		s.next += uint32(len(next))
		found, err := s.reader.push(next)
		if err != nil {
			return nil, err
		}
		messages = append(messages, found...)
	}
	return s.keep(messages), nil
}

// keep returns the messages this direction carries, and records that the
// message was given.
//
// The buffers are released once the message has been given, because the bytes
// that follow it are of no use to the daemon and there is no reason to hold
// them while the connection waits to be forgotten.
func (s *stream) keep(messages []handshakeMessage) []handshakeMessage {
	out := make([]handshakeMessage, 0, len(messages))
	for _, m := range messages {
		if m.typ != s.want {
			continue
		}
		s.delivered = true
		out = append(out, m)
	}
	if s.delivered {
		s.reader.release()
		s.pending = map[uint32][]byte{}
		s.held = 0
	}
	return out
}

// seqLess says whether a sequence number comes before another.
//
// The sequence numbers wrap, so they are compared as the signed difference
// of the two, which is what the protocol does.
func seqLess(a, b uint32) bool {
	return int32(a-b) < 0
}

// trimTo removes the bytes the stream already has from the front of a
// segment, and reports whether anything is left.
func trimTo(next uint32, p packet) (packet, bool) {
	if seqLess(next, p.seq) {
		return p, false
	}
	skip := int(next - p.seq)
	if skip >= len(p.payload) {
		return p, false
	}
	p.payload = p.payload[skip:]
	p.seq = next
	return p, true
}
