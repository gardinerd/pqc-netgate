// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package protoinspect follows the unencrypted start of connections that do
// not begin with TLS: the SSH key exchange, and the STARTTLS style upgrades
// of SMTP, IMAP and PostgreSQL.
//
// A Tracker is given the segments of a connection in the order they arrive
// and says what to do with each. A connection can only be refused at a segment
// that completes something there is to judge. The caller reports the verdict
// with Resolve: until then nothing more is taken from the side that is
// waiting, and after a refusal nothing more of the connection passes.
package protoinspect

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// The protocols a Tracker can follow.
const (
	SSH      = "ssh"
	SMTP     = "smtp"
	IMAP     = "imap"
	Postgres = "postgres"
)

// Finding is what was learned from the unencrypted part of a connection.
type Finding struct {
	Protocol string

	// ClientKex and ServerKex are the key exchange methods each side of an
	// SSH connection listed. A side that has not spoken yet is nil.
	ClientKex, ServerKex           []string
	ClientSoftware, ServerSoftware string

	// Known says the server's answer about the upgrade was seen, Offered that
	// the server offered or accepted it, Requested that the client asked for
	// it, and Upgraded that the connection is switching to TLS. A finding
	// with Upgraded false is a client about to carry on in plaintext.
	Known, Offered, Requested, Upgraded bool
}

// Action says what to do with a segment.
type Action uint8

const (
	// Pass lets the segment through and keeps following the connection.
	Pass Action = iota
	// Judge asks for a verdict on the segment, from the Finding.
	Judge
	// Done lets the segment through. Nothing more will be learned from the
	// connection.
	Done
	// TLS says the connection has switched to TLS and the segment belongs to
	// the TLS parser.
	TLS
	// Drop says the segment must not pass: its connection was refused, or it
	// follows a message whose verdict has not come yet.
	Drop
)

// Segment is one TCP segment.
type Segment struct {
	FromClient     bool
	Client, Server netip.AddrPort
	Seq            uint32
	Payload        []byte
}

const (
	maxFlows   = 4096
	flowFor    = 2 * time.Minute
	maxBuffer  = 64 * 1024
	maxLine    = 16 * 1024
	maxSSHList = 16 * 1024
	// verdictWithin is how long a verdict is waited for. After it the
	// connection carries on as if it had been allowed.
	verdictWithin = time.Second
)

type key struct {
	protocol       string
	client, server netip.AddrPort
}

// side is what is known about one direction of a connection.
type side struct {
	started bool
	next    uint32
	buf     []byte
	// judged is true once a segment of this side was sent for a verdict, and
	// judgedSeq is the sequence number of its last byte.
	judged    bool
	judgedSeq uint32
	// waiting is when a verdict was asked for on this side, and zero once it
	// has come.
	waiting time.Time
}

type flow struct {
	seen           time.Time
	client, server side
	finding        Finding
	// asked is the request the client is waiting for an answer to, and tag
	// is the IMAP tag it used.
	asked    string
	tag      string
	upgraded bool
	finished bool
	refused  bool
}

func (s *side) awaiting(now time.Time) bool {
	return !s.waiting.IsZero() && now.Sub(s.waiting) < verdictWithin
}

// Inspector is what an interceptor needs from a Tracker. The tracker can be
// in this process or in another one.
type Inspector interface {
	Segment(protocol string, s Segment, now time.Time) (Action, Finding)
	Resolve(protocol string, client, server netip.AddrPort, fromClient, drop bool)
}

// Resolve records the verdict on a segment that Segment said to Judge.
// fromClient says which side sent that segment.
func (t *Tracker) Resolve(protocol string, client, server netip.AddrPort, fromClient, drop bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[key{protocol, client, server}]
	if f == nil {
		return
	}
	if fromClient {
		f.client.waiting = time.Time{}
	} else {
		f.server.waiting = time.Time{}
	}
	f.refused = f.refused || drop
}

// Tracker follows connections. It is safe for concurrent use.
type Tracker struct {
	// swept is when a full table was last looked through for connections
	// that have gone quiet.
	swept time.Time
	mu    sync.Mutex
	flows map[key]*flow
}

// New returns an empty Tracker.
func New() *Tracker { return &Tracker{flows: map[key]*flow{}} }

// Segment takes the next segment of a connection that is inspected as the
// given protocol.
func (t *Tracker) Segment(protocol string, s Segment, now time.Time) (Action, Finding) {
	if len(s.Payload) == 0 {
		return Pass, Finding{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	k := key{protocol, s.Client, s.Server}
	f := t.flows[k]
	if f != nil && now.Sub(f.seen) > flowFor {
		delete(t.flows, k)
		f = nil
	}
	if f == nil {
		switch opening(protocol, s) {
		case startsTLS:
			return TLS, Finding{}
		case startsNothing:
			return Done, Finding{}
		case startsUnclear:
			return Pass, Finding{}
		}
		if len(t.flows) >= maxFlows {
			// Looking at every connection is too much to do for each new one
			// while the table stays full.
			if now.Sub(t.swept) >= time.Second {
				t.swept = now
				for old, of := range t.flows {
					if now.Sub(of.seen) > flowFor {
						delete(t.flows, old)
					}
				}
			}
			if len(t.flows) >= maxFlows {
				return Pass, Finding{}
			}
		}
		f = &flow{finding: Finding{Protocol: protocol}}
		t.flows[k] = f
	}
	f.seen = now
	if f.refused {
		return Drop, Finding{}
	}

	this := &f.server
	if s.FromClient {
		this = &f.client
	}
	end := s.Seq + uint32(len(s.Payload))
	data := s.Payload
	if this.started {
		if int32(end-this.next) <= 0 {
			// A retransmission. One that carries a byte that was judged is
			// judged again, so that a refused segment stays refused.
			if this.judged && int32(this.judgedSeq-s.Seq) >= 0 && int32(end-this.judgedSeq) > 0 {
				this.waiting = now
				return Judge, f.snapshot()
			}
			return Pass, Finding{}
		}
		if s.FromClient && this.awaiting(now) {
			// The client has gone on before the verdict on what it said last.
			// TCP will send this again.
			return Drop, Finding{}
		}
		if int32(s.Seq-this.next) > 0 {
			// Bytes are missing, so what follows cannot be read.
			delete(t.flows, k)
			return Done, Finding{}
		}
		data = s.Payload[this.next-s.Seq:]
	}
	if f.upgraded {
		this.started, this.next = true, end
		return TLS, Finding{}
	}
	if f.finished {
		if f.client.awaiting(now) || f.server.awaiting(now) {
			return Pass, Finding{}
		}
		return Done, Finding{}
	}
	this.started, this.next = true, end
	if len(this.buf)+len(data) > maxBuffer {
		delete(t.flows, k)
		return Done, Finding{}
	}
	this.buf = append(this.buf, data...)

	var action Action
	switch protocol {
	case SSH:
		action = f.ssh(s.FromClient)
	case SMTP:
		action = f.smtp(s.FromClient)
	case IMAP:
		action = f.imap(s.FromClient)
	case Postgres:
		action = f.postgres(s.FromClient)
	default:
		action = Done
	}
	switch action {
	case Judge:
		this.judged, this.judgedSeq, this.waiting = true, end-1, now
		return Judge, f.snapshot()
	case Done:
		if f.client.awaiting(now) || f.server.awaiting(now) {
			// Done takes the connection out of the caller's sight, which must
			// not happen before it is known whether the connection is refused.
			return Pass, Finding{}
		}
		f.finished = true
	}
	return action, Finding{}
}

func (f *flow) snapshot() Finding {
	out := f.finding
	out.ClientKex = slices.Clone(out.ClientKex)
	out.ServerKex = slices.Clone(out.ServerKex)
	return out
}

type start uint8

const (
	startsProtocol start = iota
	startsTLS
	startsNothing
	startsUnclear
)

// opening decides what a segment of a connection that is not being followed
// means. A connection that was already under way when the daemon first saw it
// is left alone.
func opening(protocol string, s Segment) start {
	p := s.Payload
	if s.FromClient && len(p) >= 3 && p[0] == 0x16 && p[1] == 0x03 {
		return startsTLS
	}
	begins := func(words ...string) bool {
		for _, w := range words {
			n := min(len(w), len(p))
			if strings.EqualFold(string(p[:n]), w[:n]) {
				return true
			}
		}
		return false
	}
	switch protocol {
	case SSH:
		if !s.FromClient || begins("SSH-") {
			// A server may send lines of text before its banner.
			if s.FromClient || begins("SSH-") || printableText(p) {
				return startsProtocol
			}
		}
		return startsNothing
	case SMTP:
		if s.FromClient {
			if begins("EHLO ", "HELO ", "LHLO ") {
				return startsProtocol
			}
			return startsUnclear
		}
		if begins("220") {
			return startsProtocol
		}
		return startsNothing
	case IMAP:
		if s.FromClient {
			return startsUnclear
		}
		if begins("* OK", "* PREAUTH") {
			return startsProtocol
		}
		return startsNothing
	case Postgres:
		if s.FromClient && len(p) >= 8 && p[0] == 0 && p[1] == 0 {
			return startsProtocol
		}
		return startsNothing
	}
	return startsNothing
}

func printableText(p []byte) bool {
	for _, b := range p {
		if (b < 0x20 || b > 0x7e) && b != '\r' && b != '\n' && b != '\t' {
			return false
		}
	}
	return true
}
