// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package telemetry writes the event stream and keeps the counters.
package telemetry

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
)

// The directions an event can carry.
// defaultMaxBytes is when the event file is rotated.
const defaultMaxBytes = 256 << 20

const (
	// DirectionOutbound is a message the local host sent.
	DirectionOutbound = "outbound"
	// DirectionInbound is a message the local host received.
	DirectionInbound = "inbound"
)

// SchemaVersion is the version of the event format. It changes only when a
// field is removed or changes its meaning; new fields do not change it.
const SchemaVersion = 1

// Replay holds what a handshake message said that a decision depends on, so
// that a recorded connection can be judged again under another policy.
type Replay struct {
	// The fields below are recorded for SSH and STARTTLS connections.
	ClientKex []string `json:"kex,omitempty"`
	ServerKex []string `json:"skex,omitempty"`
	Known     bool     `json:"known,omitempty"`
	Offered   bool     `json:"offered,omitempty"`
	Requested bool     `json:"asked,omitempty"`
	Upgraded  bool     `json:"upgraded,omitempty"`

	LegacyVersion     uint16   `json:"lv,omitempty"`
	Ciphers           []uint16 `json:"cs,omitempty"`
	SupportedVersions []uint16 `json:"sv,omitempty"`
	Groups            []uint16 `json:"g,omitempty"`
	KeyShares         []uint16 `json:"ks,omitempty"`
	ALPN              []string `json:"alpn,omitempty"`
	// SelectedVersion, Cipher and Group are what a server chose.
	SelectedVersion uint16 `json:"ver,omitempty"`
	Cipher          uint16 `json:"c,omitempty"`
	Group           uint16 `json:"kg,omitempty"`
}

// Event is one thing the daemon saw.
type Event struct {
	Schema      int       `json:"schema,omitempty"`
	Time        time.Time `json:"time"`
	Direction   string    `json:"direction"`
	SrcIP       string    `json:"src_ip,omitempty"`
	SrcPort     uint16    `json:"src_port,omitempty"`
	DstIP       string    `json:"dst_ip,omitempty"`
	DstPort     uint16    `json:"dst_port,omitempty"`
	Transport   string    `json:"transport,omitempty"`
	SNI         string    `json:"sni,omitempty"`
	Posture     string    `json:"posture"`
	Group       string    `json:"key_exchange_group,omitempty"`
	Version     string    `json:"tls_version,omitempty"`
	CipherSuite string    `json:"cipher_suite,omitempty"`
	// Score is what the rules made of the flow, and Rules are the ones that
	// matched. A line that says which rule fired is a line an operator can
	// act on.
	Score   int    `json:"score,omitempty"`
	Rules   []int  `json:"rules,omitempty"`
	Action  string `json:"action,omitempty"`
	Zone    string `json:"zone,omitempty"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	PID     int32  `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	Unit    string `json:"unit,omitempty"`
	// SecurityTool names the security product a refused connection appears
	// to belong to, so that an alert can be raised on it.
	SecurityTool string `json:"security_tool,omitempty"`
	// Protocol is the inspected protocol when it is not plain TLS or QUIC:
	// ssh, smtp, imap or postgres.
	Protocol string `json:"protocol,omitempty"`
	// Software is what the other end says it is, where the protocol has a
	// banner that says so.
	Software string `json:"software,omitempty"`
	// FirstSeen marks the first connection from this program to this
	// destination.
	FirstSeen bool `json:"first_seen,omitempty"`
	// HostID, Policy and Rules say which host wrote the event, and which
	// policy and rule set were in force.
	HostID string  `json:"host_id,omitempty"`
	Policy string  `json:"policy,omitempty"`
	Rule   string  `json:"rules_hash,omitempty"`
	Replay *Replay `json:"replay,omitempty"`
}

// Counters holds the daemon's running totals.
type Counters struct {
	FlowsSeen     atomic.Uint64
	FlowsAllowed  atomic.Uint64
	FlowsBlocked  atomic.Uint64
	FlowsShed     atomic.Uint64
	PQCFlows      atomic.Uint64
	EventsDropped atomic.Uint64
	EventsWritten atomic.Uint64
	ParseErrors   atomic.Uint64
	PolicyReloads atomic.Uint64
	// FlowsUntracked counts the connections that were not recorded because
	// the connection table was full.
	FlowsUntracked atomic.Uint64
}

// Snapshot is a copy of the counters, safe to send to a client.
type Snapshot struct {
	FlowsSeen      uint64 `json:"flows_seen"`
	FlowsAllowed   uint64 `json:"flows_allowed"`
	FlowsBlocked   uint64 `json:"flows_blocked"`
	FlowsShed      uint64 `json:"flows_shed"`
	PQCFlows       uint64 `json:"pqc_flows"`
	EventsDropped  uint64 `json:"events_dropped"`
	EventsWritten  uint64 `json:"events_written"`
	ParseErrors    uint64 `json:"parse_errors"`
	PolicyReloads  uint64 `json:"policy_reloads"`
	FlowsUntracked uint64 `json:"flows_untracked"`
}

// Snapshot reads the counters.
func (c *Counters) Snapshot() Snapshot {
	return Snapshot{
		FlowsSeen:      c.FlowsSeen.Load(),
		FlowsAllowed:   c.FlowsAllowed.Load(),
		FlowsBlocked:   c.FlowsBlocked.Load(),
		FlowsShed:      c.FlowsShed.Load(),
		PQCFlows:       c.PQCFlows.Load(),
		EventsDropped:  c.EventsDropped.Load(),
		EventsWritten:  c.EventsWritten.Load(),
		ParseErrors:    c.ParseErrors.Load(),
		PolicyReloads:  c.PolicyReloads.Load(),
		FlowsUntracked: c.FlowsUntracked.Load(),
	}
}

// Writer writes events as JSON lines, one event per line.
type Writer struct {
	// Stamp fills in the fields that are the same for every event, and runs
	// before Observer sees the event.
	Stamp func(*Event)
	// Observer is called for every event, so that a caller can keep its own
	// view of what the daemon saw.
	Observer func(Event)

	mu      sync.Mutex
	file    *os.File
	buf     *bufio.Writer
	queue   chan Event
	dropped *atomic.Uint64
	written *atomic.Uint64
	failed  *atomic.Uint64
	closed  chan struct{}
	// done is closed when the background writer has finished.
	done chan struct{}
	once sync.Once
	// emitting is held for reading while an event is queued, so that Close
	// knows no event can join the queue after it has been drained.
	emitting sync.RWMutex
	stopped  bool
	// bytes is how much the current file holds, and maxBytes is when it is
	// rotated. A log that grows without end is a log that fills the disk.
	bytes    int64
	maxBytes int64
	keep     int
	output   atomic.Pointer[Output]
}

// Output says what of the event stream is written to the log.
type Output struct {
	// Select is given each event and returns it as it should be written, or
	// false to leave it out. A nil Select writes everything as it is.
	Select func(Event) (Event, bool)
	// Forward is called, off the packet path, with each event that Select
	// let through.
	Forward func(Event)
	// MaxBytes is when the file is rotated and Keep is how many rotated
	// files are kept. Zero means the default for each.
	MaxBytes int64
	Keep     int
}

// SetOutput changes what is written from now on. Stamp and Observer see every
// event whatever is set here.
func (w *Writer) SetOutput(o Output) {
	if o.MaxBytes <= 0 {
		o.MaxBytes = defaultMaxBytes
	}
	if o.Keep <= 0 {
		o.Keep = 1
	}
	w.mu.Lock()
	w.maxBytes, w.keep = o.MaxBytes, o.Keep
	w.mu.Unlock()
	w.output.Store(&o)
}

// Options configure a Writer.
type Options struct {
	// Path is the file to append to. An empty path keeps the writer in
	// memory, which is what the tests and the demo use.
	Path string
	// Capacity is how many events may wait to be written. When the queue is
	// full the oldest event is dropped, because the daemon must never block
	// the packet path on a slow disk.
	Capacity int
	// Dropped and Written receive the counters.
	Dropped *atomic.Uint64
	Written *atomic.Uint64
	// MaxBytes is when the event file is rotated. The previous file is kept
	// beside the new one under the name the file had with a 1 on the end.
	// The default is 256 megabytes.
	MaxBytes int64
}

// NewWriter starts a writer.
func NewWriter(opts Options) (*Writer, error) {
	w := &Writer{
		queue:    make(chan Event, opts.Capacity),
		dropped:  opts.Dropped,
		written:  opts.Written,
		failed:   &atomic.Uint64{},
		closed:   make(chan struct{}),
		done:     make(chan struct{}),
		maxBytes: opts.MaxBytes,
	}
	if w.maxBytes <= 0 {
		w.maxBytes = defaultMaxBytes
	}
	if w.dropped == nil {
		w.dropped = &atomic.Uint64{}
	}
	if w.written == nil {
		w.written = &atomic.Uint64{}
	}
	if opts.Path != "" {
		if err := os.MkdirAll(filepath.Dir(opts.Path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(opts.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		// The event log says what the host did, so it is kept private to
		// the account that runs the daemon.
		if err := filepriv.Restrict(opts.Path); err != nil {
			f.Close()
			return nil, err
		}
		w.file = f
		w.buf = bufio.NewWriterSize(f, 64*1024)
	}
	go w.run()
	return w, nil
}

func (w *Writer) run() {
	defer close(w.done)
	for {
		select {
		case <-w.closed:
			for {
				select {
				case e := <-w.queue:
					w.write(e)
				default:
					w.flush()
					return
				}
			}
		case e := <-w.queue:
			w.write(e)
			// Events that arrive together are written together. Once there
			// are none waiting, what was written goes to the file, because a
			// daemon that is killed gets no chance to flush.
			if len(w.queue) == 0 {
				w.flush()
			}
		}
	}
}

func (w *Writer) write(e Event) {
	if o := w.output.Load(); o != nil {
		if o.Select != nil {
			selected, ok := o.Select(e)
			if !ok {
				return
			}
			e = selected
		}
		if o.Forward != nil {
			o.Forward(e)
		}
	}
	if w.buf == nil {
		w.written.Add(1)
		return
	}
	data, err := json.Marshal(e)
	if err != nil {
		w.failed.Add(1)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf == nil {
		w.written.Add(1)
		return
	}
	n, err := w.buf.Write(data)
	if err != nil {
		w.failed.Add(1)
		return
	}
	w.bytes += int64(n)
	_ = w.buf.WriteByte('\n')
	w.written.Add(1)
	if w.maxBytes > 0 && w.bytes >= w.maxBytes {
		w.rotateLocked()
	}
}

// rotateLocked moves the event file aside and starts a new one. The file
// before it is kept, so that the trail of the last period is still there.
func (w *Writer) rotateLocked() {
	if w.file == nil {
		return
	}
	_ = w.buf.Flush()
	w.file.Close()
	keep := max(w.keep, 1)
	_ = os.Remove(fmt.Sprintf("%s.%d", w.file.Name(), keep))
	for n := keep - 1; n >= 1; n-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", w.file.Name(), n), fmt.Sprintf("%s.%d", w.file.Name(), n+1))
	}
	previous := w.file.Name() + ".1"
	if err := os.Rename(w.file.Name(), previous); err != nil {
		w.failed.Add(1)
		return
	}
	f, err := os.OpenFile(w.file.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		w.failed.Add(1)
		return
	}
	if err := filepriv.Restrict(w.file.Name()); err != nil {
		f.Close()
		w.failed.Add(1)
		return
	}
	w.file = f
	w.buf = bufio.NewWriterSize(f, 64*1024)
	w.bytes = 0
}

func (w *Writer) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf != nil {
		_ = w.buf.Flush()
	}
}

// Emit queues an event. It never blocks: when the queue is full the oldest
// waiting event is dropped and counted.
func (w *Writer) Emit(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Schema == 0 {
		e.Schema = SchemaVersion
	}
	if w.Stamp != nil {
		w.Stamp(&e)
	}
	if w.Observer != nil {
		w.Observer(e)
	}
	w.emitting.RLock()
	defer w.emitting.RUnlock()
	if w.stopped {
		w.dropped.Add(1)
		return
	}
	select {
	case w.queue <- e:
		return
	default:
	}
	// The queue is full. Drop the oldest event to make room for this one.
	select {
	case <-w.queue:
		w.dropped.Add(1)
	default:
	}
	select {
	case w.queue <- e:
	default:
		w.dropped.Add(1)
	}
}

// Close stops the writer. The events that are still queued are written before
// the file is closed.
func (w *Writer) Close() error {
	var err error
	w.once.Do(func() {
		w.emitting.Lock()
		w.stopped = true
		w.emitting.Unlock()
		close(w.closed)
		if w.done != nil {
			<-w.done
		}
		w.mu.Lock()
		if w.buf != nil {
			_ = w.buf.Flush()
		}
		if w.file != nil {
			err = w.file.Close()
		}
		w.mu.Unlock()
	})
	return err
}

// Dropped returns how many events were dropped.
func (w *Writer) Dropped() uint64 { return w.dropped.Load() }

// Written returns how many events were written.
func (w *Writer) Written() uint64 { return w.written.Load() }

// Failed returns how many events could not be written.
func (w *Writer) Failed() uint64 { return w.failed.Load() }
