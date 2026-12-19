// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

// The history is what reports and the bill of materials are built from. A
// connection is followed until it has been quiet for a moment, and is then
// counted in the hour it began in. The counts are kept in one file per day,
// so that a report over a month reads thirty small files and not the event
// log.

const (
	// settleAfter is how long a connection is followed before it is counted.
	settleAfter = 30 * time.Second
	// historyKeep is how long the daily counts are kept.
	historyKeep = 400 * 24 * time.Hour
	// gapAfter is how long the daemon has to have been away for a report to
	// call it a gap.
	gapAfter = 30 * time.Second
	// maxPending bounds the connections that are being followed at once.
	maxPending = 65536
)

// record is a number of connections that looked the same.
type record struct {
	Hour        time.Time `json:"hour"`
	Process     string    `json:"process,omitempty"`
	Unit        string    `json:"unit,omitempty"`
	SNI         string    `json:"sni,omitempty"`
	Destination string    `json:"destination,omitempty"`
	Transport   string    `json:"transport"`
	Protocol    string    `json:"protocol,omitempty"`
	Posture     string    `json:"posture"`
	Class       string    `json:"class"`
	Verdict     string    `json:"verdict"`
	// Cipher, Group, Version and Answered describe what was negotiated, for
	// the bill of materials.
	Cipher        string `json:"cipher,omitempty"`
	Group         string `json:"group,omitempty"`
	Version       string `json:"version,omitempty"`
	AnswerPosture string `json:"answer_posture,omitempty"`
	Answered      bool   `json:"answered,omitempty"`
	Count         int    `json:"count"`
}

func (r record) key() string {
	return strings.Join([]string{r.Hour.Format(time.RFC3339), r.Process, r.Unit, r.SNI, r.Destination,
		r.Transport, r.Protocol, r.Posture, r.Class, r.Verdict, r.Cipher, r.Group, r.Version, r.AnswerPosture}, "\x00")
}

// pendingFlow is a connection that has not been counted yet.
type pendingFlow struct {
	Client *telemetry.Event `json:"client,omitempty"`
	Server *telemetry.Event `json:"server,omitempty"`
	First  time.Time        `json:"first"`
	Last   time.Time        `json:"last"`
}

func (p *pendingFlow) record() record {
	f := &flow{client: p.Client, server: p.Server}
	r := record{
		Hour:        p.First.UTC().Truncate(time.Hour),
		Process:     f.program(),
		Unit:        f.unit(),
		SNI:         f.sni(),
		Destination: f.destination(),
		Transport:   f.transport(),
		Posture:     f.posture(),
		Class:       f.classification(),
		Verdict:     f.verdict(),
		Count:       1,
	}
	for _, e := range []*telemetry.Event{p.Client, p.Server} {
		if e != nil && e.Protocol != "" {
			r.Protocol = e.Protocol
		}
	}
	if s := p.Server; s != nil {
		r.Answered = true
		r.Cipher, r.Group, r.Version, r.AnswerPosture = s.CipherSuite, s.Group, s.Version, s.Posture
	}
	return r
}

// span is a period the daemon was running.
type span struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

type history struct {
	dir string
	now func() time.Time

	mu      sync.Mutex
	days    map[string]map[string]*record
	dirty   map[string]bool
	pending map[string]*pendingFlow
	spans   []span
	running bool
}

// openHistory reads what earlier runs of the daemon left behind.
func openHistory(dir string, now func() time.Time) (*history, error) {
	h := &history{
		dir: dir, now: now,
		days:    map[string]map[string]*record{},
		dirty:   map[string]bool{},
		pending: map[string]*pendingFlow{},
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		day, ok := strings.CutSuffix(entry.Name(), ".jsonl")
		if !ok {
			continue
		}
		if _, err := time.Parse("2006-01-02", day); err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			var r record
			// A line that was cut short is skipped, and the rest is kept.
			if json.Unmarshal([]byte(line), &r) != nil || r.Count <= 0 {
				continue
			}
			h.addLocked(r)
		}
	}
	h.dirty = map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		var state struct {
			Spans   []span         `json:"spans"`
			Pending []*pendingFlow `json:"pending"`
		}
		if json.Unmarshal(data, &state) == nil {
			h.spans = state.Spans
			// Connections that were still being followed when the last run
			// ended are as complete as they will ever be.
			for _, p := range state.Pending {
				if p != nil && (p.Client != nil || p.Server != nil) {
					h.addLocked(p.record())
				}
			}
		}
	}
	return h, nil
}

func (h *history) addLocked(r record) {
	day := r.Hour.UTC().Format("2006-01-02")
	records := h.days[day]
	if records == nil {
		records = map[string]*record{}
		h.days[day] = records
	}
	if existing := records[r.key()]; existing != nil {
		existing.Count += r.Count
	} else {
		copied := r
		records[r.key()] = &copied
	}
	h.dirty[day] = true
}

// observe takes one event as it is emitted.
func (h *history) observe(e telemetry.Event) {
	if !isHandshake(e) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	when := e.Time
	if when.IsZero() {
		when = h.now()
	}
	e.Replay = nil
	if e.SrcIP == "" && e.DstIP == "" {
		p := &pendingFlow{First: when, Last: when}
		p.set(e)
		h.addLocked(p.record())
		return
	}
	key := connectionKey(e)
	p := h.pending[key]
	if p == nil {
		if len(h.pending) >= maxPending {
			h.settleLocked(h.now().Add(time.Hour))
		}
		p = &pendingFlow{First: when}
		h.pending[key] = p
	}
	p.Last = when
	p.set(e)
}

func (p *pendingFlow) set(e telemetry.Event) {
	// A refusal is what happened to the connection, whatever is seen of it
	// afterwards.
	slot := &p.Client
	if e.Direction == telemetry.DirectionInbound {
		slot = &p.Server
	}
	if *slot != nil && (*slot).Verdict == verdictDrop && e.Verdict != verdictDrop {
		return
	}
	copied := e
	*slot = &copied
}

func (h *history) settleLocked(cutoff time.Time) {
	for key, p := range h.pending {
		if p.Last.Before(cutoff) {
			h.addLocked(p.record())
			delete(h.pending, key)
		}
	}
}

// records returns the connections that began in or after the hour of start,
// including the ones still being followed.
func (h *history) records(start time.Time) []record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []record
	for _, records := range h.days {
		for _, r := range records {
			if r.Hour.Add(time.Hour).After(start) {
				out = append(out, *r)
			}
		}
	}
	for _, p := range h.pending {
		if !p.Last.Before(start) {
			out = append(out, p.record())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// started marks the beginning of a run of the daemon.
func (h *history) started() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now().UTC()
	h.spans = append(h.spans, span{From: now, To: now})
	h.running = true
}

// covered says which part of a window the daemon was running for.
func (h *history) covered(start, end time.Time) (from time.Time, gaps []span) {
	h.mu.Lock()
	defer h.mu.Unlock()
	spans := append([]span{}, h.spans...)
	if h.running && len(spans) > 0 {
		spans[len(spans)-1].To = h.now().UTC()
	}
	var previous time.Time
	for _, s := range spans {
		if s.To.Before(start) {
			previous = s.To
			continue
		}
		if from.IsZero() {
			from = s.From
			if from.Before(start) {
				from = start
			} else if !previous.IsZero() {
				// The daemon had run before the window and was away when
				// the window began.
				if s.From.Sub(start) > gapAfter {
					gaps = append(gaps, span{From: start, To: s.From})
				}
				from = start
			}
		} else if s.From.Sub(previous) > gapAfter {
			gaps = append(gaps, span{From: previous, To: s.From})
		}
		previous = s.To
	}
	if !from.IsZero() && end.Sub(previous) > gapAfter {
		gaps = append(gaps, span{From: previous, To: end})
	}
	return from, gaps
}

// save writes what has changed. Connections that have settled are counted
// first.
func (h *history) save() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now().UTC()
	h.settleLocked(now.Add(-settleAfter))
	if h.running && len(h.spans) > 0 {
		h.spans[len(h.spans)-1].To = now
	}
	oldest := now.Add(-historyKeep)
	for day := range h.days {
		if t, err := time.Parse("2006-01-02", day); err == nil && t.Add(24*time.Hour).Before(oldest) {
			delete(h.days, day)
			delete(h.dirty, day)
			_ = os.Remove(filepath.Join(h.dir, day+".jsonl"))
		}
	}
	for len(h.spans) > 1 && h.spans[0].To.Before(oldest) {
		h.spans = h.spans[1:]
	}
	for day := range h.dirty {
		var b strings.Builder
		for _, r := range h.days[day] {
			line, err := json.Marshal(r)
			if err != nil {
				return err
			}
			b.Write(line)
			b.WriteByte('\n')
		}
		if err := replaceFile(filepath.Join(h.dir, day+".jsonl"), []byte(b.String())); err != nil {
			return err
		}
		delete(h.dirty, day)
	}
	pending := make([]*pendingFlow, 0, len(h.pending))
	for _, p := range h.pending {
		pending = append(pending, p)
	}
	data, err := json.Marshal(map[string]any{"spans": h.spans, "pending": pending})
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(h.dir, "state.json"), data)
}

// replaceFile writes a file that only the daemon's account can read, so that
// a reader sees either the old contents or the new ones.
func replaceFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = filepriv.Restrict(tmp)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
