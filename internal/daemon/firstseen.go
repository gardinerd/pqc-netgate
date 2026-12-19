// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

// seenKeep is how long a program and destination that are no longer seen are
// remembered, and seenMax is how many pairs are remembered at once.
const (
	seenKeep = 90 * 24 * time.Hour
	seenMax  = 100000
)

// NewDestination is a program and destination pair that was seen for the
// first time.
type NewDestination struct {
	Process     string    `json:"process"`
	Destination string    `json:"destination"`
	FirstSeen   time.Time `json:"first_seen"`
}

type seenPair struct {
	NewDestination
	LastSeen time.Time `json:"last_seen"`
	// Learned is true for a pair that appeared during the learning period.
	Learned bool `json:"learned,omitempty"`
}

type firstSeen struct {
	path string
	now  func() time.Time

	mu    sync.Mutex
	since time.Time
	pairs map[string]*seenPair
	dirty bool
}

func openFirstSeen(path string, now func() time.Time) *firstSeen {
	f := &firstSeen{path: path, now: now, pairs: map[string]*seenPair{}, since: now().UTC(), dirty: true}
	var stored struct {
		Since time.Time   `json:"since"`
		Pairs []*seenPair `json:"pairs"`
	}
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &stored) == nil && !stored.Since.IsZero() {
		f.since = stored.Since
		f.dirty = false
		for _, p := range stored.Pairs {
			if p != nil {
				f.pairs[p.Process+"\x00"+p.Destination] = p
			}
		}
	}
	return f
}

// mark looks at one event, and sets FirstSeen on it if it is the first
// connection from its program to its destination.
func (f *firstSeen) mark(e *telemetry.Event, learning time.Duration) {
	if e.Direction != telemetry.DirectionOutbound || !isHandshake(*e) || e.DstIP == "" {
		return
	}
	destination := e.SNI
	if destination == "" {
		destination = e.DstIP
	}
	process := e.Process
	if process == "" {
		process = "unknown"
	}
	key := process + "\x00" + destination
	now := f.now().UTC()
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.pairs[key]; p != nil {
		if now.Sub(p.LastSeen) > time.Minute {
			p.LastSeen = now
			f.dirty = true
		}
		return
	}
	if len(f.pairs) >= seenMax {
		f.evictLocked()
	}
	learned := now.Sub(f.since) < learning
	f.pairs[key] = &seenPair{
		NewDestination: NewDestination{Process: process, Destination: destination, FirstSeen: now},
		LastSeen:       now,
		Learned:        learned,
	}
	f.dirty = true
	e.FirstSeen = !learned
}

// evictLocked forgets the tenth of the pairs that have gone unseen longest.
func (f *firstSeen) evictLocked() {
	keys := make([]string, 0, len(f.pairs))
	for k := range f.pairs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return f.pairs[keys[i]].LastSeen.Before(f.pairs[keys[j]].LastSeen) })
	for _, k := range keys[:len(keys)/10+1] {
		delete(f.pairs, k)
	}
}

// newSince lists the pairs first seen at or after start, outside the learning
// period.
func (f *firstSeen) newSince(start time.Time) []NewDestination {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []NewDestination{}
	for _, p := range f.pairs {
		if !p.Learned && !p.FirstSeen.Before(start) {
			out = append(out, p.NewDestination)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.Before(out[j].FirstSeen) })
	return out
}

func (f *firstSeen) save() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.dirty {
		return nil
	}
	cutoff := f.now().UTC().Add(-seenKeep)
	pairs := make([]*seenPair, 0, len(f.pairs))
	for k, p := range f.pairs {
		if p.LastSeen.Before(cutoff) {
			delete(f.pairs, k)
			continue
		}
		pairs = append(pairs, p)
	}
	data, err := json.Marshal(map[string]any{"since": f.since, "pairs": pairs})
	if err != nil {
		return err
	}
	if err := replaceFile(f.path, data); err != nil {
		return err
	}
	f.dirty = false
	return nil
}
