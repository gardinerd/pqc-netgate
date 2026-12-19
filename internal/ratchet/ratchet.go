// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package ratchet remembers the endpoints that have negotiated a
// post-quantum key exchange, so that a later classical-only handshake to the
// same endpoint can be blocked.
package ratchet

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultCapacity is how many endpoints the store remembers.
const DefaultCapacity = 32768

// Shards is how many independent maps the store keeps.
const Shards = 16

// Entry is one pinned endpoint.
type Entry struct {
	SNI       string    `json:"sni"`
	DstIP     string    `json:"dst_ip"`
	Group     uint16    `json:"key_exchange_group"`
	GroupName string    `json:"key_exchange_group_name"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Flows     uint64    `json:"flows"`
}

// Key identifies an endpoint.
func Key(sni, dstIP string) string {
	return sni + "|" + dstIP
}

type shard struct {
	mu      sync.Mutex
	entries map[string]*Entry
	order   []string
	// names counts the entries for each server name, and addresses the TLS
	// entries for each server address.
	names     map[string]int
	addresses map[string]int
	// generation counts the changes to the set of pinned addresses.
	generation uint64
}

func (s *shard) dropLocked(key string) {
	e, ok := s.entries[key]
	if !ok {
		return
	}
	if s.names[e.SNI]--; s.names[e.SNI] <= 0 {
		delete(s.names, e.SNI)
	}
	if isTLS(e) {
		if s.addresses[e.DstIP]--; s.addresses[e.DstIP] <= 0 {
			delete(s.addresses, e.DstIP)
			s.generation++
		}
	}
	delete(s.entries, key)
}

func (s *shard) get(key string) (*Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	if !ok {
		return nil, false
	}
	e.LastSeen = time.Now().UTC()
	e.Flows++
	// A copy goes back to the caller. The entry itself belongs to the shard,
	// and another goroutine may be changing it at this moment.
	copied := *e
	return &copied, true
}

// update changes the group of an entry that is already there, and reports
// whether it was there.
func (s *shard) update(key string, group uint16, groupName string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	if !ok {
		return false
	}
	e.Group = group
	e.GroupName = groupName
	e.LastSeen = time.Now().UTC()
	e.Flows++
	return true
}

func (s *shard) put(key string, e *Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[key]; !exists {
		s.order = append(s.order, key)
		if s.names == nil {
			s.names = map[string]int{}
		}
		s.names[e.SNI]++
		if isTLS(e) {
			if s.addresses == nil {
				s.addresses = map[string]int{}
			}
			if s.addresses[e.DstIP]++; s.addresses[e.DstIP] == 1 {
				s.generation++
			}
		}
	}
	s.entries[key] = e
}

func (s *shard) evictIfFull(capacity int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.order) > capacity {
		oldest := s.order[0]
		s.order = s.order[1:]
		s.dropLocked(oldest)
	}
}

func (s *shard) snapshot() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, *e)
	}
	return out
}

func (s *shard) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = map[string]*Entry{}
	s.names = map[string]int{}
	s.addresses = map[string]int{}
	s.order = nil
	s.generation++
}

// Store holds the pinned endpoints.
type Store struct {
	shards   [Shards]*shard
	capacity int
	path     string
	mu       sync.Mutex
	// changed holds a signal while there is a new pin nobody has been told of.
	changed chan struct{}
}

// NewStore returns an empty store. A path may be given, in which case the
// store is loaded from it and persisted to it.
func NewStore(path string) (*Store, error) {
	s := &Store{capacity: DefaultCapacity, path: path, changed: make(chan struct{}, 1)}
	for i := range s.shards {
		s.shards[i] = &shard{entries: map[string]*Entry{}}
	}
	if path != "" {
		if err := s.Load(); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) shardFor(key string) *shard {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return s.shards[h%Shards]
}

// Pin remembers an endpoint as post-quantum capable.
func (s *Store) Pin(sni, dstIP string, group uint16, groupName string) {
	key := Key(sni, dstIP)
	now := time.Now().UTC()
	sh := s.shardFor(key)
	if sh.update(key, group, groupName) {
		return
	}
	sh.put(key, &Entry{
		SNI:       sni,
		DstIP:     dstIP,
		Group:     group,
		GroupName: groupName,
		FirstSeen: now,
		LastSeen:  now,
		Flows:     1,
	})
	sh.evictIfFull(s.capacity / Shards)
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// Changed is signalled when an endpoint is pinned for the first time, so that
// the pin can be saved without waiting.
func (s *Store) Changed() <-chan struct{} {
	return s.changed
}

// isTLS reports whether a pin is for TLS or QUIC. The pins of other protocols
// are named after the protocol.
func isTLS(e *Entry) bool { return !strings.Contains(e.SNI, "://") }

// HasAddress reports whether any server name is pinned at the address.
func (s *Store) HasAddress(dstIP string) bool {
	for _, sh := range s.shards {
		sh.mu.Lock()
		n := sh.addresses[dstIP]
		sh.mu.Unlock()
		if n > 0 {
			return true
		}
	}
	return false
}

// Addresses returns the server addresses that have a TLS or QUIC pin, each
// once, in the form the pins are keyed by.
func (s *Store) Addresses() []string {
	seen := map[string]bool{}
	for _, sh := range s.shards {
		sh.mu.Lock()
		for address := range sh.addresses {
			seen[address] = true
		}
		sh.mu.Unlock()
	}
	out := make([]string, 0, len(seen))
	for address := range seen {
		out = append(out, address)
	}
	sort.Strings(out)
	return out
}

// Generation changes whenever the pinned addresses may have changed, so that a
// reader of Addresses can tell whether it has to read them again. It can
// change when they have not, because the entries of one address are spread over
// several shards.
func (s *Store) Generation() uint64 {
	var total uint64
	for _, sh := range s.shards {
		sh.mu.Lock()
		total += sh.generation
		sh.mu.Unlock()
	}
	return total
}

// Lookup returns the pin for an endpoint, if there is one.
func (s *Store) Lookup(sni, dstIP string) (Entry, bool) {
	e, ok := s.shardFor(Key(sni, dstIP)).get(Key(sni, dstIP))
	if !ok {
		return Entry{}, false
	}
	return *e, true
}

// LookupName returns a pin for the server name at any address.
func (s *Store) LookupName(sni string) (Entry, bool) {
	if sni == "" {
		return Entry{}, false
	}
	for _, sh := range s.shards {
		sh.mu.Lock()
		if sh.names[sni] > 0 {
			for _, e := range sh.entries {
				if e.SNI == sni {
					found := *e
					sh.mu.Unlock()
					return found, true
				}
			}
		}
		sh.mu.Unlock()
	}
	return Entry{}, false
}

// Forget removes the pins for one server name or one address, and reports how
// many there were.
func (s *Store) Forget(endpoint string) int {
	if endpoint == "" {
		return 0
	}
	removed := 0
	for _, sh := range s.shards {
		sh.mu.Lock()
		kept := sh.order[:0]
		for _, key := range sh.order {
			e := sh.entries[key]
			if e != nil && (e.SNI == endpoint || e.DstIP == endpoint) {
				sh.dropLocked(key)
				removed++
				continue
			}
			kept = append(kept, key)
		}
		sh.order = kept
		sh.mu.Unlock()
	}
	return removed
}

// List returns every pinned endpoint.
func (s *Store) List() []Entry {
	var out []Entry
	for i := range s.shards {
		out = append(out, s.shards[i].snapshot()...)
	}
	return out
}

// Clear forgets every pin.
func (s *Store) Clear() {
	for i := range s.shards {
		s.shards[i].clear()
	}
}

// Len returns how many endpoints are pinned.
func (s *Store) Len() int {
	n := 0
	for i := range s.shards {
		s.shards[i].mu.Lock()
		n += len(s.shards[i].entries)
		s.shards[i].mu.Unlock()
	}
	return n
}

// Export writes the pins as JSON.
func (s *Store) Export(w io.Writer) error {
	entries := s.List()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"version": 1,
		"entries": entries,
	})
}

// Import reads pins from JSON.
func (s *Store) Import(r io.Reader) error {
	var file struct {
		Version int     `json:"version"`
		Entries []Entry `json:"entries"`
	}
	if err := json.NewDecoder(r).Decode(&file); err != nil {
		return err
	}
	// The version says how the file was written. A file from a different
	// version may hold fields this build does not understand, so it is
	// refused rather than half read.
	if file.Version != 1 {
		return fmt.Errorf("the pin file is version %d, this build reads version 1", file.Version)
	}
	for _, e := range file.Entries {
		key := Key(e.SNI, e.DstIP)
		s.shardFor(key).put(key, &e)
	}
	return nil
}

// Save writes the pins to the store's file, replacing it atomically.
func (s *Store) Save() error {
	if s.path == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := s.exportLocked(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) exportLocked(w io.Writer) error {
	entries := s.List()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"version": 1, "entries": entries})
}

// Load reads the pins from the store's file.
func (s *Store) Load() error {
	if s.path == "" {
		return nil
	}
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	return s.Import(f)
}

// Describe renders the pins for the operator.
func (s *Store) Describe() string {
	entries := s.List()
	if len(entries) == 0 {
		return "no endpoints are pinned\n"
	}
	out := ""
	for _, e := range entries {
		out += fmt.Sprintf("%-40s %-20s %-10s %s\n", e.SNI, e.DstIP, e.GroupName, e.LastSeen.Format(time.RFC3339))
	}
	return out
}
