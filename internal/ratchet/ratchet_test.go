// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package ratchet

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newStore returns a store with no backing file.
func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s
}

func TestNewStore(t *testing.T) {
	t.Run("no path", func(t *testing.T) {
		s := newStore(t)
		if s.Len() != 0 {
			t.Fatalf("new store holds %d entries, want 0", s.Len())
		}
		if len(s.List()) != 0 {
			t.Fatalf("new store lists %d entries, want 0", len(s.List()))
		}
	})

	t.Run("path that does not exist yet", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pins.json")
		s, err := NewStore(path)
		if err != nil {
			t.Fatalf("NewStore on a missing file: %v", err)
		}
		if s.Len() != 0 {
			t.Fatalf("store loaded %d entries, want 0", s.Len())
		}
	})

	t.Run("path with an existing file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "pins.json")
		first := newStore(t)
		first.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")
		first.path = path
		if err := first.Save(); err != nil {
			t.Fatalf("Save: %v", err)
		}

		second, err := NewStore(path)
		if err != nil {
			t.Fatalf("NewStore on an existing file: %v", err)
		}
		if second.Len() != 1 {
			t.Fatalf("store loaded %d entries, want 1", second.Len())
		}
		e, ok := second.Lookup("a.example", "192.0.2.10")
		if !ok {
			t.Fatal("entry was not restored")
		}
		if e.GroupName != "X25519MLKEM768" {
			t.Fatalf("group name = %q, want X25519MLKEM768", e.GroupName)
		}
	})
}

func TestPinThenLookup(t *testing.T) {
	s := newStore(t)
	s.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")

	e, ok := s.Lookup("a.example", "192.0.2.10")
	if !ok {
		t.Fatal("Lookup did not find the pinned endpoint")
	}
	if e.SNI != "a.example" || e.DstIP != "192.0.2.10" {
		t.Fatalf("entry = %+v, want a.example/192.0.2.10", e)
	}
	if e.Group != 0x11EC {
		t.Fatalf("group = %#x, want 0x11ec", e.Group)
	}
	if e.GroupName != "X25519MLKEM768" {
		t.Fatalf("group name = %q, want X25519MLKEM768", e.GroupName)
	}
	if e.Flows == 0 {
		t.Fatal("a pinned endpoint must count at least one flow")
	}
	if e.FirstSeen.IsZero() || e.LastSeen.IsZero() {
		t.Fatal("timestamps were not set")
	}
}

func TestPinTwiceKeepsFlowCount(t *testing.T) {
	s := newStore(t)
	s.Pin("a.example", "192.0.2.10", 0x001D, "X25519")

	before, ok := s.Lookup("a.example", "192.0.2.10")
	if !ok {
		t.Fatal("Lookup did not find the pinned endpoint")
	}

	// A second handshake to the same endpoint updates the negotiated group
	// and adds to the flow count rather than starting a fresh entry.
	s.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")

	after, ok := s.Lookup("a.example", "192.0.2.10")
	if !ok {
		t.Fatal("Lookup did not find the pinned endpoint")
	}
	if after.Group != 0x11EC || after.GroupName != "X25519MLKEM768" {
		t.Fatalf("group = %#x/%q, want 0x11ec/X25519MLKEM768", after.Group, after.GroupName)
	}
	if after.Flows <= before.Flows {
		t.Fatalf("flow count = %d, want more than %d", after.Flows, before.Flows)
	}
	if s.Len() != 1 {
		t.Fatalf("store holds %d entries, want 1", s.Len())
	}
}

func TestLookupUnknownEndpoint(t *testing.T) {
	s := newStore(t)
	e, ok := s.Lookup("missing.example", "198.51.100.7")
	if ok {
		t.Fatal("Lookup found an endpoint that was never pinned")
	}
	if e != (Entry{}) {
		t.Fatalf("entry = %+v, want the zero entry", e)
	}
}

func TestListLenAndClear(t *testing.T) {
	s := newStore(t)
	s.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")
	s.Pin("b.example", "192.0.2.11", 0x001D, "X25519")
	s.Pin("c.example", "192.0.2.12", 0x0017, "SecP256r1")

	if s.Len() != 3 {
		t.Fatalf("Len = %d, want 3", s.Len())
	}
	list := s.List()
	if len(list) != 3 {
		t.Fatalf("List returned %d entries, want 3", len(list))
	}

	seen := map[string]bool{}
	for _, e := range list {
		seen[e.SNI] = true
	}
	for _, sni := range []string{"a.example", "b.example", "c.example"} {
		if !seen[sni] {
			t.Fatalf("List is missing %s", sni)
		}
	}

	s.Clear()
	if s.Len() != 0 {
		t.Fatalf("Len after Clear = %d, want 0", s.Len())
	}
	if len(s.List()) != 0 {
		t.Fatalf("List after Clear returned %d entries, want 0", len(s.List()))
	}

	// A cleared store still accepts new pins.
	s.Pin("d.example", "192.0.2.13", 0x11EC, "X25519MLKEM768")
	if s.Len() != 1 {
		t.Fatalf("Len after re-pinning = %d, want 1", s.Len())
	}
}

func TestExportImportRoundTrip(t *testing.T) {
	src := newStore(t)
	src.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")
	src.Pin("b.example", "192.0.2.11", 0x001D, "X25519")

	var buf bytes.Buffer
	if err := src.Export(&buf); err != nil {
		t.Fatalf("Export: %v", err)
	}
	if !strings.Contains(buf.String(), `"version"`) {
		t.Fatalf("export does not carry a version: %s", buf.String())
	}

	dst := newStore(t)
	if err := dst.Import(&buf); err != nil {
		t.Fatalf("Import: %v", err)
	}
	if dst.Len() != 2 {
		t.Fatalf("imported %d entries, want 2", dst.Len())
	}
	e, ok := dst.Lookup("a.example", "192.0.2.10")
	if !ok {
		t.Fatal("imported store is missing a.example")
	}
	if e.Group != 0x11EC || e.GroupName != "X25519MLKEM768" {
		t.Fatalf("imported entry = %+v, want the X25519MLKEM768 pin", e)
	}
	if e.DstIP != "192.0.2.10" {
		t.Fatalf("imported destination = %q, want 192.0.2.10", e.DstIP)
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "pins.json")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	s.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")
	if err := s.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var doc struct {
		Version int     `json:"version"`
		Entries []Entry `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if doc.Version != 1 {
		t.Fatalf("version = %d, want 1", doc.Version)
	}
	if len(doc.Entries) != 1 {
		t.Fatalf("saved %d entries, want 1", len(doc.Entries))
	}

	loaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore on the saved file: %v", err)
	}
	if loaded.Len() != 1 {
		t.Fatalf("loaded %d entries, want 1", loaded.Len())
	}
	e, ok := loaded.Lookup("a.example", "192.0.2.10")
	if !ok {
		t.Fatal("loaded store is missing a.example")
	}
	if e.GroupName != "X25519MLKEM768" {
		t.Fatalf("group name = %q, want X25519MLKEM768", e.GroupName)
	}
}

func TestSaveWithEmptyPathIsANoOp(t *testing.T) {
	s := newStore(t)
	s.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")
	if err := s.Save(); err != nil {
		t.Fatalf("Save with no path: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1", s.Len())
	}
}

func TestLoadWithEmptyPath(t *testing.T) {
	s := newStore(t)
	if err := s.Load(); err != nil {
		t.Fatalf("Load with no path: %v", err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	s := newStore(t)
	s.path = filepath.Join(t.TempDir(), "absent.json")
	err := s.Load()
	if err == nil {
		t.Fatal("Load of a missing file returned no error")
	}
	if !os.IsNotExist(err) {
		t.Fatalf("Load error = %v, want a not-exist error", err)
	}
}

func TestDescribe(t *testing.T) {
	s := newStore(t)
	got := s.Describe()
	if !strings.Contains(got, "no endpoints are pinned") {
		t.Fatalf("Describe on an empty store = %q, want it to report no endpoints", got)
	}

	s.Pin("a.example", "192.0.2.10", 0x11EC, "X25519MLKEM768")
	got = s.Describe()
	if !strings.Contains(got, "a.example") {
		t.Fatalf("Describe = %q, want it to name the endpoint", got)
	}
	if !strings.Contains(got, "192.0.2.10") {
		t.Fatalf("Describe = %q, want it to name the address", got)
	}
	if !strings.Contains(got, "X25519MLKEM768") {
		t.Fatalf("Describe = %q, want it to name the group", got)
	}
}

func TestImportMalformedJSON(t *testing.T) {
	s := newStore(t)
	if err := s.Import(strings.NewReader("{not json")); err == nil {
		t.Fatal("Import of malformed JSON returned no error")
	}
	if err := s.Import(strings.NewReader("")); err == nil {
		t.Fatal("Import of an empty document returned no error")
	}
}

func TestNewStoreRejectsACorruptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	s, err := NewStore(path)
	if err == nil {
		t.Fatalf("NewStore on a corrupt file returned no error (store %v)", s)
	}
	if s != nil {
		t.Fatal("NewStore returned a store alongside an error")
	}
}

func TestSaveReportsFilesystemErrors(t *testing.T) {
	t.Run("parent directory cannot be created", func(t *testing.T) {
		dir := t.TempDir()
		blocker := filepath.Join(dir, "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		s := newStore(t)
		s.path = filepath.Join(blocker, "pins.json")
		if err := s.Save(); err == nil {
			t.Fatal("Save reported success although the parent directory cannot be created")
		}
	})

	t.Run("temporary file cannot be written", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "pins.json.tmp"), 0o700); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		s := newStore(t)
		s.path = filepath.Join(dir, "pins.json")
		if err := s.Save(); err == nil {
			t.Fatal("Save reported success although the temporary file cannot be written")
		}
	})
}

func TestKey(t *testing.T) {
	if got := Key("a.example", "192.0.2.10"); got != "a.example|192.0.2.10" {
		t.Fatalf("Key = %q, want a.example|192.0.2.10", got)
	}
}

func TestShardEviction(t *testing.T) {
	const capacity = 3
	sh := &shard{entries: map[string]*Entry{}}

	for i := range capacity {
		sh.put(string(rune('a'+i)), &Entry{SNI: string(rune('a' + i))})
	}
	sh.evictIfFull(capacity)
	if len(sh.entries) != capacity {
		t.Fatalf("shard holds %d entries, want %d", len(sh.entries), capacity)
	}

	// One more entry pushes the shard past its capacity and the oldest one
	// is dropped.
	sh.put("d", &Entry{SNI: "d"})
	sh.evictIfFull(capacity)
	if len(sh.entries) != capacity {
		t.Fatalf("shard holds %d entries after eviction, want %d", len(sh.entries), capacity)
	}
	if _, ok := sh.entries["a"]; ok {
		t.Fatal("the oldest entry was not evicted")
	}
	if _, ok := sh.entries["d"]; !ok {
		t.Fatal("the newest entry was evicted")
	}
	if len(sh.order) != capacity {
		t.Fatalf("shard order holds %d keys, want %d", len(sh.order), capacity)
	}
}

func TestShardGetAndClear(t *testing.T) {
	sh := &shard{entries: map[string]*Entry{}}
	if _, ok := sh.get("missing"); ok {
		t.Fatal("get found an entry that was never put")
	}

	sh.put("k", &Entry{SNI: "a.example", Flows: 1})
	e, ok := sh.get("k")
	if !ok {
		t.Fatal("get did not find the entry")
	}
	if e.Flows != 2 {
		t.Fatalf("flows = %d, want 2", e.Flows)
	}
	if e.LastSeen.IsZero() {
		t.Fatal("get did not refresh the last-seen time")
	}

	// Re-putting the same key must not grow the eviction order.
	sh.put("k", &Entry{SNI: "a.example"})
	if len(sh.order) != 1 {
		t.Fatalf("shard order holds %d keys, want 1", len(sh.order))
	}

	snap := sh.snapshot()
	if len(snap) != 1 {
		t.Fatalf("snapshot returned %d entries, want 1", len(snap))
	}

	sh.clear()
	if len(sh.entries) != 0 || len(sh.order) != 0 {
		t.Fatal("clear did not empty the shard")
	}
}

func TestStoreCapacityIsSplitAcrossShards(t *testing.T) {
	s := newStore(t)
	if s.capacity != DefaultCapacity {
		t.Fatalf("capacity = %d, want %d", s.capacity, DefaultCapacity)
	}
	if s.capacity/Shards <= 0 {
		t.Fatalf("per-shard capacity = %d, want a positive number", s.capacity/Shards)
	}
}

func TestConcurrentPinsAndLookups(t *testing.T) {
	s := newStore(t)
	done := make(chan struct{})
	for i := range 4 {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := range 50 {
				s.Pin("host"+string(rune('a'+i)), "192.0.2.1", uint16(j), "group")
				s.Lookup("host"+string(rune('a'+i)), "192.0.2.1")
			}
		}(i)
	}
	for range 4 {
		<-done
	}
	if s.Len() != 4 {
		t.Fatalf("Len = %d, want 4", s.Len())
	}
}

func TestAddressesAndTheirGeneration(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	start := s.Generation()
	s.Pin("a.example", "192.0.2.1", 0, "X25519MLKEM768")
	s.Pin("b.example", "192.0.2.1", 0, "X25519MLKEM768")
	s.Pin("c.example", "192.0.2.2", 0, "X25519MLKEM768")
	s.Pin("ssh://host", "192.0.2.3", 0, "mlkem768x25519-sha256")
	if got := s.Addresses(); len(got) != 2 || got[0] != "192.0.2.1" || got[1] != "192.0.2.2" {
		t.Fatalf("the addresses are %v, want the two TLS ones, each once", got)
	}
	afterPins := s.Generation()
	if afterPins == start {
		t.Fatal("the generation did not change when addresses were pinned")
	}
	s.Pin("a.example", "192.0.2.1", 0, "X25519MLKEM768")
	if s.Generation() != afterPins {
		t.Error("the generation changed when a pin was seen again")
	}
	s.Forget("a.example")
	if got := s.Addresses(); len(got) != 2 {
		t.Errorf("the addresses are %v after one of two names at an address was forgotten, want both to stay", got)
	}
	s.Forget("192.0.2.2")
	if got := s.Addresses(); len(got) != 1 || got[0] != "192.0.2.1" || s.Generation() == afterPins {
		t.Errorf("after forgetting an address it is %v, generation %d", got, s.Generation())
	}
	before := s.Generation()
	s.Clear()
	if len(s.Addresses()) != 0 || s.Generation() == before {
		t.Error("clearing the pins did not empty the addresses and change the generation")
	}
}
