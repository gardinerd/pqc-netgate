// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package procinfo attributes a network connection to the local process that
// opened it.
package procinfo

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Info is what is known about the process behind a connection.
type Info struct {
	PID     int32
	Process string
	Unit    string
	Command string
}

// String renders the attribution for an operator.
func (i Info) String() string {
	parts := []string{}
	if i.Process != "" {
		parts = append(parts, i.Process)
	}
	if i.Unit != "" {
		parts = append(parts, i.Unit)
	}
	if len(parts) == 0 {
		return fmt.Sprintf("pid %d", i.PID)
	}
	return fmt.Sprintf("pid %d %s", i.PID, strings.Join(parts, " "))
}

// missTTL is how long a lookup that found nothing is remembered. It is short,
// because a socket that is not in the table yet is usually there a moment
// later.
const missTTL = time.Second

// Attributor resolves a local address to a process.
type Attributor struct {
	mu    sync.Mutex
	cache map[string]cached
	ttl   time.Duration
	state platformState

	// now reads the clock. A test sets it; it is time.Now otherwise.
	now func() time.Time

	// denied counts the lookups that found no owner after the operating
	// system refused to show them another user's process.
	denied atomic.Uint64
}

// cached is one remembered answer. A lookup that found nothing is remembered
// too, so that a busy port is not searched for on every packet; the found
// flag is what tells the two apart.
type cached struct {
	info  Info
	found bool
	at    time.Time
}

// Denied is how many lookups found no owner because the operating system
// would not show the daemon the process that held the connection. A figure
// above zero means a program owned by another user was reported as unknown.
func (a *Attributor) Denied() uint64 { return a.denied.Load() }

// New returns an attributor that reads the usual paths of the platform.
func New() *Attributor {
	return &Attributor{
		cache: map[string]cached{},
		ttl:   5 * time.Second,
		state: newPlatformState(),
	}
}

// Lookup returns the process behind a local address.
//
// The answer is remembered for a few seconds, so that a busy port is not
// searched for on every packet. A port is handed to another program soon after
// it is released, so an answer must not outlive the connection it was read
// for. The mutex makes the lookup safe to call from several goroutines.
func (a *Attributor) Lookup(addr netip.Addr, port uint16) (Info, bool) {
	return a.remember(addr.String()+":"+strconv.Itoa(int(port)), func() (Info, bool) {
		return a.lookup(addr, port)
	})
}

// LookupUDP returns the process that owns the UDP socket with the given local
// address and port. A socket bound to the unspecified address matches any
// address, because that is how most QUIC clients bind theirs.
func (a *Attributor) LookupUDP(addr netip.Addr, port uint16) (Info, bool) {
	return a.remember("udp/"+addr.String()+":"+strconv.Itoa(int(port)), func() (Info, bool) {
		return a.lookupUDP(addr, port)
	})
}

// remember returns the answer kept under key while it is fresh, and otherwise
// asks find and keeps what it says.
func (a *Attributor) remember(key string, find func() (Info, bool)) (Info, bool) {
	now := a.clock()
	a.mu.Lock()
	if entry, ok := a.cache[key]; ok {
		ttl := a.ttl
		if !entry.found {
			ttl = missTTL
		}
		if now.Sub(entry.at) < ttl {
			a.mu.Unlock()
			return entry.info, entry.found
		}
		delete(a.cache, key)
	}
	a.mu.Unlock()

	info, ok := find()
	a.mu.Lock()
	a.cache[key] = cached{info: info, found: ok, at: now}
	if len(a.cache) > 8192 {
		a.cache = map[string]cached{}
	}
	a.mu.Unlock()
	return info, ok
}

// clock reads the time of the attributor.
func (a *Attributor) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}
