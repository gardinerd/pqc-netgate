// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package synthetic is an interceptor that replays handshake messages from
// memory. It is what the tests, the fault suite and the demo use where the
// operating system's own interception cannot be relied upon.
package synthetic

import (
	"context"
	"sync"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

// Interceptor replays packets that are handed to it.
type Interceptor struct {
	mu       sync.Mutex
	packets  []interceptor.Packet
	out      chan interceptor.Packet
	verdicts []VerdictRecord
	attached bool
}

// VerdictRecord is one decision the daemon made.
type VerdictRecord struct {
	Packet  interceptor.Packet
	Verdict interceptor.Verdict
}

// New returns an interceptor with the given packets queued.
func New(packets ...interceptor.Packet) *Interceptor {
	return &Interceptor{packets: packets, out: make(chan interceptor.Packet, 1024)}
}

// Push hands a packet to the daemon, the way the operating system would.
func (i *Interceptor) Push(p interceptor.Packet) {
	i.out <- p
}

// Attach marks the interceptor as installed.
func (i *Interceptor) Attach(ctx context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.attached = true
	return nil
}

// Detach marks the interceptor as removed.
func (i *Interceptor) Detach(ctx context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.attached = false
	return nil
}

// Packets yields the packets the daemon is given. The channel stays open
// until the daemon stops, so that packets can be pushed at any time.
func (i *Interceptor) Packets(ctx context.Context) <-chan interceptor.Packet {
	i.mu.Lock()
	defer i.mu.Unlock()
	packets := i.packets
	i.packets = nil
	for _, p := range packets {
		i.out <- p
	}
	return i.out
}

// Verdict records a decision.
func (i *Interceptor) Verdict(ctx context.Context, p interceptor.Packet, v interceptor.Verdict) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.verdicts = append(i.verdicts, VerdictRecord{Packet: p, Verdict: v})
	return nil
}

// Verdicts returns the decisions that were made.
func (i *Interceptor) Verdicts() []VerdictRecord {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]VerdictRecord{}, i.verdicts...)
}

// Describe explains what is installed.
func (i *Interceptor) Describe() []string {
	return []string{"interceptor: synthetic (in memory, no operating system hooks)"}
}

// Complete reports that the in-memory interceptor does not see the host.
func (i *Interceptor) Complete() bool {
	return false
}

// Reason explains why the in-memory interceptor does not see the host.
func (i *Interceptor) Reason() string {
	return "the in-memory interceptor holds handshake messages in memory and sees nothing of the host"
}
