// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !linux && !windows

package procinfo

import "net/netip"

// Available says whether the process attribution works on this platform.
//
// The attribution reads the host's socket table and the process information
// the operating system keeps about the owning process, which only Linux and
// Windows offer. On the other platforms the answer is said plainly rather
// than left to look like a host with no processes.
const Available = false

// UnavailableReason says why the attribution does not work, when it does not.
const UnavailableReason = "the process attribution is not implemented on this platform"

// platformState is the part of an attributor that only some platforms need.
// The platforms that are not implemented keep no state of their own.
type platformState struct{}

// newPlatformState returns the state an attributor starts with.
func newPlatformState() platformState {
	return platformState{}
}

// lookup finds the process that owns the connection with the given local
// address and port. There is nothing to read on this platform, so every
// lookup misses.
func (a *Attributor) lookup(addr netip.Addr, port uint16) (Info, bool) {
	return Info{}, false
}

func (a *Attributor) lookupUDP(netip.Addr, uint16) (Info, bool) {
	return Info{}, false
}
