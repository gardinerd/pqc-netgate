// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package procinfo

import (
	"sync"
	"time"
)

// Available says whether the process attribution works on this platform.
//
// The attribution reads the Windows socket table and the image of the
// owning process, which Windows has.
const Available = true

// UnavailableReason says why the attribution does not work, when it does not.
const UnavailableReason = ""

// platformState is the part of an attributor that only some platforms need.
// Windows keeps the list of services of the host here, because reading it
// costs more than the rest of an attribution.
type platformState struct {
	mu       sync.Mutex
	services []service
	read     time.Time
	valid    bool
}

// newPlatformState returns the state an attributor starts with.
func newPlatformState() platformState {
	return platformState{}
}
