// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

// The parameters a handle's queue can be given.
const (
	paramQueueLength = 0
	paramQueueTime   = 1
)

// The queue bounds, which are the bounds the library itself enforces.
const (
	queueTimeMin = 100
	queueTimeMax = 16000
)

// diverter is the part of the WinDivert library the interceptor uses.
//
// The interceptor is written against this rather than against the library
// itself, so that the daemon's own behaviour can be exercised without the
// driver being installed.
type diverter interface {
	// open opens a diversion handle with the given filter.
	open(filter string) (session, error)
}

// session is one open diversion handle.
type session interface {
	// recv reads the next diverted packet. It blocks until a packet arrives
	// or the handle is shut down.
	recv() ([]byte, error)
	// setParam gives the handle's queue a bound.
	setParam(param uint32, value uint64) error
	// shutdown stops the handle reading, so that a blocked read returns.
	shutdown()
	// close releases the handle.
	close()
}
