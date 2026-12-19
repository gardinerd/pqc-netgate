// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package windows

import "context"

// Attach opens the diversion handles.
//
// The handles are opened in the sniff mode, so the packets they match are
// copied to the daemon and continue on their way. The driver is installed by
// the library when it is not already present, which needs the rights to
// install a service.
func (i *Interceptor) Attach(ctx context.Context) error {
	lib, err := load()
	if err != nil {
		return err
	}
	return i.attachTo(lib)
}
