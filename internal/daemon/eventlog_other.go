// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package daemon

import "errors"

func openEventLog() (forwarder, error) {
	return nil, errors.New("the Windows Event Log is only available on Windows")
}
