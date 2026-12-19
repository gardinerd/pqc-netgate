// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !darwin

package darwin

import "context"

// unsupported is the capture on a platform that has no /dev/bpf.
type unsupported struct{}

func newCapturer() capturer { return unsupported{} }

func (unsupported) start(context.Context, []uint16) (<-chan frame, error) {
	return nil, errUnsupported
}
func (unsupported) setPorts([]uint16) error      { return errUnsupported }
func (unsupported) stop() error                  { return nil }
func (unsupported) status() ([]string, []string) { return nil, nil }

// Available says whether the capture devices can be opened by this process.
func Available() error { return errUnsupported }
