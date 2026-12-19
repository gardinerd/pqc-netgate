// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package windows

import (
	"context"
	"errors"
)

// Attach reports that the WinDivert driver exists only on Windows.
func (i *Interceptor) Attach(ctx context.Context) error {
	return errors.New("the WinDivert interceptor runs on Windows only")
}
