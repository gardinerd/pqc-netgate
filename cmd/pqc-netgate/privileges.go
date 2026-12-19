// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/gardinerd/pqc-netgate/internal/privdrop"
)

// giveUpUnusedPrivileges takes the privileges the daemon does not use out of
// its token once the interceptor is open. It does nothing on a platform where
// the unit that starts the daemon bounds its privileges, and does nothing
// when the operator has set PQC_KEEP_PRIVILEGES.
func giveUpUnusedPrivileges() error {
	if privdrop.Disabled() {
		return nil
	}
	removed, err := privdrop.Remove()
	if len(removed) > 0 {
		fmt.Fprintf(os.Stderr, "the service gave up %d privileges it does not use: %s\n", len(removed), strings.Join(removed, ", "))
	}
	return err
}
