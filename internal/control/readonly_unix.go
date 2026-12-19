// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package control

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// grantGroup lets the members of a group reach the socket at path.
func grantGroup(path, name string) error {
	group, err := user.LookupGroup(name)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return fmt.Errorf("group %s has no numeric id", name)
	}
	dir := filepath.Dir(path)
	if err := os.Chown(dir, -1, gid); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o750); err != nil { // #nosec G302 -- the directory must be searchable by the read group
		return err
	}
	if err := os.Chown(path, -1, gid); err != nil {
		return err
	}
	return os.Chmod(path, 0o660) // #nosec G302 -- the socket is shared with the read group on purpose
}
