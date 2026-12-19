// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package control

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// groupSID resolves the group a policy names. A name that starts with S-1- is
// a security identifier, which means the same on every installation of
// Windows, whatever its language. Any other name is looked up.
func groupSID(name string) (*windows.SID, error) {
	if strings.HasPrefix(name, "S-1-") {
		return windows.StringToSid(name)
	}
	sid, _, _, err := windows.LookupSID("", name)
	return sid, err
}

// grantGroup lets the members of a group reach the socket at path. The new
// access list names the group, the system account and the administrators, and
// inherits nothing from the directory.
func grantGroup(path, name string) error {
	sid, err := groupSID(name)
	if err != nil {
		return fmt.Errorf("look up group %s: %w", name, err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGW;;;" + sid.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
