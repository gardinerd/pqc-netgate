// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package filepriv

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// privateInfo reports whether the file is private to its owner.
//
// On this platform a file carries no mode that says who may read it. Its
// access control list says so instead, and the file is private when the
// list names nobody but the owner, the local system and the machine's
// administrators.
func privateInfo(path string, info os.FileInfo) (bool, error) {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return false, err
	}
	// The list names accounts by the short codes the descriptor string uses,
	// such as BA for the administrators and LA for the local administrator,
	// and the owner by its full identifier. Both are turned into identifiers
	// before they are compared.
	allowed := map[string]bool{owner.String(): true}
	for _, code := range []string{"SY", "BA"} {
		if sid, err := windows.StringToSid(code); err == nil {
			allowed[sid.String()] = true
		}
	}
	for _, trustee := range trustees(descriptor.String()) {
		sid, err := windows.StringToSid(trustee)
		if err != nil || !allowed[sid.String()] {
			return false, nil
		}
	}
	return true, nil
}

// Restrict makes the file private to its owner.
//
// The access control list is replaced with one that names the owner, the
// local system and the machine's administrators, and nobody else.
func Restrict(path string) error {
	owner, err := fileOwner(path)
	if err != nil {
		return err
	}
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)", owner)
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

// fileOwner returns the account that owns the file.
func fileOwner(path string) (string, error) {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	return owner.String(), nil
}

// trustees returns the accounts the access control list of the descriptor
// grants access to.
//
// The descriptor is written as a string of access control entries, and each
// entry names the account it applies to.
func trustees(sddl string) []string {
	start := strings.Index(sddl, "D:")
	if start < 0 {
		return nil
	}
	var names []string
	for rest := sddl[start+2:]; ; {
		open := strings.Index(rest, "(")
		if open < 0 {
			return names
		}
		closing := strings.Index(rest[open:], ")")
		if closing < 0 {
			return names
		}
		entry := rest[open+1 : open+closing]
		rest = rest[open+closing+1:]
		fields := strings.Split(entry, ";")
		if len(fields) < 2 || fields[0] != "A" {
			continue
		}
		names = append(names, fields[len(fields)-1])
	}
}
