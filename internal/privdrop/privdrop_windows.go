// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package privdrop

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// held returns the privileges in the token of this process, by identifier.
func held(token windows.Token) (map[windows.LUID]bool, error) {
	var size uint32
	err := windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &size)
	if err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, fmt.Errorf("the size of the token's privileges could not be read: %w", err)
	}
	buffer := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buffer[0], size, &size); err != nil {
		return nil, fmt.Errorf("the token's privileges could not be read: %w", err)
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buffer[0]))
	entries := unsafe.Slice(&privileges.Privileges[0], privileges.PrivilegeCount)
	out := make(map[windows.LUID]bool, len(entries))
	for _, entry := range entries {
		out[entry.Luid] = true
	}
	return out, nil
}

// Remove takes the privileges in Dangerous out of the token of this process,
// for good, and returns the names of the ones that were there. A privilege the
// token never had is not an error.
func Remove() ([]string, error) {
	// Taking a privilege out needs the right to adjust the token, which the
	// read-only token the standard library hands out does not carry.
	var token windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token)
	if err != nil {
		return nil, fmt.Errorf("the process token could not be opened: %w", err)
	}
	defer token.Close()
	before, err := held(token)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, name := range Dangerous {
		var luid windows.LUID
		pointer, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return removed, err
		}
		if err := windows.LookupPrivilegeValue(nil, pointer, &luid); err != nil {
			// This version of Windows does not know the privilege.
			continue
		}
		if !before[luid] {
			continue
		}
		request := windows.Tokenprivileges{
			PrivilegeCount: 1,
			Privileges:     [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_REMOVED}},
		}
		if err := windows.AdjustTokenPrivileges(token, false, &request, 0, nil, nil); err != nil {
			return removed, fmt.Errorf("%s could not be removed: %w", name, err)
		}
		removed = append(removed, name)
	}
	after, err := held(token)
	if err != nil {
		return removed, err
	}
	for _, name := range Dangerous {
		var luid windows.LUID
		pointer, _ := windows.UTF16PtrFromString(name)
		if windows.LookupPrivilegeValue(nil, pointer, &luid) == nil && after[luid] {
			return removed, fmt.Errorf("%s is still in the token after it was removed", name)
		}
	}
	return removed, nil
}
