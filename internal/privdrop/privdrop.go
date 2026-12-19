// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Package privdrop gives up the privileges of a Windows service that it has
// no use for once it has started.
//
// A service that runs as LocalSystem starts with a token that carries the
// right to debug any process, to act as part of the operating system, to
// create tokens and to read or write any file regardless of its permissions.
// The daemon needs none of them: it needs the network driver handle it opens at
// start-up, and what is left of the token is enough to keep it. On every other
// platform Remove does nothing, because the unit that starts the daemon
// bounds its capabilities instead.
package privdrop

import "os"

// Dangerous are the privileges Remove takes out of the token. They are the
// ones that let a process take over the machine, and none of them is
// something the daemon does.
//
// The privilege to load a driver stays, because the driver handle may have to
// be opened again when the mode changes, and so do the privileges every
// service needs to run at all.
var Dangerous = []string{
	"SeAssignPrimaryTokenPrivilege",
	"SeBackupPrivilege",
	"SeCreatePermanentPrivilege",
	"SeCreateTokenPrivilege",
	"SeDebugPrivilege",
	"SeImpersonatePrivilege",
	"SeLockMemoryPrivilege",
	"SeManageVolumePrivilege",
	"SeProfileSingleProcessPrivilege",
	"SeRestorePrivilege",
	"SeSecurityPrivilege",
	"SeSystemEnvironmentPrivilege",
	"SeTakeOwnershipPrivilege",
	"SeTcbPrivilege",
}

// Kept are the privileges the daemon relies on, and that Remove must never
// take out.
var Kept = []string{
	"SeChangeNotifyPrivilege",
	"SeCreateGlobalPrivilege",
	"SeLoadDriverPrivilege",
}

// KeepEnvironment names the variable that stops Remove from doing anything,
// for an operator who has to find out whether the removal is the cause of a
// problem.
const KeepEnvironment = "PQC_KEEP_PRIVILEGES"

// Disabled says whether the operator has asked for the privileges to be kept.
func Disabled() bool {
	return os.Getenv(KeepEnvironment) != ""
}
