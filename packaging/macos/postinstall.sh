#!/bin/sh
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
#
# Load the launchd job after the package is installed.
job=/Library/LaunchDaemons/io.github.gardinerd.pqc-netgate.plist

# launchd refuses a job file that root does not own, or that anyone else can
# write to, so the ownership and the mode are set whatever the package carried.
/usr/sbin/chown root:wheel "$job" /usr/local/bin/pqc-netgate
/bin/chmod 644 "$job"
/bin/chmod 755 /usr/local/bin/pqc-netgate

# launchctl is in /bin on current macOS and was in /usr/bin on older systems.
launchctl=/bin/launchctl
[ -x "$launchctl" ] || launchctl=/usr/bin/launchctl

log=/var/log/pqc-netgate-install.log
"$launchctl" bootout system "$job" >/dev/null 2>&1 || true
if ! "$launchctl" bootstrap system "$job" >"$log" 2>&1; then
    # The package is installed either way. A job that cannot be loaded now is
    # loaded at the next start, or by hand with the command in the log.
    echo "pqc-netgate: the launchd job could not be loaded: launchctl bootstrap system $job" >>"$log"
    echo "pqc-netgate: the launchd job could not be loaded, see $log" >&2
fi
exit 0
