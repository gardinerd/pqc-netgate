#!/bin/sh
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
#
# Load the launchd job after the package is installed.
set -e

/usr/bin/launchctl bootout system /Library/LaunchDaemons/com.fractalsqlabs.pqc-netgate.plist 2>/dev/null || true
/usr/bin/launchctl bootstrap system /Library/LaunchDaemons/com.fractalsqlabs.pqc-netgate.plist
