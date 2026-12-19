#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
#
# Fetch the WinDivert redistributable and stage the files the daemon needs.
#
# WinDivert is a packet diversion driver for Windows. It is published by
# basil as a redistributable package that carries the signed driver beside
# the library. The driver is installed by Windows from that file, and its
# signature is what makes the install succeed, so the files are used exactly
# as published and are never modified.
#
# The daemon loads the library from its own directory at run time and finds
# the driver beside it, so the two are staged together.
#
# Usage:
#   ./fetch.sh <staging directory>
#
# The staging directory receives:
#   WinDivert.dll        the library, for the architecture of the build
#   WinDivert64.sys      the driver, for 64 bit Windows
#   LICENSE              the licence the redistributable carries
set -euo pipefail

staging="${1:-}"
if [ -z "$staging" ]; then
	echo "usage: $0 <staging directory>" >&2
	exit 2
fi

# The version of the redistributable, and the archive it comes from.
version="2.2.2"
archive="WinDivert-${version}-A.zip"
url="https://github.com/basil00/WinDivert/releases/download/v${version}/${archive}"

# The digest of the archive as published. The files are only used when the
# archive is the one that was published, because the driver is signed and a
# changed copy will not load.
sha256="63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$staging"
curl -fsSL "$url" -o "$work/$archive"

echo "$sha256  $work/$archive" | sha256sum -c - >/dev/null

# unzip is not on every machine that builds the installer. The Windows runners
# have none, and carry 7-Zip and PowerShell instead.
if command -v unzip >/dev/null 2>&1; then
	unzip -q "$work/$archive" -d "$work/extracted"
elif command -v 7z >/dev/null 2>&1; then
	7z x -y -bso0 -o"$work/extracted" "$work/$archive" >/dev/null
elif command -v bsdtar >/dev/null 2>&1; then
	mkdir -p "$work/extracted"
	bsdtar -xf "$work/$archive" -C "$work/extracted"
elif command -v powershell >/dev/null 2>&1 || command -v pwsh >/dev/null 2>&1; then
	shell="$(command -v pwsh || command -v powershell)"
	"$shell" -NoProfile -Command "Expand-Archive -LiteralPath '$(cygpath -w "$work/$archive")' -DestinationPath '$(cygpath -w "$work/extracted")'"
else
	echo "no tool to unpack a zip archive was found: install unzip, 7-Zip or PowerShell" >&2
	exit 1
fi
root="$work/extracted/WinDivert-${version}-A"

# The library and the driver for 64 bit Windows, which is what the product
# ships. The 32 bit pair is staged as well, so that the archive can be built
# for it without a second fetch.
cp "$root/x64/WinDivert.dll" "$staging/WinDivert.dll"
cp "$root/x64/WinDivert64.sys" "$staging/WinDivert64.sys"
cp "$root/x86/WinDivert.dll" "$staging/WinDivert32.dll"
cp "$root/x86/WinDivert32.sys" "$staging/WinDivert32.sys"
cp "$root/LICENSE" "$staging/WinDivert-LICENSE"

echo "staged the WinDivert ${version} library and driver in $staging"
