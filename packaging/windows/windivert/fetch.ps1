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
#   ./fetch.ps1 -Staging <staging directory>
#
# The staging directory receives:
#   WinDivert.dll        the library, for 64 bit Windows
#   WinDivert64.sys      the driver, for 64 bit Windows
#   WinDivert32.dll      the library, for 32 bit Windows
#   WinDivert32.sys      the driver, for 32 bit Windows
#   WinDivert-LICENSE    the licence the redistributable carries
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Staging
)

$ErrorActionPreference = "Stop"

# The version of the redistributable, and the archive it comes from.
$version = "2.2.2"
$archive = "WinDivert-$version-A.zip"
$url = "https://github.com/basil00/WinDivert/releases/download/v$version/$archive"

# The digest of the archive as published. The files are only used when the
# archive is the one that was published, because the driver is signed and a
# changed copy will not load.
$expected = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"

$work = Join-Path ([IO.Path]::GetTempPath()) ("windivert-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $zip = Join-Path $work $archive
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing

    $actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) {
        throw "the archive digest is $actual, want $expected"
    }

    $extracted = Join-Path $work "extracted"
    Expand-Archive -Path $zip -DestinationPath $extracted
    $root = Join-Path $extracted "WinDivert-$version-A"

    New-Item -ItemType Directory -Force -Path $Staging | Out-Null
    Copy-Item (Join-Path $root "x64\WinDivert.dll") (Join-Path $Staging "WinDivert.dll")
    Copy-Item (Join-Path $root "x64\WinDivert64.sys") (Join-Path $Staging "WinDivert64.sys")
    Copy-Item (Join-Path $root "x86\WinDivert.dll") (Join-Path $Staging "WinDivert32.dll")
    Copy-Item (Join-Path $root "x86\WinDivert32.sys") (Join-Path $Staging "WinDivert32.sys")
    Copy-Item (Join-Path $root "LICENSE") (Join-Path $Staging "WinDivert-LICENSE")

    Write-Host "staged the WinDivert $version library and driver in $Staging"
}
finally {
    Remove-Item -Recurse -Force -Path $work -ErrorAction SilentlyContinue
}
