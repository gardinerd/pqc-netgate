# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
# Build and test pqc-netgate on Windows.
#
# Usage:
#   .\build_test.ps1                 run every gate
#   .\build_test.ps1 -Gate 01,03     run the named gates
#   .\build_test.ps1 -Quick          run the gates that make up the quick run
#   .\build_test.ps1 -Asan           run the suite under the address sanitizer
#   .\build_test.ps1 -Ubsan          run the suite under the undefined
#                                     behaviour checks
#   .\build_test.ps1 -Tsan           run the suite under the thread sanitizer
#   .\build_test.ps1 -Fault          run the fault suite over the whole tree
#   .\build_test.ps1 -Profile        run the profiling gate
#   .\build_test.ps1 -Fuzz           run the fuzz gate on its own
#   .\build_test.ps1 -ListGates      list the gates
#   .\build_test.ps1 -Go C:\Go\bin\go.exe   use a particular Go toolchain
#
# What the three sanitizers mean in Go, because the names come from the C
# world and the Go toolchain answers them differently:
#
#   -Asan   The address sanitizer. Go can build its own runtime with
#           it, and the build also turns on the pointer checks that catch a
#           misused unsafe pointer. The Go runtime's address sanitizer is
#           built for Linux, so on Windows the switch skips with the reason
#           rather than pretending it ran.
#   -Ubsan  Undefined behaviour. Go has no undefined behaviour sanitizer,
#           so this is the vet analyzers that stand in for one, together
#           with the runtime's own checks.
#   -Tsan   Thread sanitizer. The race detector is Go's data race detector
#           and it is built on the same ground, so this runs the whole
#           suite under it.
#
# The address sanitizer and the race detector cannot run at the same time, so
# -Asan and -Tsan cannot be combined. The other two compose.
[CmdletBinding()]
param(
    [string]$Gate = "",
    [switch]$Quick,
    [switch]$Asan,
    [switch]$Ubsan,
    [switch]$Tsan,
    [switch]$Fault,
    [switch]$Profile,
    [switch]$Fuzz,
    [switch]$ListGates,
    [string]$Go = "",
    [double]$CoverageFloor = 0,
    [double]$FunctionFloor = 0,
    [double]$BranchFloor = 0,
    [int]$FuzzSeconds = 0
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

# The floors and the fuzz budget come from the environment when it names
# them, and from the arguments when it does not. The environment is what the
# build script and the continuous integration set, so that both say the same
# numbers on every platform.
if ($CoverageFloor -eq 0) { $CoverageFloor = [double]$env:COVERAGE_FLOOR }
if ($FunctionFloor -eq 0) { $FunctionFloor = [double]$env:FUNCTION_FLOOR }
if ($BranchFloor -eq 0) { $BranchFloor = [double]$env:BRANCH_FLOOR }
if ($FuzzSeconds -eq 0) { $FuzzSeconds = [int]$env:FUZZ_SECONDS }
if ($CoverageFloor -eq 0) { $CoverageFloor = 83.0 }
if ($FunctionFloor -eq 0) { $FunctionFloor = 80.0 }
if ($BranchFloor -eq 0) { $BranchFloor = 70.0 }
if ($FuzzSeconds -eq 0) { $FuzzSeconds = 30 }

function Say($text) { Write-Host ""; Write-Host "== $text" }
function Pass($text) { Write-Host "PASS $text" }
function Fail($text) { Write-Host "FAIL $text"; $script:Failed++ }
function Skip($text) { Write-Host "SKIP $text" }

$script:Failed = 0

if ($ListGates) {
    Write-Host @"
01  build              the daemon, the CLI and the cross platform binaries
02  format and vet     gofmt and go vet
03  unit tests         the tests with the race detector, and the coverage floors
04  fault tests        the fault tolerance suite
05  fuzzing            the parser fuzz targets
06  benchmarks         the hot path benchmarks
07  policy fixtures    every policy fixture is accepted or rejected as expected
08  end to end         the daemon, a real TLS handshake and the reports
10  mcp server         the MCP server, its tests and its session smoke check
11  rule set           the shipped rules, their hash and the operator's commands
12  profile            the profiling run, with the profiles and the budget
13  fault sweep        the fault suite over the whole tree (-Fault)
14  strict zones       the zones that fail closed, the release command and the uninstall
15  third party        the licence texts and the notices match what the programs are built from
"@
    exit 0
}

if ($Asan -and $Tsan) {
    Write-Host "the address sanitizer and the race detector cannot run at the same time" -ForegroundColor Red
    Write-Host "run one of -Asan and -Tsan, not both" -ForegroundColor Red
    exit 2
}

if ($Quick) {
    $Gate = "01,02,03,04,05,06,08,10,11,14,15"
}
if ($Fuzz) {
    $Gate = "05"
}

# Find the Go toolchain.
#
# A shell that was opened before Go was installed carries a path that does
# not name it, and the machine path does. The toolchain is therefore looked
# for in the path of the session, in the path the machine holds, and in the
# place the installer puts it, and the directory it is found in is put at
# the front of the path so that gofmt is found beside it.
function Find-Tool {
    param([string]$Name, [string[]]$Fallback)

    $found = Get-Command $Name -ErrorAction SilentlyContinue
    if ($found) { return $found.Source }

    $machine = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [System.Environment]::GetEnvironmentVariable("Path", "User")
    foreach ($path in @($machine, $user)) {
        if (-not $path) { continue }
        foreach ($directory in ($path -split ";")) {
            if (-not $directory) { continue }
            $candidate = Join-Path $directory.Trim() $Name
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }

    foreach ($candidate in $Fallback) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

function Find-Go {
    if ($Go -ne "") {
        if (-not (Test-Path -LiteralPath $Go)) {
            throw "the Go toolchain named by -Go is not there: $Go"
        }
        return (Resolve-Path -LiteralPath $Go).Path
    }

    $found = Find-Tool -Name "go.exe" -Fallback @("C:\Program Files\Go\bin\go.exe", "C:\Go\bin\go.exe")
    if ($found) { return $found }

    throw "the Go toolchain could not be found. Install Go 1.26 or later, or name it with -Go."
}

$GoTool = Find-Go
$GoDirectory = Split-Path -Parent $GoTool
$env:Path = "$GoDirectory;$env:Path"
Write-Host "Go toolchain: $GoTool"

# The race detector on Windows needs a C compiler, because the race runtime
# is written in C. A compiler that is on the machine path but not on the
# path of the session is found here, so that the gates that need it can
# run.
$Compiler = Find-Tool -Name "gcc.exe" -Fallback @("C:\msys64\mingw64\bin\gcc.exe", "C:\mingw64\bin\gcc.exe")
if ($Compiler) {
    $env:Path = "$(Split-Path -Parent $Compiler);$env:Path"
    Write-Host "C compiler: $Compiler"
} else {
    Write-Host "C compiler: none found, the race detector will not run"
}

# The flags every test run carries. The race detector is the thread
# sanitizer, and the address sanitizer replaces it, because the toolchain
# will not run both at once. This sits after the toolchain is found,
# because the address sanitizer probe needs it.
function Add-GoDebug([string]$Setting) {
    if ($env:GODEBUG) { $env:GODEBUG = "$($env:GODEBUG),$Setting" } else { $env:GODEBUG = $Setting }
}

$TestFlags = @("-race")
if ($Asan) {
    # Go's address sanitizer is built for a few platforms, and Windows is not
    # one of them. Where it is not, the switch says so rather than
    # pretending it ran.
    $asanSupported = $false
    if ($IsLinux -or $IsMacOS) {
        & $GoTool build -asan -o NUL ./cmd/pqc-netgate 2>$null
        $asanSupported = ($LASTEXITCODE -eq 0)
    }
    if (-not $asanSupported) {
        Write-Host "the address sanitizer is not available on this platform" -ForegroundColor Red
        exit 2
    }
    $TestFlags = @("-asan", "-gcflags=all=-d=checkptr=2")
    Add-GoDebug "invalidptr=1,panicnil=1"
}
if ($Ubsan) {
    Add-GoDebug "invalidptr=1,panicnil=1,clobberfree=1"
}

$gateList = @()
if ($Gate -ne "") {
    $gateList = $Gate.Split(",") | ForEach-Object { $_.Trim() }
} else {
    $gateList = @("01", "02", "03", "04", "05", "06", "07", "08", "10", "11", "14", "15")
    if ($Fault) { $gateList += "13" }
    if ($Profile) { $gateList += "12" }
}

function Invoke-Gate($number, $name, [scriptblock]$body) {
    if ($gateList -notcontains $number) { return }
    Say "gate ${number}: $name"
    try {
        & $body
    } catch {
        Fail "gate ${number}: $_"
    }
}

Invoke-Gate "01" "build" {
    & $GoTool build ./...
    if ($LASTEXITCODE -ne 0) { throw "the build failed" }
    New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null
    & $GoTool build -o "$Root\dist\pqc-netgate.exe" ./cmd/pqc-netgate
    if ($LASTEXITCODE -ne 0) { throw "the command line binary could not be built" }
    foreach ($target in @("windows/amd64", "linux/amd64", "linux/ppc64le", "linux/s390x", "darwin/amd64", "darwin/arm64")) {
        $parts = $target.Split("/")
        $env:GOOS = $parts[0]
        $env:GOARCH = $parts[1]
        & $GoTool build -o NUL ./cmd/pqc-netgate
        if ($LASTEXITCODE -ne 0) { throw "the build for $target failed" }
        Pass "built for $target"
    }
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    Pass "gate 01"
}

Invoke-Gate "02" "format and vet" {
    $unformatted = & "$GoDirectory\gofmt.exe" -l cmd internal
    if ($unformatted) { throw "these files are not formatted: $unformatted" }
    & $GoTool vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet found something" }
    & $GoTool vet -tags mcp ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet found something in the MCP server" }
    if ($Ubsan) {
        & $GoTool vet -unsafeptr ./...
        if ($LASTEXITCODE -ne 0) { throw "the unsafe pointer analyzer found something" }
    }
    Pass "gate 02"
}

Invoke-Gate "03" "unit tests" {
    New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null
    $profile = "$Root\dist\coverage.out"
    & $GoTool test @TestFlags -covermode=atomic -coverprofile="$profile" ./...
    if ($LASTEXITCODE -ne 0) { throw "the tests failed" }

    # Go's coverage profile is a list of basic blocks: how many statements a
    # block holds, and how many times it ran. The three measures the project
    # reports come out of it.
    #
    #   statements  the line coverage, as the Go tool reports it
    #   functions   how many of the functions were reached at all
    #   blocks      the closest thing Go has to branch coverage: how many of
    #               the basic blocks were reached. Go has no branch counter,
    #               so this is an approximation and it is reported as one.
    #
    # The profile is read into memory first, because a file that another
    # process holds open cannot be read, and a file that is read in two
    # places may be read the second time after it has changed. The read is
    # retried a few times, because the file is written by one process and
    # read by another, and a scanner or an indexer may have it open for a
    # moment.
    $lines = @()
    for ($attempt = 1; $attempt -le 20; $attempt++) {
        try {
            $lines = @(Get-Content -LiteralPath $profile -ErrorAction Stop)
            if ($lines.Count -gt 1) { break }
        } catch {
            $lines = @()
        }
        Start-Sleep -Milliseconds 250
    }
    if ($lines.Count -le 1) {
        throw "the coverage profile at $profile could not be read: it is missing, empty, or held open by another process"
    }

    $stmtTotal = 0
    $stmtCovered = 0
    $blockTotal = 0
    $blockCovered = 0
    foreach ($line in ($lines | Select-Object -Skip 1)) {
        $parts = $line -split "\s+"
        if ($parts.Count -lt 3) { continue }
        $stmts = [int]$parts[1]
        $count = [int]$parts[2]
        $stmtTotal += $stmts
        $blockTotal++
        if ($count -gt 0) {
            $stmtCovered += $stmts
            $blockCovered++
        }
    }
    if ($stmtTotal -eq 0) {
        throw "the coverage profile at $profile holds no statements: the file is malformed"
    }

    # The coverage tool reads the profile from a file, so it is given a copy
    # of what was just read. The copy is one this script wrote, so nothing
    # else can hold it open.
    $copy = "$Root\dist\coverage-read.out"
    Set-Content -LiteralPath $copy -Value $lines -Encoding utf8NoBOM
    $funcOutput = @(& $GoTool tool cover -func="$copy" 2>&1)
    $funcExit = $LASTEXITCODE
    Remove-Item -LiteralPath $copy -Force -ErrorAction SilentlyContinue
    if ($funcExit -ne 0) {
        throw "the coverage profile at $profile could not be read: $($funcOutput -join ' ')"
    }
    $funcLines = @($funcOutput | Where-Object { $_ -match "\.go:\d+:" })
    $funcTotal = $funcLines.Count
    $funcCovered = @($funcLines | Where-Object { [double](($_ -split "\s+")[-1] -replace "%", "") -gt 0 }).Count

    if ($funcTotal -eq 0) {
        throw "the coverage profile at $profile holds no functions: the file is malformed"
    }

    $stmtPct = [math]::Round(100.0 * $stmtCovered / $stmtTotal, 1)
    $funcPct = [math]::Round(100.0 * $funcCovered / $funcTotal, 1)
    $blockPct = [math]::Round(100.0 * $blockCovered / $blockTotal, 1)

    Write-Host "coverage: statements $($stmtPct)% ($stmtCovered of $stmtTotal), functions $($funcPct)% ($funcCovered of $funcTotal), blocks $($blockPct)% ($blockCovered of $blockTotal)"

    if ($stmtPct -lt $CoverageFloor) {
        throw "the statement coverage is $stmtPct%, the floor is $CoverageFloor%"
    }
    if ($funcPct -lt $FunctionFloor) {
        throw "the function coverage is $funcPct%, the floor is $FunctionFloor%"
    }
    if ($blockPct -lt $BranchFloor) {
        throw "the block coverage is $blockPct%, the floor is $BranchFloor%"
    }
    Pass "gate 03: the coverage is $stmtPct% of statements, $funcPct% of functions, $blockPct% of blocks"
}

Invoke-Gate "04" "fault tests" {
    & $GoTool test -tags=fault @TestFlags ./internal/...
    if ($LASTEXITCODE -ne 0) { throw "the fault suite failed" }
    Pass "gate 04"
}

Invoke-Gate "05" "fuzzing" {
    & $GoTool test -run=XXX -fuzz=FuzzParseHandshake -fuzztime="${FuzzSeconds}s" ./internal/tlsinspect
    if ($LASTEXITCODE -ne 0) { throw "the fuzz target failed" }
    & $GoTool test -run=XXX -fuzz=FuzzInitials -fuzztime="${FuzzSeconds}s" ./internal/quic
    if ($LASTEXITCODE -ne 0) { throw "the QUIC fuzz target failed" }
    & $GoTool test -run=XXX -fuzz=FuzzTracker -fuzztime="${FuzzSeconds}s" ./internal/protoinspect
    if ($LASTEXITCODE -ne 0) { throw "the protocol fuzz target failed" }
    Pass "gate 05"
}

Invoke-Gate "06" "benchmarks" {
    # The benchmark pattern is quoted because PowerShell reads a bare dot as
    # a path of its own and passes it on as one.
    & $GoTool test -run=XXX '-bench=.' -benchmem -benchtime=200x ./internal/...
    if ($LASTEXITCODE -ne 0) { throw "the benchmarks failed" }
    # Without the race detector, which allocates on its own account.
    & $GoTool test -count=1 -run TestTheParsersDoNotAllocate ./internal/tlsinspect
    if ($LASTEXITCODE -ne 0) { throw "a parser on the hot path allocates" }
    Pass "gate 06"
}

Invoke-Gate "07" "policy fixtures" {
    & $GoTool test -run 'TestPolicyFixtures|TestTheExamplePoliciesCompile|TestTheEDRExamplesNeverRefuseTheAgents|TestThePackagesCarryTheExamples' ./internal/policy
    if ($LASTEXITCODE -ne 0) { throw "the policy fixtures or the example policies failed" }
    # The policy the packages install and the example policies are also
    # checked the way an operator would check them, with the command line.
    foreach ($example in @(Get-Item packaging/policy.toml, packaging/windows/policy.toml) + @(Get-ChildItem examples -Filter *.toml)) {
        & $GoTool run ./cmd/pqc-netgate policy check --config $example.FullName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "policy check rejects $($example.Name)" }
    }
    Pass "gate 07"
}

Invoke-Gate "08" "end to end" {
    & $GoTool test -tags=e2e @TestFlags ./tests/...
    if ($LASTEXITCODE -ne 0) { throw "the end to end test failed" }
    Pass "gate 08"
}

# The MCP server is an optional component: it is built behind the "mcp" build
# tag and it ships with the product packages. When the tag was left out of
# the build there is nothing to test, and the gate says so instead of
# failing.
Invoke-Gate "10" "mcp server" {
    if (-not (Test-Path "$Root\internal\mcp")) {
        Skip "gate 10: the MCP server is not part of this build"
        return
    }
    New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null
    & $GoTool build -tags mcp -o "$Root\dist\pqc-netgate.exe" ./cmd/pqc-netgate
    if ($LASTEXITCODE -ne 0) { throw "the MCP server did not build" }
    & $GoTool test -tags mcp @TestFlags ./internal/mcp/...
    if ($LASTEXITCODE -ne 0) { throw "the MCP server tests failed" }
    & $GoTool test -tags mcp @TestFlags -run TestMCPSession ./tests/...
    if ($LASTEXITCODE -ne 0) { throw "the MCP session smoke check failed" }
    $tools = (& "$Root\dist\pqc-netgate.exe" mcp --list-tools | Select-String "^pqc_").Count
    if ($tools -eq 0) { throw "the MCP server listed no tools" }
    if (Test-Path "$Root\manifest.json") {
        $manifestTools = (Get-Content "$Root\manifest.json" | Select-String '"name": "pqc_').Count
        if ($manifestTools -ne $tools) {
            throw "the manifest lists $manifestTools tools, the server has $tools"
        }
    }
    Pass "gate 10: the MCP server has $tools tools"
}

# The rule set is part of the product: the shipped rules compile, their hash
# matches the committed lock, and the operator's commands work.
Invoke-Gate "11" "rule set" {
    if (-not (Test-Path "$Root\internal\rules")) {
        Skip "gate 11: the rule set is not part of this build"
        return
    }
    & $GoTool test @TestFlags ./internal/rules/...
    if ($LASTEXITCODE -ne 0) { throw "the rule set tests failed" }
    New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null
    & $GoTool build -o "$Root\dist\pqc-netgate.exe" ./cmd/pqc-netgate
    if ($LASTEXITCODE -ne 0) { throw "the command line did not build" }
    foreach ($file in (Get-ChildItem "$Root\rules\*.toml")) {
        & "$Root\dist\pqc-netgate.exe" rules check --file $file.FullName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "the shipped rule file $($file.Name) does not compile" }
    }
    if (Test-Path "$Root\.rules.lock") {
        $locked = (Get-Content "$Root\.rules.lock" -Raw).Trim()
        $computed = (& "$Root\dist\pqc-netgate.exe" rules hash --rules "$Root\rules").Trim()
        if ($locked -ne $computed) { throw "the committed rule lock does not match the shipped rules" }
    }
    $rules = (& "$Root\dist\pqc-netgate.exe" rules list --rules "$Root\rules" | Select-String -Pattern '^[0-9]').Count
    Pass "gate 11: the rule set holds $rules rules"
}

# The profiling gate. Go has no valgrind, so the closest things are the
# runtime's own profiles: where the time went, what is still held, and the
# order the goroutines ran in. The run also carries a hard memory limit, so
# memory that is never released shows up as a failure rather than as a
# number in a file.
Invoke-Gate "12" "profile" {
    $profiles = Join-Path $Root "dist\profiles"
    if (Test-Path $profiles) { Remove-Item -Recurse -Force $profiles }
    New-Item -ItemType Directory -Force -Path $profiles | Out-Null
    $env:GOMEMLIMIT = "64MiB"
    $started = Get-Date
    $packages = @(Get-ChildItem -Recurse -Path "$Root\internal" -Filter "*_test.go" |
        Select-String -Pattern "func Benchmark" -List |
        ForEach-Object { $_.Path -replace "[^\\]+$", "" } |
        Sort-Object -Unique)
    foreach ($package in $packages) {
        $name = Split-Path -Leaf $package.TrimEnd("\")
        & $GoTool test -run=XXX "-bench=." -benchmem -benchtime=50x `
            "-cpuprofile=$profiles\$name-cpu.out" `
            "-memprofile=$profiles\$name-heap.out" `
            "-trace=$profiles\$name-trace.out" `
            $package
        if ($LASTEXITCODE -ne 0) { throw "the profiling run of $name failed" }
    }
    $written = @(Get-ChildItem -Path $profiles -Filter "*.out").Count
    if ($written -lt 3) {
        throw "the profiling run wrote $written files, want a CPU, a heap and a trace"
    }
    $elapsed = [int]((Get-Date) - $started).TotalSeconds
    if ($elapsed -gt 150) {
        throw "the profiling run took ${elapsed}s, the budget is 150s"
    }
    Pass "gate 12: the profiles are in dist\profiles, the run took ${elapsed}s"
}

# The fault sweep. The fault suite in gate 04 covers the packages; this one
# covers the whole tree with the same tags, so the command line and the end
# to end tests are held to the same standard.
Invoke-Gate "13" "fault sweep" {
    & $GoTool test -tags=fault @TestFlags ./...
    if ($LASTEXITCODE -ne 0) { throw "the fault sweep failed" }
    Pass "gate 13"
}

# The zones that fail closed are the one place where the daemon is asked to
# refuse what it cannot judge, so they get a gate of their own. A pattern that
# matches fewer tests than it should, because a test was renamed or removed,
# fails the gate instead of passing it without running anything.
function Invoke-StrictTests($package, $pattern, $minimum) {
    $found = @(& $GoTool test -list $pattern $package 2>&1 | Where-Object { $_ -match '^Test' }).Count
    if ($found -lt $minimum) { throw "$package has $found of the $minimum tests of the strict zones" }
    & $GoTool test @TestFlags -run $pattern $package
    if ($LASTEXITCODE -ne 0) { throw "the strict zone tests of $package failed" }
}

Invoke-Gate "14" "strict zones" {
    Invoke-StrictTests ./internal/policy 'FailClosed|FailsOpen|UnknownFailure|TheWindowsInstaller|TheLinuxPackages|RatchetZoneByAddress|BothKinds' 9
    Invoke-StrictTests ./internal/daemon 'AZoneRefuses|AZoneDoesNotRefuse|InAStrictZone|StrictZoneItCannotHonour|WarningGivesTheInterceptors|Pinned|Pins|Degradation|Unreadable|TheZonesThatFailClosedAreHeld' 15
    Invoke-StrictTests ./internal/interceptor/windows 'ThePlan|APlatformGuard|AHoldingDaemon|WithoutZones|StillRemoves|OnlyObserves|AFailureToInstall|WithoutAPlatformGuard|InAStrictZone|AStoppedDaemonLeaves|HasNoRoomToBeHeld|IsDroppedInAStrictZone|DropsHeldQUIC' 16
    Invoke-StrictTests ./cmd/pqc-netgate 'Release|PolicyReaders|SetReadGroup' 6

    # The command line refuses what the policy cannot honour and accepts what
    # it can, the way an operator would find out.
    & $GoTool run ./cmd/pqc-netgate policy check --config internal/policy/testdata/valid_strict_zone.toml | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "policy check rejects a strict zone that can be honoured" }
    & $GoTool run ./cmd/pqc-netgate policy check --config internal/policy/testdata/valid_strict_pinned_zone.toml | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "policy check rejects a ratchet zone that holds its pinned addresses" }
    & $GoTool run ./cmd/pqc-netgate policy check --config internal/policy/testdata/invalid_strict_zone_by_name.toml 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { throw "policy check accepts a strict zone that matches by server name" }

    # The filters of a zone that fails closed belong to the Windows Filtering
    # Platform, so they are tried against the real one. Changing it takes an
    # elevated process. In continuous integration a run that cannot prove the
    # filters work fails, and anywhere else it says that it skipped them.
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($elevated -or $env:CI -eq "true") {
        $env:PQC_REQUIRE_FILTERS = "1"
        try {
            $output = & $GoTool test -count=1 -v -run 'TheFiltersRefuse|AnEmptyPlanRemoves|ReleaseIsHarmless' ./internal/interceptor/windows 2>&1
            $output | ForEach-Object { Write-Host $_ }
            if ($LASTEXITCODE -ne 0) { throw "the filters did not do what they should in the filtering platform" }
            if (@($output | Where-Object { $_ -match '^\s*--- PASS' }).Count -lt 3) { throw "the filter tests did not all run" }
            if (@($output | Where-Object { $_ -match '^\s*--- SKIP' }).Count -gt 0) { throw "a filter test was skipped" }
        } finally {
            Remove-Item Env:PQC_REQUIRE_FILTERS -ErrorAction SilentlyContinue
        }
    } else {
        Skip "gate 14: the filters were not tried against the filtering platform, which takes an elevated prompt"
    }
    Pass "gate 14"
}

# The licence of every module a shipped program is built from has to travel
# with the program, so the generated text and the summary are held to the
# modules the Go tool reports for each platform.
Invoke-Gate "15" "third party notices" {
    & $GoTool run ./scripts/licenses -check
    if ($LASTEXITCODE -ne 0) { throw "the third party licences or notices are out of date" }
    Pass "gate 15"
}

Say "summary"
if ($script:Failed -eq 0) {
    Write-Host ""
    Write-Host "all gates passed"
    exit 0
}
Write-Host ""
Write-Host "$($script:Failed) gate(s) failed"
exit 1
