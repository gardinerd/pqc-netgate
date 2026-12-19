#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
# Build and test pqc-netgate.
#
# The script runs on Linux and on macOS. On macOS the kernel level gates are
# skipped, because the netfilter queue does not exist there; everything else
# runs the same way on both.
#
# Usage:
#   ./build_test.sh                 run every gate
#   ./build_test.sh --gate 01,03    run the named gates
#   ./build_test.sh --quick         run the gates that make up the quick run
#   ./build_test.sh --asan          run the suite under the address sanitizer
#   ./build_test.sh --ubsan         run the suite under the undefined
#                                  behaviour checks
#   ./build_test.sh --tsan          run the suite under the thread sanitizer
#   ./build_test.sh --fault         run the fault suite over the whole tree
#   ./build_test.sh --profile       run the profiling gate
#   ./build_test.sh --fuzz          run the fuzz gate on its own
#   ./build_test.sh --list-gates    list the gates
#
# The short spellings are the same switches with a capital letter:
# -Asan, -Ubsan, -Tsan, -Fault, -Profile and -Fuzz.
#
# What the three sanitizers mean in Go, because the names come from the C
# world and the Go toolchain answers them differently:
#
#   --asan   The address sanitizer. Go can build its own runtime with
#            it, and the build also turns on the pointer checks that catch a
#            misused unsafe pointer. The Go runtime has no cgo code of its
#            own, so this covers the memory the product actually uses.
#   --ubsan  Undefined behaviour. Go has no undefined behaviour sanitizer,
#            so this is the vet analyzers that stand in for one: the unsafe
#            pointer misuse, the conversions that overflow, and the runtime's
#            own checks for a bad pointer and a nil dereference.
#   --tsan   Thread sanitizer. The race detector is Go's data race
#            detector and it is built on the same ground, so this runs the
#            whole suite under it, including the fault tags and the load.
#
# The address sanitizer and the race detector cannot run at the same time,
# so --asan and --tsan cannot be combined. The other two compose.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# A unix socket path may be at most 104 characters on macOS, and the default
# temporary directory there is already about fifty. The tests that open a
# socket in a temporary directory would not fit under it.
if [ "$(uname -s)" = "Darwin" ]; then
    export TMPDIR=/tmp
fi
cd "$ROOT"

GO="${GO:-go}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"
export CGO_ENABLED="${CGO_ENABLED:-1}"

case "$(uname -s)" in
    Linux)  PLATFORM="linux" ;;
    Darwin) PLATFORM="darwin" ;;
    *)      PLATFORM="other" ;;
esac

COVERAGE_FLOOR="${COVERAGE_FLOOR:-83.0}"
PROFILE_BUDGET_SECONDS="${PROFILE_BUDGET_SECONDS:-150}"
PROFILE_MEMORY_LIMIT="${PROFILE_MEMORY_LIMIT:-64MiB}"
FUNCTION_FLOOR="${FUNCTION_FLOOR:-80.0}"
BRANCH_FLOOR="${BRANCH_FLOOR:-70.0}"
FUZZ_SECONDS="${FUZZ_SECONDS:-30}"
GATES=()
PROFILE=0
LIST_ONLY=0
ASAN=0
UBSAN=0
TSAN=0
FAULT=0
PROFILE_GATE=0
FUZZ_ONLY=0

say()  { printf '\n== %s\n' "$*"; }
pass() { printf 'PASS %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*" >&2; FAILED=$((FAILED + 1)); }
skip() { printf 'SKIP %s\n' "$*"; }

FAILED=0
GATE_NAMES=()

usage() {
    sed -n '4,21p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
}

list_gates() {
    cat <<'LIST'
01  build              the daemon, the CLI and the cross platform binaries
02  format and vet     gofmt and go vet
03  unit tests         the tests with the race detector, and the coverage floors
04  fault tests        the fault tolerance suite
05  fuzzing            the parser fuzz targets
06  benchmarks         the hot path benchmarks
07  policy fixtures    every policy fixture is accepted or rejected as expected
08  end to end         the daemon, a real TLS handshake and the reports
09  demo sandbox       the Docker sandbox, on Linux only
10  mcp server         the MCP server, its tests and its session smoke check
11  rule set           the shipped rules, their hash and the operator's commands
12  profile            the profiling run, with the profiles and the budget
13  fault sweep        the fault suite over the whole tree (--fault)
14  strict zones       the zones that fail closed, the release command and the uninstall
15  third party        the licence texts and the notices match what the programs are built from
LIST
    exit 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        --gate)
            IFS=',' read -r -a GATES <<< "$2"
            shift 2
            ;;
        --quick|--profile-run)
            PROFILE=1
            shift
            ;;
        --asan|-Asan)
            ASAN=1
            shift
            ;;
        --ubsan|-Ubsan)
            UBSAN=1
            shift
            ;;
        --tsan|-Tsan)
            TSAN=1
            shift
            ;;
        --fault|-Fault)
            FAULT=1
            shift
            ;;
        --profile|-Profile)
            PROFILE_GATE=1
            shift
            ;;
        --fuzz|-Fuzz)
            FUZZ_ONLY=1
            shift
            ;;
        --list-gates)
            LIST_ONLY=1
            shift
            ;;
        --help|-h)
            usage
            ;;
        *)
            printf 'unknown option %s\n' "$1" >&2
            usage
            ;;
    esac
done

[ "$LIST_ONLY" = "1" ] && list_gates

if [ "$ASAN" = "1" ] && [ "$TSAN" = "1" ]; then
    printf 'the address sanitizer and the race detector cannot run at the same time\n' >&2
    printf 'run one of --asan and --tsan, not both\n' >&2
    exit 2
fi

# The flags every test run carries. The race detector is the thread
# sanitizer, and the address sanitizer replaces it, because the toolchain
# will not run both at once.
TESTFLAGS="-race"
if [ "$ASAN" = "1" ]; then
    # The Go runtime's address sanitizer is built for one platform. Where it
    # is not, the switch says so rather than pretending it ran.
    if ! $GO build -asan -o /dev/null ./cmd/pqc-netgate >/dev/null 2>&1 ; then
        printf 'the address sanitizer is not available on this platform\n' >&2
        exit 2
    fi
    TESTFLAGS="-asan -gcflags=all=-d=checkptr=2"
    export GODEBUG="${GODEBUG:-},invalidptr=1,panicnil=1"
fi
if [ "$UBSAN" = "1" ]; then
    export GODEBUG="${GODEBUG:-},invalidptr=1,panicnil=1,clobberfree=1"
fi

if [ "$PROFILE" = "1" ]; then
    GATES=(01 02 03 04 05 06 08 10 11 14 15)
fi
if [ "$FUZZ_ONLY" = "1" ]; then
    GATES=(05)
fi
if [ ${#GATES[@]} -eq 0 ]; then
    GATES=(01 02 03 04 05 06 07 08 10 11 14 15)
    if [ "$PLATFORM" = "linux" ]; then
        GATES+=(09)
    fi
fi
if [ "$FAULT" = "1" ]; then
    GATES+=("13")
fi
if [ "$PROFILE_GATE" = "1" ]; then
    GATES+=("12")
fi

want() {
    for g in "${GATES[@]}"; do
        [ "$g" = "$1" ] && return 0
    done
    return 1
}

start_gate() {
    GATE_NAMES+=("$1 $2")
    say "gate $1: $2"
}

# coverage_report reads a Go coverage profile and works out the three
# measures the project reports.
#
#   statements  the line coverage, as the Go tool reports it
#   functions   how many of the functions were reached at all
#   blocks      the closest thing Go has to branch coverage: how many of the
#               basic blocks were reached. Go has no branch counter, so this
#               is an approximation and it is reported as one.
coverage_report() {
    local profile="$1"
    # The profile is copied into memory first, because a file that another
    # process holds open cannot be read, and a file read in two places may
    # be read the second time after it has changed. The read is retried a
    # few times, because the file is written by one process and read by
    # another, and a scanner or an indexer may have it open for a moment.
    local work=""
    local attempt
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ -s "$profile" ]; then
            work="$(mktemp)"
            if cat "$profile" > "$work" 2>/dev/null && [ "$(wc -l < "$work")" -gt 1 ]; then
                break
            fi
            rm -f "$work"
            work=""
        fi
        sleep 0.2
    done
    if [ -z "$work" ]; then
        COV_STMT_PCT=0
        COV_FUNC_PCT=0
        COV_BLOCK_PCT=0
        COV_READ_ERROR="the coverage profile at $profile could not be read: it is missing, empty, or held open by another process"
        return 1
    fi

    read -r COV_STMT_TOTAL COV_STMT_COVERED COV_BLOCK_TOTAL COV_BLOCK_COVERED <<EOF
$(awk 'NR > 1 { s += $2; t++; if ($3 > 0) { cs += $2; c++ } } END { print s+0, cs+0, t+0, c+0 }' "$work")
EOF
    local funcOutput
    funcOutput="$($GO tool cover -func="$work" 2>&1)"
    if [ $? -ne 0 ]; then
        rm -f "$work"
        COV_STMT_PCT=0
        COV_FUNC_PCT=0
        COV_BLOCK_PCT=0
        COV_READ_ERROR="the coverage profile at $profile could not be read: $funcOutput"
        return 1
    fi
    read -r COV_FUNC_TOTAL COV_FUNC_COVERED <<EOF
$(printf '%s\n' "$funcOutput" | awk '/\.go:[0-9]+:/ { t++; pct = $NF; gsub("%", "", pct); if (pct + 0 > 0) c++ } END { print t+0, c+0 }')
EOF
    rm -f "$work"

    if [ "${COV_STMT_TOTAL:-0}" -eq 0 ] || [ "${COV_FUNC_TOTAL:-0}" -eq 0 ]; then
        COV_STMT_PCT=0
        COV_FUNC_PCT=0
        COV_BLOCK_PCT=0
        COV_READ_ERROR="the coverage profile at $profile is malformed: it holds no statements or no functions"
        return 1
    fi
    COV_STMT_PCT="$(awk "BEGIN {printf \"%.1f\", 100 * $COV_STMT_COVERED / $COV_STMT_TOTAL}")"
    COV_FUNC_PCT="$(awk "BEGIN {printf \"%.1f\", 100 * $COV_FUNC_COVERED / $COV_FUNC_TOTAL}")"
    COV_BLOCK_PCT="$(awk "BEGIN {printf \"%.1f\", 100 * $COV_BLOCK_COVERED / $COV_BLOCK_TOTAL}")"
    return 0
}

# check_coverage prints the three measures and holds them to the floors.
check_coverage() {
    local label="$1"
    printf 'coverage: statements %s%% (%s of %s), functions %s%% (%s of %s), blocks %s%% (%s of %s)\n' \
        "$COV_STMT_PCT" "$COV_STMT_COVERED" "$COV_STMT_TOTAL" \
        "$COV_FUNC_PCT" "$COV_FUNC_COVERED" "$COV_FUNC_TOTAL" \
        "$COV_BLOCK_PCT" "$COV_BLOCK_COVERED" "$COV_BLOCK_TOTAL"

    local failed=0
    if awk "BEGIN {exit !($COV_STMT_PCT < $COVERAGE_FLOOR)}"; then
        fail "$label: the statement coverage is ${COV_STMT_PCT}%, the floor is ${COVERAGE_FLOOR}%"
        failed=1
    fi
    if awk "BEGIN {exit !($COV_FUNC_PCT < $FUNCTION_FLOOR)}"; then
        fail "$label: the function coverage is ${COV_FUNC_PCT}%, the floor is ${FUNCTION_FLOOR}%"
        failed=1
    fi
    if awk "BEGIN {exit !($COV_BLOCK_PCT < $BRANCH_FLOOR)}"; then
        fail "$label: the block coverage is ${COV_BLOCK_PCT}%, the floor is ${BRANCH_FLOOR}%"
        failed=1
    fi
    if [ "$failed" -eq 0 ]; then
        pass "$label: the coverage is ${COV_STMT_PCT}% of statements, ${COV_FUNC_PCT}% of functions, ${COV_BLOCK_PCT}% of blocks"
    fi
    return $failed
}

gate_build() {
    start_gate 01 "build"
    if ! $GO build ./... ; then
        fail "gate 01: the build failed"
        return 1
    fi
    if ! $GO build -o "$ROOT/dist/pqc-netgate" ./cmd/pqc-netgate ; then
        fail "gate 01: the command line binary could not be built"
        return 1
    fi
    for target in "windows/amd64" "linux/amd64" "linux/ppc64le" "linux/s390x" "darwin/amd64" "darwin/arm64"; do
        goos="${target%/*}"
        goarch="${target#*/}"
        if ! CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" $GO build -o /dev/null ./cmd/pqc-netgate ; then
            fail "gate 01: the build for $target failed"
            return 1
        fi
        pass "built for $target"
    done
    pass "gate 01"
}

gate_format() {
    start_gate 02 "format and vet"
    unformatted="$(gofmt -l cmd internal 2>/dev/null)"
    if [ -n "$unformatted" ]; then
        fail "gate 02: these files are not formatted: $unformatted"
        return 1
    fi
    if ! $GO vet ./... ; then
        fail "gate 02: go vet found something"
        return 1
    fi
    # The MCP server is behind a build tag, and it is the code that parses
    # untrusted input from a model. It is vetted with the tag on.
    if ! $GO vet -tags mcp ./... ; then
        fail "gate 02: go vet found something in the MCP server"
        return 1
    fi
    if [ "$UBSAN" = "1" ]; then
        # Go has no undefined behaviour to sanitise, because the language
        # defines it. What can be caught is the misuse of an unsafe pointer,
        # and the analyzer that finds it is run on its own so that its
        # findings are not lost among the others.
        if ! $GO vet -unsafeptr ./... ; then
            fail "gate 02: the unsafe pointer analyzer found something"
            return 1
        fi
    fi
    pass "gate 02"
}

gate_unit() {
    start_gate 03 "unit tests"
    mkdir -p "$ROOT/dist"
    if ! $GO test $TESTFLAGS -covermode=atomic -coverprofile="$ROOT/dist/coverage.out" ./... ; then
        fail "gate 03: the tests failed"
        return 1
    fi
    if ! coverage_report "$ROOT/dist/coverage.out"; then
        fail "gate 03: ${COV_READ_ERROR:-the coverage could not be read}"
        return 1
    fi
    check_coverage "gate 03"
}

gate_fault() {
    start_gate 04 "fault tests"
    if ! $GO test -tags=fault $TESTFLAGS ./internal/... ; then
        fail "gate 04: the fault suite failed"
        return 1
    fi
    pass "gate 04"
}

gate_fuzz() {
    start_gate 05 "fuzzing"
    if ! $GO test -run=XXX -fuzz=FuzzParseHandshake -fuzztime="${FUZZ_SECONDS}s" ./internal/tlsinspect ||
       ! $GO test -run=XXX -fuzz=FuzzInitials -fuzztime="${FUZZ_SECONDS}s" ./internal/quic ||
       ! $GO test -run=XXX -fuzz=FuzzTracker -fuzztime="${FUZZ_SECONDS}s" ./internal/protoinspect ; then
        fail "gate 05: the fuzz target failed"
        return 1
    fi
    # The parser sandbox only exists on Linux.
    if [ "$(uname -s)" = "Linux" ] &&
       ! $GO test -run=XXX -fuzz=FuzzResponseDecoder -fuzztime="${FUZZ_SECONDS}s" ./internal/sandbox ; then
        fail "gate 05: the sandbox fuzz target failed"
        return 1
    fi
    pass "gate 05"
}

gate_bench() {
    start_gate 06 "benchmarks"
    if ! $GO test -run=XXX -bench=. -benchmem -benchtime=200x ./internal/... ; then
        fail "gate 06: the benchmarks failed"
        return 1
    fi
    # Without the race detector, which allocates on its own account.
    if ! $GO test -count=1 -run TestTheParsersDoNotAllocate ./internal/tlsinspect ; then
        fail "gate 06: a parser on the hot path allocates"
        return 1
    fi
    pass "gate 06"
}

gate_policy() {
    start_gate 07 "policy fixtures"
    if ! $GO test -run 'TestPolicyFixtures|TestTheExamplePoliciesCompile|TestTheEDRExamplesNeverRefuseTheAgents|TestThePackagesCarryTheExamples' ./internal/policy ; then
        fail "gate 07: the policy fixtures or the example policies failed"
        return 1
    fi
    # The policy the packages install and the example policies are also
    # checked the way an operator would check them, with the command line.
    for example in packaging/policy.toml packaging/windows/policy.toml examples/*.toml ; do
        if ! $GO run ./cmd/pqc-netgate policy check --config "$example" >/dev/null ; then
            fail "gate 07: policy check rejects $example"
            return 1
        fi
    done
    pass "gate 07"
}

gate_e2e() {
    start_gate 08 "end to end"
    if ! $GO test -tags=e2e $TESTFLAGS ./tests/... ; then
        fail "gate 08: the end to end test failed"
        return 1
    fi
    pass "gate 08"
}

gate_demo() {
    start_gate 09 "demo sandbox"
    if [ "$PLATFORM" != "linux" ]; then
        skip "gate 09: the demo sandbox needs Linux"
        return 0
    fi
    if ! command -v docker >/dev/null 2>&1; then
        skip "gate 09: docker is not available"
        return 0
    fi
    bash "$ROOT/demo/run-demo.sh" --smoke
    status=$?
    if [ "$status" -eq 77 ]; then
        # The host has no netfilter queue, so there was nothing to intercept.
        # That is a fact about the host and not a pass and not a failure.
        skip "gate 09: the host has no netfilter queue, so the interception could not be exercised"
        return 0
    fi
    if [ "$status" -ne 0 ]; then
        fail "gate 09: the demo sandbox failed"
        return 1
    fi
    pass "gate 09"
}

# The MCP server is an optional component: it is built behind the "mcp" build
# tag and it ships with the product packages. When the tag was left out of
# the build there is nothing to test, and the gate says so instead of
# failing.
gate_mcp() {
    start_gate 10 "mcp server"
    if [ ! -d "$ROOT/internal/mcp" ]; then
        skip "gate 10: the MCP server is not part of this build"
        return 0
    fi
    mkdir -p "$ROOT/dist"
    if ! $GO build -tags mcp -o "$ROOT/dist/pqc-netgate" ./cmd/pqc-netgate ; then
        fail "gate 10: the MCP server did not build"
        return 1
    fi
    if ! $GO test -tags mcp $TESTFLAGS -covermode=atomic -coverprofile="$ROOT/dist/coverage-mcp.out" ./internal/mcp/... ; then
        fail "gate 10: the MCP server tests failed"
        return 1
    fi
    if ! coverage_report "$ROOT/dist/coverage-mcp.out"; then
        fail "gate 10: ${COV_READ_ERROR:-the coverage could not be read}"
        return 1
    fi
    check_coverage "gate 10" || return 1
    if ! $GO test -tags mcp $TESTFLAGS -run TestMCPSession ./tests/... ; then
        fail "gate 10: the MCP session smoke check failed"
        return 1
    fi
    tools="$("$ROOT/dist/pqc-netgate" mcp --list-tools 2>/dev/null | grep -c '^pqc_')"
    if [ -z "$tools" ] || [ "$tools" -eq 0 ]; then
        fail "gate 10: the MCP server listed no tools"
        return 1
    fi
    # The manifest is checked against the server by its digest, not by the
    # number of tools it lists.
    if [ -f "$ROOT/manifest.json" ]; then
        if ! (cd "$ROOT" && "$ROOT/dist/pqc-netgate" mcp --verify-manifest) ; then
            fail "gate 10: the committed manifest does not match the server"
            return 1
        fi
    fi
    pass "gate 10: the MCP server has $tools tools"
}

# The rule set is part of the product: the shipped rules compile, their hash
# matches the committed lock, and the operator's commands work.
gate_rules() {
    start_gate 11 "rule set"
    if [ ! -d "$ROOT/internal/rules" ]; then
        skip "gate 11: the rule set is not part of this build"
        return 0
    fi
    if ! $GO test -race ./internal/rules/... ; then
        fail "gate 11: the rule set tests failed"
        return 1
    fi
    mkdir -p "$ROOT/dist"
    if ! $GO build -o "$ROOT/dist/pqc-netgate" ./cmd/pqc-netgate ; then
        fail "gate 11: the command line did not build"
        return 1
    fi
    for file in "$ROOT"/rules/*.toml; do
        [ -e "$file" ] || continue
        if ! "$ROOT/dist/pqc-netgate" rules check --file "$file" >/dev/null ; then
            fail "gate 11: the shipped rule file $file does not compile"
            return 1
        fi
    done
    # The shipped rules hash to the fingerprint that is committed beside them.
    if [ -f "$ROOT/.rules.lock" ]; then
        locked="$(tr -d ' \t\r\n' < "$ROOT/.rules.lock")"
        computed="$("$ROOT/dist/pqc-netgate" rules hash --rules "$ROOT/rules" 2>/dev/null | tr -d ' \t\r\n')"
        if [ "$locked" != "$computed" ]; then
            fail "gate 11: the committed rule lock does not match the shipped rules"
            return 1
        fi
    fi
    rules="$("$ROOT/dist/pqc-netgate" rules list --rules "$ROOT/rules" 2>/dev/null | grep -c '^[0-9]')"
    pass "gate 11: the rule set holds $rules rules"
}

# The profiling gate. Go has no valgrind, so the closest things are the
# runtime's own profiles: where the time went, what is still held, and the
# order the goroutines ran in. The run also carries a hard memory limit, so
# memory that is never released shows up as a failure rather than as a
# number in a file.
gate_profile() {
    start_gate 12 "profile"
    rm -rf "$ROOT/dist/profiles"
    mkdir -p "$ROOT/dist/profiles"
    started="$(date +%s)"
    # The profiler writes one file per run, and it refuses to write one for
    # several packages at once, so each package that has a benchmark is run
    # on its own.
    for package in $(grep -rl 'func Benchmark' --include='*_test.go' "$ROOT/internal" 2>/dev/null | sed "s|^$ROOT/||" | sed 's|/[^/]*$||' | sort -u); do
        name="$(basename "$package")"
        if ! GOMEMLIMIT="$PROFILE_MEMORY_LIMIT" $GO test -run=XXX -bench=. -benchmem -benchtime=50x \
                -cpuprofile "$ROOT/dist/profiles/$name-cpu.out" \
                -memprofile "$ROOT/dist/profiles/$name-heap.out" \
                -trace "$ROOT/dist/profiles/$name-trace.out" \
                "./$package" >"$ROOT/dist/profiles/$name-bench.log" 2>&1 ; then
            fail "gate 12: the profiling run of $package failed"
            return 1
        fi
    done
    profiles="$(ls "$ROOT/dist/profiles"/*.out 2>/dev/null | wc -l)"
    if [ "$profiles" -lt 3 ]; then
        fail "gate 12: the profiling run wrote $profiles files, want a CPU, a heap and a trace"
        return 1
    fi
    elapsed=$(( $(date +%s) - started ))
    if [ "$elapsed" -gt "$PROFILE_BUDGET_SECONDS" ]; then
        fail "gate 12: the profiling run took ${elapsed}s, the budget is ${PROFILE_BUDGET_SECONDS}s"
        return 1
    fi
    pass "gate 12: the profiles are in dist/profiles, the run took ${elapsed}s"
}

# The fault sweep. The fault suite in gate 04 covers the packages; this one
# covers the whole tree with the same tags, so the command line and the end
# to end tests are held to the same standard.
gate_fault_sweep() {
    start_gate 13 "fault sweep"
    if ! $GO test -tags=fault $TESTFLAGS ./... ; then
        fail "gate 13: the fault sweep failed"
        return 1
    fi
    pass "gate 13"
}

# The zones that fail closed are the one place where the daemon is asked to
# refuse what it cannot judge, so they get a gate of their own. A pattern that
# matches fewer tests than it should, because a test was renamed or removed,
# fails the gate instead of passing it without running anything.
strict_tests() {
    local pkg="$1" pattern="$2" minimum="$3" found
    found="$($GO test -list "$pattern" "$pkg" 2>&1 | grep -c '^Test')"
    if [ "$found" -lt "$minimum" ]; then
        fail "gate 14: $pkg has $found of the $minimum tests of the strict zones"
        return 1
    fi
    if ! $GO test $TESTFLAGS -run "$pattern" "$pkg" ; then
        fail "gate 14: the strict zone tests of $pkg failed"
        return 1
    fi
}

gate_strict() {
    start_gate 14 "strict zones"
    strict_tests ./internal/policy 'FailClosed|FailsOpen|UnknownFailure|TheWindowsInstaller|TheLinuxPackages|RatchetZoneByAddress|BothKinds' 9 || return 1
    strict_tests ./internal/daemon 'AZoneRefuses|AZoneDoesNotRefuse|InAStrictZone|StrictZoneItCannotHonour|WarningGivesTheInterceptors|Pinned|Pins|Degradation|Unreadable|TheZonesThatFailClosedAreHeld' 15 || return 1
    strict_tests ./internal/interceptor/windows 'ThePlan|APlatformGuard|AHoldingDaemon|WithoutZones|StillRemoves|OnlyObserves|AFailureToInstall|WithoutAPlatformGuard|InAStrictZone|AStoppedDaemonLeaves|HasNoRoomToBeHeld|IsDroppedInAStrictZone|DropsHeldQUIC' 16 || return 1
    strict_tests ./cmd/pqc-netgate 'Release|PolicyReaders|SetReadGroup' 6 || return 1
    if [ "$PLATFORM" = "linux" ]; then
        strict_tests ./internal/interceptor/linux 'FailClosed|FailsClosed|StrictQueue|QueueItCameFrom|Leaving|WhatIsLeft|Pinned|OnlyInAStrictZone|HasNoRoomToBeHeld' 20 || return 1
        strict_tests ./internal/ratchet 'AddressesAndTheir' 1 || return 1
    fi
    # The command line refuses what the policy cannot honour and accepts what
    # it can, the way an operator would find out.
    if ! $GO run ./cmd/pqc-netgate policy check --config internal/policy/testdata/valid_strict_zone.toml >/dev/null ; then
        fail "gate 14: policy check rejects a strict zone that can be honoured"
        return 1
    fi
    if ! $GO run ./cmd/pqc-netgate policy check --config internal/policy/testdata/valid_strict_pinned_zone.toml >/dev/null ; then
        fail "gate 14: policy check rejects a ratchet zone that holds its pinned addresses"
        return 1
    fi
    if $GO run ./cmd/pqc-netgate policy check --config internal/policy/testdata/invalid_strict_zone_by_name.toml >/dev/null 2>&1 ; then
        fail "gate 14: policy check accepts a strict zone that matches by server name"
        return 1
    fi
    # The Windows filter tests are compiled with the Windows tag only, so on
    # every other platform they are at least built.
    if [ "$PLATFORM" != "other" ] &&
       ! GOOS=windows $GO test -c -o /dev/null ./internal/interceptor/windows ; then
        fail "gate 14: the Windows filter tests do not build"
        return 1
    fi
    pass "gate 14"
}

# The licence of every module a shipped program is built from has to travel
# with the program, so the generated text and the summary are held to the
# modules the Go tool reports for each platform.
gate_notices() {
    start_gate 15 "third party notices"
    if ! $GO run ./scripts/licenses -check ; then
        fail "gate 15: the third party licences or notices are out of date"
        return 1
    fi
    pass "gate 15"
}

for gate in "${GATES[@]}"; do
    case "$gate" in
        01) gate_build ;;
        02) gate_format ;;
        03) gate_unit ;;
        04) gate_fault ;;
        05) gate_fuzz ;;
        06) gate_bench ;;
        07) gate_policy ;;
        08) gate_e2e ;;
        09) gate_demo ;;
        10) gate_mcp ;;
        11) gate_rules ;;
        12) gate_profile ;;
        13) gate_fault_sweep ;;
        14) gate_strict ;;
        15) gate_notices ;;
        *)  fail "unknown gate $gate" ;;
    esac
done

say "summary"
for name in "${GATE_NAMES[@]}"; do
    printf '  gate %s\n' "$name"
done
if [ "$FAILED" -eq 0 ]; then
    printf '\nall gates passed\n'
    exit 0
fi
printf '\n%d gate(s) failed\n' "$FAILED" >&2
exit 1
