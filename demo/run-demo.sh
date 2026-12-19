#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
# The zero to running demo.
#
#   ./demo/run-demo.sh            build, start, exercise and report
#   ./demo/run-demo.sh --teardown stop and remove the containers
#   ./demo/run-demo.sh --smoke    build, start, exercise, prove and stop again
#
# The exit codes:
#   0   the demonstration ran and proved what it claims
#   1   the demonstration failed
#   77  the host has no netfilter queue, so there was nothing to intercept.
#       That is a fact about the host and not a failure of the product, and
#       the build gate skips on it rather than passing or failing.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE="docker compose -f $ROOT/demo/compose.yaml"
ACTION="run"
SMOKE=0
CANNOT_EXERCISE=77
FAILOPEN=pqc-netgate-demo-failopen
MODE_BOX=pqc-netgate-demo-mode
CLASSICAL_PEER=pqc-netgate-demo-classical
PROTO_PEER=pqc-netgate-demo-protocols
STRICT_BOX=pqc-netgate-demo-strict
OPEN_PEER=pqc-netgate-demo-open

for arg in "$@"; do
    case "$arg" in
        --teardown) ACTION="teardown" ;;
        --smoke)    ACTION="smoke" ;;
        *) printf 'unknown option %s\n' "$arg" >&2; exit 1 ;;
    esac
done

say() { printf '\n== %s\n' "$*"; }

teardown() {
    say "tearing the demo down"
    docker rm -f "$FAILOPEN" "$MODE_BOX" "$CLASSICAL_PEER" "$PROTO_PEER" "$STRICT_BOX" "$OPEN_PEER" >/dev/null 2>&1
    $COMPOSE down --volumes --remove-orphans
}

if [ "$ACTION" = "teardown" ]; then
    teardown
    exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
    printf 'docker is needed to run the demo\n' >&2
    exit 1
fi

say "building the sandbox"
$COMPOSE build || exit 1

say "starting the sandbox"
$COMPOSE up -d || exit 1

say "waiting for the daemon to be healthy"
for _ in $(seq 1 40); do
    if $COMPOSE exec -T netgate /usr/local/bin/pqc-netgate doctor 2>/dev/null | grep -qE "^daemon: +running$"; then
        break
    fi
    sleep 1
done

say "the firewall rules the daemon installed"
$COMPOSE exec -T netgate nft list table inet pqc_netgate 2>&1 | sed 's/^/  /'

say "the health of the host"
health="$($COMPOSE exec -T netgate /usr/local/bin/pqc-netgate doctor 2>&1)"
printf '%s\n' "$health" | sed 's/^/  /'

if printf '%s' "$health" | grep -q "netfilter queue: not loaded"; then
    say "the host has no netfilter queue, so there is nothing to intercept"
    printf 'the netfilter queue module is not loaded, so the daemon cannot see any handshake\n' >&2
    teardown
    exit $CANNOT_EXERCISE
fi

say "a hybrid post-quantum handshake to the demo peer"
hybrid="$($COMPOSE exec -T netgate /usr/local/bin/tlsdemo client tls:8443 2>&1)"
hybrid_status=$?
printf '%s\n' "$hybrid" | sed 's/^/  /'

say "a classical handshake to the demo peer"
classical="$($COMPOSE exec -T netgate /usr/local/bin/tlsdemo client tls:8443 classical 2>&1)"
classical_status=$?
printf '%s\n' "$classical" | sed 's/^/  /'

say "the summary of what the daemon saw"
summary="$($COMPOSE exec -T netgate /usr/local/bin/pqc-netgate report --since 1h --format summary --control-socket /run/pqc-netgate/control.sock 2>&1)"
printf '%s\n' "$summary" | sed 's/^/  /'

say "what the daemon saw"
report="$($COMPOSE exec -T netgate /usr/local/bin/pqc-netgate report --since 1h --group-by sni --control-socket /run/pqc-netgate/control.sock 2>&1)"
printf '%s\n' "$report" | sed 's/^/  /'

say "the endpoints that are pinned"
pins="$($COMPOSE exec -T netgate /usr/local/bin/pqc-netgate ratchet list --control-socket /run/pqc-netgate/control.sock 2>&1)"
printf '%s\n' "$pins" | sed 's/^/  /'

say "the cryptographic bill of materials"
bill="$($COMPOSE exec -T netgate /usr/local/bin/pqc-netgate cbom export --control-socket /run/pqc-netgate/control.sock 2>&1)"
printf '%s\n' "$bill" | head -40 | sed 's/^/  /'
$COMPOSE exec -T netgate /usr/local/bin/pqc-netgate cbom export --out /var/lib/pqc-netgate/cbom.json --control-socket /run/pqc-netgate/control.sock >/dev/null 2>&1 || true

say "the event log"
events="$($COMPOSE exec -T netgate sh -c 'tail -n 5 /var/lib/pqc-netgate/events.jsonl' 2>&1)"
printf '%s\n' "$events" | sed 's/^/  /'

rule_events="$($COMPOSE exec -T netgate cat /var/lib/pqc-netgate/events.jsonl 2>&1)"

# The same again over QUIC, which is UDP and takes a different path through
# the kernel and the daemon.
say "a hybrid post-quantum QUIC handshake to the demo peer"
docker exec -d pqc-netgate-demo-tls quicdemo server
sleep 2
quic_hybrid="$($COMPOSE exec -T netgate /usr/local/bin/quicdemo client tls:8443 2>&1)"
quic_hybrid_status=$?
printf '%s\n' "$quic_hybrid" | sed 's/^/  /'
sleep 1

say "a classical QUIC handshake to the demo peer"
quic_classical="$($COMPOSE exec -T netgate /usr/local/bin/quicdemo client tls:8443 classical 2>&1)"
quic_classical_status=$?
printf '%s\n' "$quic_classical" | sed 's/^/  /'
sleep 1
quic_report="$($COMPOSE exec -T netgate /usr/local/bin/pqc-netgate report --since 1h --group-by transport --control-socket /run/pqc-netgate/control.sock 2>&1)"
printf '%s\n' "$quic_report" | sed 's/^/  /'

# The daemon is the first process of the netgate container, so freezing or
# killing it there would take the container's network with it. This part runs a second
# daemon in a container of its own, on the same network as the peer.
say "what happens when the daemon hangs, and when it is killed"
in_failopen() { docker exec "$FAILOPEN" "$@"; }
failopen_ready=0
failopen_before=""
failopen_after=""
failopen_after_status=1
failopen_rules=""
hang_frozen=""
hang_frozen_status=1
hang_resumed=""
quic_before_status=0
quic_frozen_status=1
quic_resumed_status=0
quic_after_status=1
restart_ready=0
doctor_frozen=""
doctor_killed=""
restart_tcp=""
restart_quic_status=0
start_failopen_daemon() {
    docker exec -d "$FAILOPEN" sh -c 'echo $$ > /tmp/daemon.pid; exec pqc-netgate daemon run \
        --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate \
        --control-socket /run/pqc-netgate/control.sock'
    for _ in $(seq 1 30); do
        if in_failopen nft list table inet pqc_netgate >/dev/null 2>&1 &&
           in_failopen pqc-netgate doctor 2>/dev/null | grep -qE "^daemon: +running$"; then
            return 0
        fi
        sleep 1
    done
    return 1
}
quic_classical_in_failopen() {
    in_failopen quicdemo client tls:8443 classical >/dev/null 2>&1
}
docker rm -f "$FAILOPEN" >/dev/null 2>&1
network="$(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}' pqc-netgate-demo-tls)"
if docker run -d --name "$FAILOPEN" --network "$network" --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    -v "$ROOT/demo/policy.demo.toml:/etc/pqc-netgate/policy.toml:ro" \
    --entrypoint sleep pqc-netgate-demo:latest 600 >/dev/null; then
    start_failopen_daemon && failopen_ready=1
fi
if [ "$failopen_ready" = 1 ]; then
    in_failopen tlsdemo client tls:8443 2>&1 | sed 's/^/  pin:           /'
    in_failopen quicdemo client tls:8443 2>&1 | sed 's/^/  pin:           /'
    sleep 1
    quic_classical_in_failopen; quic_before_status=$?
    failopen_before="$(in_failopen tlsdemo client tls:8443 classical 2>&1)"
    printf '  daemon alive:  %s\n' "$failopen_before"
    in_failopen sh -c 'kill -STOP $(cat /tmp/daemon.pid)' || failopen_ready=0
    sleep 6
    hang_frozen="$(in_failopen tlsdemo client tls:8443 classical 2>&1)"
    hang_frozen_status=$?
    printf '  daemon frozen: %s\n' "$hang_frozen"
    quic_classical_in_failopen; quic_frozen_status=$?
    printf '  daemon frozen: classical QUIC client exit %s\n' "$quic_frozen_status"
    doctor_frozen="$(in_failopen pqc-netgate doctor 2>&1 | grep '^daemon:')"
    in_failopen sh -c 'kill -CONT $(cat /tmp/daemon.pid)' || failopen_ready=0
    sleep 4
    hang_resumed="$(in_failopen tlsdemo client tls:8443 classical 2>&1)"
    printf '  daemon back:   %s\n' "$hang_resumed"
    quic_classical_in_failopen; quic_resumed_status=$?
    printf '  daemon back:   classical QUIC client exit %s\n' "$quic_resumed_status"
    in_failopen sh -c 'pid=$(cat /tmp/daemon.pid); kill -9 "$pid"
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            grep -q "^State:.*[^Z] (" "/proc/$pid/status" 2>/dev/null || exit 0
            sleep 1
        done
        exit 1' || failopen_ready=0
    # The rules that point at the queue are still installed: a killed daemon
    # has no chance to remove them.
    doctor_killed="$(in_failopen pqc-netgate doctor 2>&1 | grep '^daemon:')"
    failopen_rules="$(in_failopen nft list table inet pqc_netgate 2>&1)"
    failopen_after="$(in_failopen tlsdemo client tls:8443 classical 2>&1)"
    failopen_after_status=$?
    printf '  daemon killed: %s\n' "$failopen_after"
    quic_classical_in_failopen; quic_after_status=$?
    printf '  daemon killed: classical QUIC client exit %s\n' "$quic_after_status"
    # Nothing is pinned again here: what the new daemon refuses, it refuses
    # because of what the killed one had learned.
    if start_failopen_daemon; then
        restart_ready=1
        restart_tcp="$(in_failopen tlsdemo client tls:8443 classical 2>&1)"
        printf '  restarted:     %s\n' "$restart_tcp"
        quic_classical_in_failopen; restart_quic_status=$?
        printf '  restarted:     classical QUIC client exit %s\n' "$restart_quic_status"
    fi
fi
docker rm -f "$FAILOPEN" >/dev/null 2>&1

# A zone can choose to fail closed. The zone below holds the demo peer, and a
# second peer that is outside it shows that only the zone is affected. A killed
# daemon leaves its rules in place, so the zone's connections stop, and so does
# a daemon that is stopped in the ordinary way: the zone stays closed until a
# daemon runs again or the release command opens it.
say "a zone that fails closed"
in_strict() { docker exec "$STRICT_BOX" "$@"; }
strict_ready=0
strict_alive_hybrid=1
strict_alive_classical=""
strict_hung_zone=0
strict_hung_other=1
strict_resumed_zone=1
strict_killed_zone=0
strict_killed_other=1
strict_killed_quic=0
strict_restart_hybrid=1
strict_stopped_zone=0
strict_stopped_other=1
strict_stopped_rules=""
strict_released_zone=1
strict_released_table=1
pinned_ready=0
pinned_first=1
pinned_killed_pinned=0
pinned_killed_other=1
pinned_set=""
pinned_restart_pinned=1
pinned_stopped_pinned=0
pinned_stopped_other=1
pinned_released_pinned=1
start_strict_daemon() {
    docker exec -d "$STRICT_BOX" sh -c 'echo $$ > /tmp/daemon.pid; exec pqc-netgate daemon run \
        --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate \
        --control-socket /run/pqc-netgate/control.sock'
    for _ in $(seq 1 30); do
        if in_strict nft list table inet pqc_netgate >/dev/null 2>&1 &&
           in_strict pqc-netgate doctor 2>/dev/null | grep -qE "^daemon: +running$"; then
            return 0
        fi
        sleep 1
    done
    return 1
}
stop_strict_daemon() {
    in_strict sh -c 'pid=$(cat /tmp/daemon.pid); kill -'"$1"' "$pid"
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            grep -q "^State:.*[^Z] (" "/proc/$pid/status" 2>/dev/null || exit 0
            sleep 1
        done
        exit 1'
}
strict_dir="$(mktemp -d)"
peer_address="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' pqc-netgate-demo-tls 2>/dev/null)"
if [ -n "$strict_dir" ] && [ -n "$peer_address" ]; then
    cat > "$strict_dir/policy.toml" <<POLICY
mode = "audit"

[[zones]]
name = "strict-peer"
action = "enforce"
cidrs = ["$peer_address/32"]
on_failure = "block"
POLICY
    chmod 644 "$strict_dir/policy.toml"
    docker rm -f "$STRICT_BOX" "$OPEN_PEER" >/dev/null 2>&1
    docker run -d --name "$OPEN_PEER" --network "$network" \
        --entrypoint tlsdemo pqc-netgate-demo:latest server >/dev/null
    if docker run -d --name "$STRICT_BOX" --network "$network" --cap-add NET_ADMIN --cap-add SYS_PTRACE \
        -v "$strict_dir/policy.toml:/etc/pqc-netgate/policy.toml:ro" \
        --entrypoint sleep pqc-netgate-demo:latest 600 >/dev/null; then
        in_strict pqc-netgate policy check --config /etc/pqc-netgate/policy.toml 2>&1 | sed 's/^/  policy check:  /'
        start_strict_daemon && strict_ready=1
    fi
fi
if [ "$strict_ready" = 1 ]; then
    strict_run() { in_strict timeout 15 "$@" 2>&1; }
    out="$(strict_run tlsdemo client tls:8443)"; strict_alive_hybrid=$?
    printf '  daemon alive:   hybrid to the zone: %s\n' "$out"
    strict_alive_classical="$(strict_run tlsdemo client tls:8443 classical)"
    printf '  daemon alive:   classical to the zone: %s\n' "$strict_alive_classical"
    # A daemon that hangs holds the zone's packets in the kernel's queue, and the
    # connections do not complete. The rest of the host's traffic is let go once
    # the daemon has stopped answering, so the other peer still connects.
    in_strict sh -c 'kill -STOP $(cat /tmp/daemon.pid)' || strict_ready=0
    sleep 6
    out="$(strict_run tlsdemo client tls:8443)"; strict_hung_zone=$?
    printf '  daemon frozen:  hybrid to the zone, exit %s\n' "$strict_hung_zone"
    out="$(strict_run tlsdemo client "$OPEN_PEER:8443")"; strict_hung_other=$?
    printf '  daemon frozen:  to a peer outside the zone: %s\n' "$out"
    in_strict sh -c 'kill -CONT $(cat /tmp/daemon.pid)' || strict_ready=0
    sleep 4
    out="$(strict_run tlsdemo client tls:8443)"; strict_resumed_zone=$?
    printf '  daemon back:    hybrid to the zone, exit %s\n' "$strict_resumed_zone"
    stop_strict_daemon KILL || strict_ready=0
    out="$(strict_run tlsdemo client tls:8443)"; strict_killed_zone=$?
    printf '  daemon killed:  hybrid to the zone, exit %s\n' "$strict_killed_zone"
    out="$(strict_run quicdemo client tls:8443)"; strict_killed_quic=$?
    printf '  daemon killed:  QUIC to the zone, exit %s\n' "$strict_killed_quic"
    out="$(strict_run tlsdemo client "$OPEN_PEER:8443")"; strict_killed_other=$?
    printf '  daemon killed:  to a peer outside the zone: %s\n' "$out"
    if start_strict_daemon; then
        out="$(strict_run tlsdemo client tls:8443)"; strict_restart_hybrid=$?
        printf '  restarted:      hybrid to the zone, exit %s\n' "$strict_restart_hybrid"
        stop_strict_daemon TERM || strict_ready=0
        out="$(strict_run tlsdemo client tls:8443)"; strict_stopped_zone=$?
        printf '  daemon stopped: hybrid to the zone, exit %s\n' "$strict_stopped_zone"
        out="$(strict_run tlsdemo client "$OPEN_PEER:8443")"; strict_stopped_other=$?
        printf '  daemon stopped: to a peer outside the zone: %s\n' "$out"
        # What a stop leaves is the rules of the zone and nothing else.
        strict_stopped_rules="$(in_strict nft list table inet pqc_netgate 2>&1)"
        in_strict pqc-netgate release 2>&1 | sed 's/^/  release:        /'
        out="$(strict_run tlsdemo client tls:8443)"; strict_released_zone=$?
        printf '  released:       hybrid to the zone, exit %s\n' "$strict_released_zone"
        in_strict nft list table inet pqc_netgate >/dev/null 2>&1; strict_released_table=$?
    else
        strict_ready=0
    fi
fi

# A zone in ratchet mode can fail closed for the addresses that have a pin. The
# zone below names two peers. One is pinned by a hybrid handshake while the
# daemon runs, and the other is never connected to, so it has no pin. Once the
# daemon is gone the pinned one stops and the other still connects.
say "a ratchet zone that holds its pinned addresses"
if [ "$strict_ready" = 1 ]; then
    open_address="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$OPEN_PEER" 2>/dev/null)"
    if [ -n "$open_address" ]; then
        cat > "$strict_dir/policy.toml" <<POLICY
mode = "ratchet"

[[zones]]
name = "pinned-peers"
action = "ratchet"
cidrs = ["$peer_address/32", "$open_address/32"]
on_failure = "block"
POLICY
        chmod 644 "$strict_dir/policy.toml"
        in_strict pqc-netgate policy check --config /etc/pqc-netgate/policy.toml 2>&1 | sed 's/^/  policy check:  /'
        start_strict_daemon && pinned_ready=1
    fi
fi
if [ "$pinned_ready" = 1 ]; then
    out="$(strict_run tlsdemo client tls:8443)"; pinned_first=$?
    printf '  daemon alive:   hybrid to the first peer, which pins it: exit %s\n' "$pinned_first"
    # The daemon hands a new pin to the firewall within a second.
    sleep 3
    stop_strict_daemon KILL || pinned_ready=0
    pinned_set="$(in_strict nft list set inet pqc_netgate pinned4 2>&1)"
    out="$(strict_run tlsdemo client tls:8443)"; pinned_killed_pinned=$?
    printf '  daemon killed:  the pinned peer, exit %s\n' "$pinned_killed_pinned"
    out="$(strict_run tlsdemo client "$OPEN_PEER:8443")"; pinned_killed_other=$?
    printf '  daemon killed:  the peer with no pin: %s\n' "$out"
    if start_strict_daemon; then
        # The other peer is left alone, because a hybrid connection to it
        # while the daemon runs would pin it.
        out="$(strict_run tlsdemo client tls:8443)"; pinned_restart_pinned=$?
        printf '  restarted:      the pinned peer, exit %s\n' "$pinned_restart_pinned"
        stop_strict_daemon TERM || pinned_ready=0
        out="$(strict_run tlsdemo client tls:8443)"; pinned_stopped_pinned=$?
        out="$(strict_run tlsdemo client "$OPEN_PEER:8443")"; pinned_stopped_other=$?
        printf '  daemon stopped: the pinned peer exit %s, the other exit %s\n' "$pinned_stopped_pinned" "$pinned_stopped_other"
        in_strict pqc-netgate release >/dev/null 2>&1
        out="$(strict_run tlsdemo client tls:8443)"; pinned_released_pinned=$?
        printf '  released:       the pinned peer, exit %s\n' "$pinned_released_pinned"
    else
        pinned_ready=0
    fi
fi
docker rm -f "$STRICT_BOX" "$OPEN_PEER" >/dev/null 2>&1
[ -n "$strict_dir" ] && rm -rf "$strict_dir"

# Ratchet is what the runs above exercised. The other two modes each get a
# daemon of their own, with nothing pinned, and a second peer that can only do
# a classical key exchange.
say "audit mode and enforce mode"
in_mode() { docker exec "$MODE_BOX" "$@"; }
# The capabilities the sandbox container is started with. A section that
# needs a different set changes this before it starts a daemon.
mode_caps=(--cap-add NET_ADMIN --cap-add SYS_PTRACE)
start_mode_daemon() {
    docker rm -f "$MODE_BOX" >/dev/null 2>&1
    docker run -d --name "$MODE_BOX" --network "$network" "${mode_caps[@]}" \
        -v "$ROOT/demo/policy.$1.toml:/etc/pqc-netgate/policy.toml:ro" \
        --entrypoint sleep pqc-netgate-demo:latest 600 >/dev/null || return 1
    docker exec -d "$MODE_BOX" pqc-netgate daemon run ${2:-} \
        --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate \
        --control-socket /run/pqc-netgate/control.sock
    for _ in $(seq 1 30); do
        if in_mode nft list table inet pqc_netgate >/dev/null 2>&1 &&
           in_mode pqc-netgate doctor 2>/dev/null | grep -qE "^daemon: +running$"; then
            return 0
        fi
        sleep 1
    done
    return 1
}
# try <label> <command...> runs one client and leaves its output in $out and
# its exit code in $rc.
try() {
    local label="$1"; shift
    out="$(in_mode "$@" 2>&1)"
    rc=$?
    printf '  %-34s %s\n' "$label" "$out"
}
mode_failures=()
mode_passes=()
check() {
    local ok="$1" text="$2"
    if [ "$ok" = 0 ]; then mode_passes+=("$text"); else mode_failures+=("$text"); fi
}
was_reset() { [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q 'connection reset by peer'; }

docker rm -f "$CLASSICAL_PEER" >/dev/null 2>&1
docker run -d --name "$CLASSICAL_PEER" --network "$network" \
    --entrypoint tlsdemo pqc-netgate-demo:latest server classical >/dev/null
old_peer="$CLASSICAL_PEER:8443"

if start_mode_daemon audit; then
    try "audit, hybrid" tlsdemo client tls:8443
    check "$rc" "audit allows a hybrid handshake"
    sleep 1
    try "audit, classical to a pinned peer" tlsdemo client tls:8443 classical
    check "$rc" "audit allows a downgrade of a pinned server"
    try "audit, classical over QUIC" quicdemo client tls:8443 classical
    check "$rc" "audit allows a downgrade over QUIC"
    try "audit, classical-only server" tlsdemo client "$old_peer"
    check "$rc" "audit allows a server that answers classically"
    sleep 2
    stats="$(in_mode pqc-netgate stats --control-socket /run/pqc-netgate/control.sock 2>&1)"
    printf '%s\n' "$stats" | grep -qE '^flows_seen +[4-9]'
    check "$?" "audit saw all four connections"
    printf '%s\n' "$stats" | grep -qE '^flows_blocked +0$'
    check "$?" "audit blocked nothing"
    in_mode cat /var/lib/pqc-netgate/events.jsonl | grep -q '"rules":\[100160\]'
    check "$?" "audit still flagged the downgrade in the event log"
else
    check 1 "a daemon starts in audit mode"
fi

if start_mode_daemon enforce; then
    try "enforce, classical client" tlsdemo client tls:8443 classical
    was_reset
    check "$?" "enforce refuses a classical client, with nothing pinned"
    try "enforce, classical over QUIC" quicdemo client tls:8443 classical
    # The refusal is written to the event log a moment after the client gives
    # up, so the report is read until it shows it, for a few seconds at most.
    quic_refused=1
    if [ "$rc" -ne 0 ]; then
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            if in_mode pqc-netgate report --since 1h --group-by transport --control-socket /run/pqc-netgate/control.sock |
                grep -qE '^quic[[:space:]]+[0-9]+[[:space:]]+[1-9]'; then
                quic_refused=0
                break
            fi
            sleep 1
        done
    fi
    check "$quic_refused" "enforce refuses a classical client over QUIC"
    try "enforce, classical-only server" tlsdemo client "$old_peer"
    was_reset
    check "$?" "enforce refuses a server that answers a hybrid client classically"
    try "enforce, hybrid" tlsdemo client tls:8443
    check "$rc" "enforce allows a hybrid handshake"
    try "enforce, hybrid over QUIC" quicdemo client tls:8443
    check "$rc" "enforce allows a hybrid handshake over QUIC"
else
    check 1 "a daemon starts in enforce mode"
fi

# The path a new user takes: watch in audit mode, restart, look at what was
# recorded, ask what enforcing would break, then enforce and see that it
# breaks exactly that.
say "from watching to enforcing"
sock="--control-socket /run/pqc-netgate/control.sock"
start_path_daemon() {
    docker exec -d "$MODE_BOX" sh -c 'echo $$ > /tmp/daemon.pid; exec pqc-netgate daemon run \
        --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate \
        --control-socket /run/pqc-netgate/control.sock'
    for _ in $(seq 1 30); do
        if in_mode nft list table inet pqc_netgate >/dev/null 2>&1 &&
           in_mode pqc-netgate doctor 2>/dev/null | grep -qE "^daemon: +running$"; then
            return 0
        fi
        sleep 1
    done
    return 1
}
docker rm -f "$MODE_BOX" >/dev/null 2>&1
if docker run -d --name "$MODE_BOX" --network "$network" --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    -v "$ROOT/demo/policy.audit.toml:/etc/pqc-netgate/policy.toml:ro" \
    --entrypoint sleep pqc-netgate-demo:latest 600 >/dev/null && start_path_daemon; then
    try "watching, hybrid" tlsdemo client tls:8443
    try "watching, classical client" tlsdemo client tls:8443 classical
    try "watching, classical-only server" tlsdemo client "$old_peer"
    sleep 3
    in_mode sh -c 'pid=$(cat /tmp/daemon.pid); kill "$pid"
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            grep -q "^State:.*[^Z] (" "/proc/$pid/status" 2>/dev/null || exit 0
            sleep 1
        done
        exit 1'
    check "$?" "the daemon stops when asked to"
    start_path_daemon
    check "$?" "the daemon starts again"
    out="$(in_mode pqc-netgate report --since 1h --format summary $sock 2>&1)"
    printf '%s\n' "$out" | sed 's/^/  /'
    # Only the client's own connections are counted: a peer of an earlier
    # section can still be retransmitting to this container's address.
    printf '%s\n' "$out" | grep -qE '^/usr/local/bin/tlsdemo +2 +3$'
    check "$?" "the report still has the three connections from before the restart"
    if ! printf '%s\n' "$out" | grep -qE '^flows seen: +3$'; then
        in_mode pqc-netgate events --since 1h --json $sock 2>&1 | sed 's/^/  also recorded: /'
    fi
    out="$(in_mode pqc-netgate events --since 1h --host "$CLASSICAL_PEER" $sock 2>&1)"
    printf '%s\n' "$out" | grep -q "$CLASSICAL_PEER"
    check "$?" "events finds a connection recorded before the restart"
    out="$(in_mode pqc-netgate simulate --mode enforce --since 1h $sock 2>&1)"
    printf '%s\n' "$out" | sed 's/^/  /'
    printf '%s\n' "$out" | grep -q '^2 would have been refused' &&
        printf '%s\n' "$out" | grep -qE '^ +1 +demo\.internal +PQC_NOT_OFFERED' &&
        printf '%s\n' "$out" | grep -qE "^ +1 +$CLASSICAL_PEER +PQC_NOT_NEGOTIATED"
    check "$?" "simulate predicts the two connections enforcing would refuse, and why"
    in_mode pqc-netgate mode set enforce $sock >/dev/null 2>&1
    try "enforcing, hybrid" tlsdemo client tls:8443
    check "$rc" "after switching to enforce, the hybrid connection still works"
    try "enforcing, classical client" tlsdemo client tls:8443 classical
    was_reset
    check "$?" "after switching to enforce, the classical client is refused as predicted"
    try "enforcing, classical-only server" tlsdemo client "$old_peer"
    was_reset
    check "$?" "after switching to enforce, the classical-only server is refused as predicted"
    sleep 2
    out="$(in_mode pqc-netgate why "$CLASSICAL_PEER" $sock 2>&1)"
    printf '%s\n' "$out" | sed 's/^/  /'
    printf '%s\n' "$out" | grep -q 'REFUSED' && printf '%s\n' "$out" | grep -q 'PQC_NOT_NEGOTIATED'
    check "$?" "why explains the refusal"
else
    check 1 "a daemon starts for the path from watching to enforcing"
fi
docker rm -f "$MODE_BOX" "$CLASSICAL_PEER" >/dev/null 2>&1

# Monitor mode reads a copy of the traffic. There must be no firewall rules
# at all while it is on, and switching to and from it must not need a restart.
say "monitor mode"
docker rm -f "$MODE_BOX" "$CLASSICAL_PEER" >/dev/null 2>&1
docker run -d --name "$CLASSICAL_PEER" --network "$network" \
    --entrypoint tlsdemo pqc-netgate-demo:latest server classical >/dev/null
if start_mode_daemon enforce; then
    in_mode pqc-netgate mode set monitor $sock >/dev/null 2>&1
    check "$?" "monitor: a running daemon switches to monitor mode"
    ! in_mode nft list table inet pqc_netgate >/dev/null 2>&1
    check "$?" "monitor: the daemon's firewall rules are gone"
    try "monitor, classical client" tlsdemo client tls:8443 classical
    check "$rc" "monitor: a connection that enforce would refuse is let through"
    try "monitor, classical-only server" tlsdemo client "$old_peer"
    check "$rc" "monitor: a server that answers classically is let through"
    sleep 2
    out="$(in_mode pqc-netgate events --since 1h $sock 2>&1)"
    printf '%s\n' "$out" | grep -q CLIENT_CLASSICAL_ONLY &&
        printf '%s\n' "$out" | grep -q PQC_OFFERED_SERVER_CLASSICAL
    check "$?" "monitor: both connections were seen and classified"
    in_mode pqc-netgate mode set enforce $sock >/dev/null 2>&1
    in_mode nft list table inet pqc_netgate >/dev/null 2>&1
    check "$?" "monitor: switching back to enforce installs the rules again"
    sleep 2
    try "enforce again, classical client" tlsdemo client tls:8443 classical
    was_reset
    check "$?" "monitor: and the daemon refuses again, without a restart"
else
    check 1 "a daemon starts for the monitor mode checks"
fi
docker rm -f "$MODE_BOX" "$CLASSICAL_PEER" >/dev/null 2>&1

# The experimental parser sandbox: the same verdicts, with the parsing done by
# a child process that is not root.
say "the parser sandbox"
docker rm -f "$MODE_BOX" >/dev/null 2>&1
if docker run -d --name "$MODE_BOX" --network "$network" --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    -v "$ROOT/demo/policy.enforce.toml:/etc/pqc-netgate/policy.toml:ro" \
    --entrypoint sleep pqc-netgate-demo:latest 600 >/dev/null; then
    docker exec -d "$MODE_BOX" pqc-netgate daemon run --experimental-parser-sandbox \
        --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate \
        --control-socket /run/pqc-netgate/control.sock
    for _ in $(seq 1 30); do
        in_mode nft list table inet pqc_netgate >/dev/null 2>&1 && break
        sleep 1
    done
    out="$(in_mode sh -c 'for p in /proc/[0-9]*; do
        tr "\0" " " < $p/cmdline 2>/dev/null | grep -q "^[^ ]*pqc-netgate parser-worker" &&
            grep -E "^(Uid|Seccomp|CapEff):" $p/status
    done' 2>/dev/null)"
    printf '%s\n' "$out" | grep -qE '^Uid:[[:space:]]+65534' && printf '%s\n' "$out" | grep -qE '^Seccomp:[[:space:]]+2'
    check "$?" "sandbox: the parser runs as nobody, under a seccomp filter"
    printf '%s\n' "$out" | grep -qE '^CapEff:[[:space:]]+0+$'
    check "$?" "sandbox: the parser holds no capabilities"
    try "sandbox, hybrid" tlsdemo client tls:8443
    check "$rc" "sandbox: a hybrid handshake is allowed"
    try "sandbox, classical client" tlsdemo client tls:8443 classical
    was_reset
    check "$?" "sandbox: a classical client is still refused"
else
    check 1 "a daemon starts with the parser sandbox"
fi
docker rm -f "$MODE_BOX" >/dev/null 2>&1

# Logging options and alerts. The daemon is root, and the process that talks
# to the webhook must not be.
say "logging options and alerts"
if start_mode_daemon alerts; then
    docker exec -d "$MODE_BOX" protodemo webhook
    sleep 1
    out="$(in_mode sh -c 'for p in /proc/[0-9]*; do
        tr "\0" " " < $p/cmdline 2>/dev/null | grep -q "^[^ ]*pqc-netgate webhook-sender" &&
            grep -E "^Uid:" $p/status
    done' 2>/dev/null)"
    printf '%s\n' "$out" | grep -qE '^Uid:[[:space:]]+65534'
    check "$?" "alerts: the webhook sender runs as nobody"
    try "alerts, hybrid" tlsdemo client tls:8443
    try "alerts, classical client" tlsdemo client tls:8443 classical
    sleep 3
    in_mode grep -q '"alert":"refused"' /tmp/alerts 2>/dev/null
    check "$?" "alerts: a refused connection is delivered to the webhook"
    out="$(in_mode cat /var/lib/pqc-netgate/events.jsonl 2>&1)"
    printf '%s\n' "$out" | grep -q '"verdict":"drop"' && ! printf '%s\n' "$out" | grep -qE '"verdict":"(mark|accept)"'
    check "$?" "logging: with events = blocked, only the refusal is in the log"
    printf '%s\n' "$out" | grep -q '"sni":"h:' && ! printf '%s\n' "$out" | grep -q 'demo.internal'
    check "$?" "logging: with hostnames = hashed, the server name is not in the log"
else
    check 1 "a daemon starts with alerts configured"
fi
docker rm -f "$MODE_BOX" >/dev/null 2>&1

# The read-only socket, used by the dashboard. A member of the granted group
# can look and cannot touch, and a user outside it cannot even look.
say "read-only access"
if start_mode_daemon reader; then
    in_mode sh -c 'useradd -M -g users reader; useradd -M outsider' >/dev/null 2>&1
    try "reader, classical client" tlsdemo client tls:8443 classical
    sleep 2
    as() { local who="$1"; shift; docker exec -u "$who" "$MODE_BOX" "$@"; }
    out="$(as reader pqc-netgate events --since 1h --blocked --control-socket /run/pqc-netgate/read.sock 2>&1)"
    printf '%s\n' "$out" | grep -q PQC_NOT_OFFERED
    check "$?" "read-only: a member of the granted group can see the refusal"
    out="$(as reader pqc-netgate mode set audit --control-socket /run/pqc-netgate/read.sock 2>&1)"
    printf '%s\n' "$out" | grep -q 'read-only'
    check "$?" "read-only: the same user cannot change the mode through it"
    ! as reader pqc-netgate mode set audit --control-socket /run/pqc-netgate/control.sock >/dev/null 2>&1
    check "$?" "read-only: nor through the control socket beside it"
    ! as outsider pqc-netgate events --since 1h --control-socket /run/pqc-netgate/read.sock >/dev/null 2>&1
    check "$?" "read-only: a user outside the group cannot read anything"
    docker exec -d -u reader "$MODE_BOX" sh -c 'exec pqc-netgate dashboard --no-open > /tmp/dashboard.out'
    sleep 3
    url="$(in_mode head -n 1 /tmp/dashboard.out 2>/dev/null)"
    token="${url##*#}"; base="${url%%#*}"
    out="$(in_mode curl -s -H "Authorization: Bearer $token" "${base}api/events?since=1h&blocked=true" 2>&1)"
    printf '%s\n' "$out" | grep -q PQC_NOT_OFFERED
    check "$?" "dashboard: it runs as that user and serves what the daemon saw"
    out="$(in_mode curl -s -o /dev/null -w '%{http_code}' "${base}api/events" 2>&1)"
    [ "$out" = 401 ]
    check "$?" "dashboard: without the token it answers nothing"
    # The MCP server, started as that user and pointed at the read-only
    # socket, the way the packaged service is. It reads, and the daemon
    # refuses a change even when the server's own switch is turned off.
    mcp_ask() {
        local who="$1" call="$2"
        printf '%s\n%s\n%s\n' \
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
            '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
            "$call" |
            docker exec -i -u "$who" -e PQC_MCP_LOCK_DIR=/usr/share/pqc-netgate \
                -e PQC_MCP_READ_ONLY=false \
                -e PQC_MCP_CONTROL_SOCKET=/run/pqc-netgate/read.sock \
                "$MODE_BOX" pqc-netgate mcp 2>&1
    }
    out="$(mcp_ask reader '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pqc_status","arguments":{}}}')"
    printf '%s\n' "$out" | grep '"id":2' | grep -q enforce
    check "$?" "mcp: a server run as the reader reads the daemon through the read-only socket"
    out="$(mcp_ask reader '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pqc_mode_set","arguments":{"mode":"audit"}}}')"
    printf '%s\n' "$out" | grep '"id":2' | grep -q 'read-only'
    check "$?" "mcp: the daemon refuses a change made through it, even with the server's own switch off"
    out="$(in_mode pqc-netgate mode get --control-socket /run/pqc-netgate/control.sock 2>&1)"
    printf '%s\n' "$out" | grep -q enforce
    check "$?" "mcp: the mode is still enforce afterwards"
    out="$(mcp_ask outsider '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pqc_status","arguments":{}}}')"
    printf '%s\n' "$out" | grep '"id":2' | grep -q 'cannot reach the daemon'
    check "$?" "mcp: a server run by a user outside the group cannot reach the daemon"
else
    check 1 "a daemon starts with a read-only group"
fi
docker rm -f "$MODE_BOX" >/dev/null 2>&1

# SSH, against real OpenSSH, and the three protocols that upgrade to TLS part
# of the way into a connection.
say "SSH and STARTTLS"
docker rm -f "$PROTO_PEER" >/dev/null 2>&1
docker run -d --name "$PROTO_PEER" --network "$network" --entrypoint sh pqc-netgate-demo:latest -c \
    'ssh-keygen -A >/dev/null; mkdir -p /run/sshd; /usr/sbin/sshd; quicdemo server 853 & exec protodemo server' >/dev/null
try_ssh() {
    local label="$1" kex="$2"
    out="$(in_mode ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 -o PreferredAuthentications=publickey -o "KexAlgorithms=$kex" \
        "nobody@$PROTO_PEER" true 2>&1 | grep -v 'Permanently added' | tr -d '\r' | tail -n 1)"
    printf '  %-34s %s\n' "$label" "$out"
}
# Getting as far as being asked to log in means the key exchange completed.
ssh_completed() { printf '%s' "$out" | grep -q 'Permission denied'; }
ssh_refused() { printf '%s' "$out" | grep -qi 'reset by'; }
sntrup=sntrup761x25519-sha512@openssh.com
docker rm -f "$MODE_BOX" >/dev/null 2>&1
if start_mode_daemon protocols; then
    sleep 2
    try_ssh "ssh, classical, never seen" curve25519-sha256
    ssh_completed
    check "$?" "ssh: a classical key exchange with a server never seen doing better is allowed"
    try_ssh "ssh, hybrid" "$sntrup"
    ssh_completed
    check "$?" "ssh: a hybrid post-quantum key exchange completes"
    sleep 1
    try_ssh "ssh, classical, after hybrid" curve25519-sha256
    ssh_refused
    check "$?" "ssh: a classical key exchange with that server is then refused"
    sleep 2
    out="$(in_mode pqc-netgate events --since 1h --json --control-socket /run/pqc-netgate/control.sock 2>&1)"
    printf '%s\n' "$out" | grep '"protocol":"ssh"' | grep -q '"software":"OpenSSH_'
    check "$?" "ssh: the event log names the server's software"
    for proto in smtp imap postgres; do
        try "$proto, classical, never seen" protodemo client "$proto" "$PROTO_PEER" classical
        check "$rc" "$proto: a classical handshake with a server never seen doing better is allowed"
        sleep 1
        try "$proto, hybrid" protodemo client "$proto" "$PROTO_PEER" hybrid
        check "$rc" "$proto: the upgrade to TLS completes with a hybrid key exchange"
        sleep 1
        try "$proto, classical, after hybrid" protodemo client "$proto" "$PROTO_PEER" classical
        was_reset
        check "$?" "$proto: a classical handshake after the upgrade is then refused"
        docker exec "$PROTO_PEER" touch /tmp/strip
        try "$proto, upgrade stripped" protodemo client "$proto" "$PROTO_PEER" plain
        was_reset
        check "$?" "$proto: the client is refused when the offer to upgrade disappears"
        sleep 1
        ! docker logs "$PROTO_PEER" 2>&1 | grep -q hunter2
        check "$?" "$proto: the password never reached the server"
        docker exec "$PROTO_PEER" rm -f /tmp/strip
    done
    try "DoT, classical, never seen" protodemo client dot "$PROTO_PEER" classical
    check "$rc" "DoT: a classical handshake with a server never seen doing better is allowed"
    sleep 1
    try "DoT, hybrid" protodemo client dot "$PROTO_PEER" hybrid
    check "$rc" "DoT: a hybrid handshake on port 853 completes"
    sleep 1
    try "DoT, classical, after hybrid" protodemo client dot "$PROTO_PEER" classical
    was_reset
    check "$?" "DoT: a classical handshake is then refused"
    doq() { try "$1" env QUICDEMO_SERVER_NAME=doq.demo.internal quicdemo client "$PROTO_PEER:853" $2; }
    doq "DoQ, classical, never seen" classical
    check "$rc" "DoQ: a classical handshake with a server never seen doing better is allowed"
    sleep 1
    doq "DoQ, hybrid" ""
    check "$rc" "DoQ: a hybrid handshake on UDP port 853 completes"
    sleep 1
    doq "DoQ, classical, after hybrid" classical
    doq_rc=$rc
    sleep 2
    out="$(in_mode pqc-netgate events --since 1h --blocked --json --control-socket /run/pqc-netgate/control.sock 2>&1)"
    [ "$doq_rc" -ne 0 ] &&
        printf '%s\n' "$out" | grep '"protocol":"doq"' | grep -q PQC_DOWNGRADE_BLOCKED
    check "$?" "DoQ: a classical handshake is then refused, and logged as doq"
    out="$(in_mode pqc-netgate events --since 1h --json --control-socket /run/pqc-netgate/control.sock 2>&1)"
    printf '%s\n' "$out" | grep -q '"protocol":"dot"'
    check "$?" "DoT: the event log labels the connections as dot"
    out="$(in_mode pqc-netgate events --since 1h --blocked --control-socket /run/pqc-netgate/control.sock 2>&1)"
    printf '%s\n' "$out" | grep -q STARTTLS_STRIPPED
    check "$?" "a stripped upgrade is reported as its own finding"
else
    check 1 "a daemon starts with SSH and STARTTLS inspection"
fi

# The same protocols in audit mode, with refusing still switched on for each
# of them: the mode has to win.
if start_mode_daemon protocols-audit; then
    sleep 2
    try_ssh "audit: ssh, hybrid" "$sntrup"
    ssh_completed
    check "$?" "audit: a hybrid SSH key exchange completes"
    sleep 1
    try_ssh "audit: ssh, classical, after" curve25519-sha256
    ssh_completed
    check "$?" "audit: a classical SSH key exchange with that server is allowed"
    for proto in smtp imap postgres; do
        try "audit: $proto, hybrid" protodemo client "$proto" "$PROTO_PEER" hybrid
        check "$rc" "audit: $proto upgrades to TLS with a hybrid key exchange"
        sleep 1
        try "audit: $proto, classical, after" protodemo client "$proto" "$PROTO_PEER" classical
        check "$rc" "audit: $proto allows a classical handshake after the upgrade"
        docker exec "$PROTO_PEER" touch /tmp/strip
        try "audit: $proto, upgrade stripped" protodemo client "$proto" "$PROTO_PEER" plain
        check "$rc" "audit: $proto allows a client whose upgrade was stripped"
        docker exec "$PROTO_PEER" rm -f /tmp/strip
    done
    sleep 2
    stats="$(in_mode pqc-netgate stats --control-socket /run/pqc-netgate/control.sock 2>&1)"
    printf '%s\n' "$stats" | grep -qE '^flows_blocked +0$'
    check "$?" "audit: nothing was blocked on any of the new protocols"
    out="$(in_mode pqc-netgate events --since 1h --json --control-socket /run/pqc-netgate/control.sock 2>&1)"
    printf '%s\n' "$out" | grep -q STARTTLS_STRIPPED
    check "$?" "audit: the stripped upgrade is still reported"
else
    check 1 "a daemon starts in audit mode with SSH and STARTTLS inspection"
fi

# And once more with refusing on and the parsers in the sandbox, so that what
# is refused was read by a process without privileges.
if start_mode_daemon protocols --experimental-parser-sandbox; then
    sleep 2
    try_ssh "sandbox: ssh, hybrid" "$sntrup"
    ssh_completed
    check "$?" "sandbox: a hybrid SSH key exchange completes"
    sleep 1
    try_ssh "sandbox: ssh, classical, after" curve25519-sha256
    ssh_refused
    check "$?" "sandbox: a classical SSH key exchange with that server is refused"
    try "sandbox: smtp, hybrid" protodemo client smtp "$PROTO_PEER" hybrid
    check "$rc" "sandbox: smtp upgrades to TLS with a hybrid key exchange"
    sleep 1
    try "sandbox: smtp, classical, after" protodemo client smtp "$PROTO_PEER" classical
    was_reset
    check "$?" "sandbox: smtp refuses a classical handshake after the upgrade"
    docker exec "$PROTO_PEER" touch /tmp/strip
    try "sandbox: smtp, upgrade stripped" protodemo client smtp "$PROTO_PEER" plain
    was_reset
    check "$?" "sandbox: smtp refuses a client whose upgrade was stripped"
    docker exec "$PROTO_PEER" rm -f /tmp/strip
    doq "sandbox: DoQ, hybrid" ""
    check "$rc" "sandbox: a hybrid DoQ handshake completes"
    sleep 1
    doq "sandbox: DoQ, classical, after" classical
    doq_rc=$rc
    sleep 2
    out="$(in_mode pqc-netgate events --since 1h --blocked --json --control-socket /run/pqc-netgate/control.sock 2>&1)"
    [ "$doq_rc" -ne 0 ] &&
        printf '%s\n' "$out" | grep '"protocol":"doq"' | grep -q PQC_DOWNGRADE_BLOCKED
    check "$?" "sandbox: a classical DoQ handshake is then refused"
else
    check 1 "a daemon starts with the protocol parsers in the sandbox"
fi
docker rm -f "$MODE_BOX" "$PROTO_PEER" >/dev/null 2>&1

# A program that belongs to another user. The daemon is started with exactly
# the capabilities the packaged unit grants, and the client runs as nobody, the
# way a service with its own account would. Then once more with the
# capabilities the unit used to grant, to show that the daemon says what it
# cannot see.
say "programs owned by another user"
# The packaged set is read from the unit the packages install, so that the
# demonstration cannot drift from what is shipped.
packaged_caps=(--cap-drop ALL)
for cap in $(sed -n 's/^CapabilityBoundingSet=//p' "$ROOT/packaging/linux/pqc-netgate.service"); do
    packaged_caps+=(--cap-add "${cap#CAP_}")
done
older_caps=(--cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SETUID --cap-add SETGID)
as_nobody=(setpriv --reuid=65534 --regid=65534 --clear-groups)
mode_caps=("${packaged_caps[@]}")
if start_mode_daemon audit; then
    try "another user, packaged caps" "${as_nobody[@]}" tlsdemo client tls:8443
    check "$rc" "attribution: a program owned by another user completes a handshake"
    sleep 2
    out="$(in_mode pqc-netgate report --since 1h --group-by process $sock 2>&1)"
    printf '%s\n' "$out" | grep -q '/usr/local/bin/tlsdemo' && ! printf '%s\n' "$out" | grep -q '^unknown'
    check "$?" "attribution: with the packaged capabilities that program is named"
    ! in_mode pqc-netgate doctor 2>/dev/null | grep -qE 'attribution: +limited'
    check "$?" "attribution: doctor raises no warning when the daemon has the capabilities"
else
    check 1 "a daemon starts with the capabilities of the packaged unit"
fi
mode_caps=("${older_caps[@]}")
if start_mode_daemon audit; then
    try "another user, older caps" "${as_nobody[@]}" tlsdemo client tls:8443
    sleep 2
    out="$(in_mode pqc-netgate report --since 1h --group-by process $sock 2>&1)"
    printf '%s\n' "$out" | grep -q '^unknown'
    check "$?" "attribution: without the capabilities that program is reported as unknown"
    in_mode pqc-netgate doctor 2>/dev/null | grep -E 'attribution: +limited' | grep -q CAP_SYS_PTRACE
    check "$?" "attribution: doctor says which capability is missing"
else
    check 1 "a daemon starts with the capabilities the unit used to grant"
fi
mode_caps=(--cap-add NET_ADMIN --cap-add SYS_PTRACE)
docker rm -f "$MODE_BOX" >/dev/null 2>&1

say "what the demonstration proves"
problems=0
for text in ${mode_passes[@]+"${mode_passes[@]}"}; do
    printf '  %s\n' "$text"
done
for text in ${mode_failures[@]+"${mode_failures[@]}"}; do
    printf '  NOT TRUE: %s\n' "$text" >&2
    problems=$((problems + 1))
done
if [ "$hybrid_status" -ne 0 ]; then
    printf '  the hybrid handshake did not finish\n' >&2
    problems=$((problems + 1))
else
    printf '  the hybrid handshake finished\n'
fi
if printf '%s\n' "$report" | grep -qE '^[^[:space:]]+[[:space:]]+[1-9][0-9]*'; then
    printf '  the daemon saw the flows\n'
else
    printf '  the daemon did not see any flow\n' >&2
    problems=$((problems + 1))
fi
if [ "$pins" = "null" ] || [ -z "$pins" ]; then
    printf '  the endpoint that negotiated the hybrid key exchange was not pinned\n' >&2
    problems=$((problems + 1))
else
    printf '  the endpoint that negotiated the hybrid key exchange is pinned\n'
fi
if [ "$classical_status" -eq 0 ]; then
    printf '  the classical handshake to the pinned endpoint was not blocked\n' >&2
    problems=$((problems + 1))
else
    printf '  the classical handshake to the pinned endpoint was blocked\n'
fi
if printf '%s' "$classical" | grep -q 'connection reset by peer'; then
    printf '  the blocked client was told at once, with a TCP reset\n'
else
    printf '  the blocked client was not sent a TCP reset\n' >&2
    problems=$((problems + 1))
fi
# 100100 is a post-quantum handshake, and 100160 is a classical client trying
# a pinned endpoint.
if printf '%s\n' "$rule_events" | grep -q '"rules":\[100100\]' &&
   printf '%s\n' "$rule_events" | grep -q '"rules":\[100160\]'; then
    printf '  the shipped rules matched both handshakes, and the event log says so\n'
else
    printf '  the shipped rules did not match the handshakes, or the event log does not say so\n' >&2
    problems=$((problems + 1))
fi
if [ "$quic_hybrid_status" -ne 0 ]; then
    printf '  the hybrid QUIC handshake did not finish\n' >&2
    problems=$((problems + 1))
else
    printf '  the hybrid QUIC handshake finished\n'
fi
# A client that failed for some other reason proves nothing, so the daemon's
# own count of blocked QUIC connections is what is checked.
if [ "$quic_classical_status" -ne 0 ] &&
   printf '%s\n' "$quic_report" | grep -qE '^quic[[:space:]]+[0-9]+[[:space:]]+[1-9]'; then
    printf '  the classical QUIC handshake to the pinned endpoint was blocked\n'
else
    printf '  the classical QUIC handshake to the pinned endpoint was not blocked\n' >&2
    problems=$((problems + 1))
fi
if [ "$failopen_ready" != 1 ]; then
    printf '  the fail-open test could not start and kill its daemon\n' >&2
    problems=$((problems + 1))
elif ! printf '%s' "$failopen_before" | grep -q 'connection reset by peer'; then
    printf '  the fail-open test proves nothing: the connection was not refused while the daemon ran\n' >&2
    problems=$((problems + 1))
elif ! printf '%s' "$failopen_rules" | grep -q 'queue'; then
    printf '  the fail-open test proves nothing: the queue rules were gone after the kill\n' >&2
    problems=$((problems + 1))
elif [ "$failopen_after_status" -ne 0 ]; then
    printf '  traffic did not keep flowing after the daemon was killed\n' >&2
    problems=$((problems + 1))
else
    printf '  traffic kept flowing after the daemon was killed, with its rules still installed\n'
fi
if [ "$failopen_ready" = 1 ]; then
    if [ "$hang_frozen_status" -ne 0 ]; then
        printf '  traffic did not keep flowing while the daemon was frozen\n' >&2
        problems=$((problems + 1))
    else
        printf '  traffic kept flowing while the daemon was frozen\n'
    fi
    if printf '%s' "$hang_resumed" | grep -q 'connection reset by peer'; then
        printf '  blocking came back by itself when the daemon recovered\n'
    else
        printf '  blocking did not come back when the daemon recovered\n' >&2
        problems=$((problems + 1))
    fi
fi
if [ "$failopen_ready" = 1 ]; then
    if [ "$quic_before_status" -eq 0 ] || [ "$quic_resumed_status" -eq 0 ]; then
        printf '  the QUIC downgrade was not refused while the daemon was running\n' >&2
        problems=$((problems + 1))
    elif [ "$quic_frozen_status" -ne 0 ] || [ "$quic_after_status" -ne 0 ]; then
        printf '  QUIC did not keep flowing while the daemon was frozen or dead\n' >&2
        problems=$((problems + 1))
    else
        printf '  QUIC kept flowing while the daemon was frozen and after it was killed\n'
    fi
fi
if [ "$failopen_ready" = 1 ]; then
    if printf '%s' "$doctor_frozen" | grep -qE '^daemon: +not responding$' &&
       printf '%s' "$doctor_killed" | grep -qE '^daemon: +not running$'; then
        printf '  doctor said "not responding" for the frozen daemon and "not running" for the killed one\n'
    else
        printf '  doctor got it wrong: frozen was [%s], killed was [%s]\n' "$doctor_frozen" "$doctor_killed" >&2
        problems=$((problems + 1))
    fi
fi
if [ "$failopen_ready" = 1 ]; then
    if [ "$restart_ready" != 1 ]; then
        printf '  the daemon did not start again after it was killed\n' >&2
        problems=$((problems + 1))
    elif printf '%s' "$restart_tcp" | grep -q 'connection reset by peer' &&
         [ "$restart_quic_status" -ne 0 ]; then
        printf '  the pins survived the kill: the restarted daemon still refuses the downgrades\n'
    else
        printf '  the pins did not survive the kill: the restarted daemon allowed a downgrade\n' >&2
        problems=$((problems + 1))
    fi
fi
if [ "$strict_ready" != 1 ]; then
    printf '  the strict zone test could not run its daemon\n' >&2
    problems=$((problems + 1))
else
    if [ "$strict_alive_hybrid" -ne 0 ] || ! printf '%s' "$strict_alive_classical" | grep -q 'connection reset by peer'; then
        printf '  the strict zone test proves nothing: the zone did not enforce while the daemon ran\n' >&2
        problems=$((problems + 1))
    elif [ "$strict_killed_zone" -eq 0 ] || [ "$strict_killed_quic" -eq 0 ]; then
        printf '  the zone that fails closed let a connection through after the daemon was killed\n' >&2
        problems=$((problems + 1))
    elif [ "$strict_killed_other" -ne 0 ]; then
        printf '  a connection outside the zone did not go through after the daemon was killed\n' >&2
        problems=$((problems + 1))
    else
        printf '  after the daemon was killed, connections to the zone stopped and the rest kept flowing\n'
    fi
    if [ "$strict_hung_zone" -eq 0 ]; then
        printf '  the zone that fails closed let a connection through while the daemon was frozen\n' >&2
        problems=$((problems + 1))
    elif [ "$strict_hung_other" -ne 0 ]; then
        printf '  a connection outside the zone did not go through while the daemon was frozen\n' >&2
        problems=$((problems + 1))
    elif [ "$strict_resumed_zone" -ne 0 ]; then
        printf '  the zone did not work again when the frozen daemon was resumed\n' >&2
        problems=$((problems + 1))
    else
        printf '  while the daemon was frozen the zone stopped and the rest kept flowing, and it worked again when the daemon came back\n'
    fi
    if [ "$strict_restart_hybrid" -ne 0 ]; then
        printf '  the zone did not recover when the daemon was started again\n' >&2
        problems=$((problems + 1))
    else
        printf '  the zone recovered when the daemon was started again\n'
    fi
    if [ "$strict_stopped_zone" -eq 0 ]; then
        printf '  an ordinary stop opened the zone, which the documentation says it does not\n' >&2
        problems=$((problems + 1))
    elif [ "$strict_stopped_other" -ne 0 ]; then
        printf '  a connection outside the zone did not go through after an ordinary stop\n' >&2
        problems=$((problems + 1))
    elif printf '%s' "$strict_stopped_rules" | grep -q 'alive'; then
        printf '  an ordinary stop left more than the rules of the zone behind\n' >&2
        problems=$((problems + 1))
    else
        printf '  an ordinary stop left the zone closed, with only its own rules behind\n'
    fi
    if [ "$strict_released_zone" -ne 0 ] || [ "$strict_released_table" -eq 0 ]; then
        printf '  the release command did not open the zone\n' >&2
        problems=$((problems + 1))
    else
        printf '  the release command opened the zone and removed the table\n'
    fi
fi
if [ "$pinned_ready" != 1 ]; then
    printf '  the pinned endpoint test could not run its daemon\n' >&2
    problems=$((problems + 1))
else
    if [ "$pinned_first" -ne 0 ]; then
        printf '  the pinned endpoint test proves nothing: the hybrid connection failed while the daemon ran\n' >&2
        problems=$((problems + 1))
    elif ! printf '%s' "$pinned_set" | grep -q "$peer_address"; then
        printf '  the daemon did not put the pinned address in the firewall set\n' >&2
        problems=$((problems + 1))
    elif [ "$pinned_killed_pinned" -eq 0 ]; then
        printf '  a pinned address connected after the daemon was killed\n' >&2
        problems=$((problems + 1))
    elif [ "$pinned_killed_other" -ne 0 ]; then
        printf '  an address of the zone that has no pin did not connect after the daemon was killed\n' >&2
        problems=$((problems + 1))
    else
        printf '  after the daemon was killed the pinned address stopped and the address with no pin kept connecting\n'
    fi
    if [ "$pinned_restart_pinned" -ne 0 ]; then
        printf '  the zone did not recover when the daemon was started again\n' >&2
        problems=$((problems + 1))
    elif [ "$pinned_stopped_pinned" -eq 0 ] || [ "$pinned_stopped_other" -ne 0 ]; then
        printf '  an ordinary stop did not keep the pinned address closed and the other open\n' >&2
        problems=$((problems + 1))
    elif [ "$pinned_released_pinned" -ne 0 ]; then
        printf '  the release command did not open the pinned address\n' >&2
        problems=$((problems + 1))
    else
        printf '  the pins survived a restart, an ordinary stop kept the pinned address closed, and the release command opened it\n'
    fi
fi
if printf '%s' "$bill" | grep -q '"components"'; then
    printf '  the bill of materials was written\n'
else
    printf '  the bill of materials was not written\n' >&2
    problems=$((problems + 1))
fi

if [ "$problems" -ne 0 ]; then
    printf '\n%d thing(s) the demonstration should have shown did not happen\n' "$problems" >&2
    teardown
    exit 1
fi

printf '\nthe demonstration showed what it claims\n'

if [ "$ACTION" = "smoke" ] || [ "$SMOKE" = "1" ]; then
    say "the smoke run finished, tearing the demo down"
    teardown
    exit 0
fi

say "the demo is running"
printf '  the report:   docker compose -f demo/compose.yaml exec netgate pqc-netgate report --since 1h\n'
printf '  the teardown: ./demo/run-demo.sh --teardown\n'
