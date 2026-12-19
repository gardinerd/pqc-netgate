<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Architecture

pqc-netgate is a host firewall and sensor for post-quantum cryptography. It sits at the boundary where an application hands a TLS handshake to the operating system's network stack, reads the handshake as it crosses, and decides what may pass. It never terminates TLS, never installs a root certificate and never touches the trust store of the host. The server certificate the peer presents reaches the application exactly as the peer sent it.

What that buys you is evidence and control over the cryptography your estate actually uses, taken from live traffic rather than from a configuration file that may have drifted. The daemon classifies every handshake it sees into a posture, applies a policy of named zones, and records what it decided.

This document describes what the daemon does and how a decision is made. The first sections are plain language. The later sections give the component names, the file paths and the field names.

## What the daemon does

### What it sees

The daemon reads TLS handshake messages. A TLS handshake begins with a ClientHello, which the client sends to say which cipher suites and which key exchange groups it is willing to use, and a ServerHello, which the server sends to say which of those it chose. The key exchange group is the algorithm the two sides use to agree on a shared secret.

A "post-quantum key exchange" is one whose security does not depend on the difficulty of factoring large integers or solving elliptic curve logarithms. The group identifiers the daemon knows are in `internal/tlsinspect/tlsinspect.go`:

| Group | Identifier | What it is |
| --- | --- | --- |
| X25519 | 0x001D | A classical elliptic curve key exchange |
| SecP256r1 | 0x0017 | A classical elliptic curve key exchange |
| SecP384r1 | 0x0018 | A classical elliptic curve key exchange |
| SecP521r1 | 0x0019 | A classical elliptic curve key exchange |
| X448 | 0x001E | A classical elliptic curve key exchange |
| X25519MLKEM768 | 0x11EC | A hybrid: X25519 together with ML-KEM-768 |
| SecP256r1MLKEM768 | 0x11EB | A hybrid: SecP256r1 together with ML-KEM-768 |
| X25519Kyber768Draft00 | 0x6399 | The earlier draft of the hybrid |
| ML-KEM-512 | 0x0200 | ML-KEM at the 512-bit parameter set |
| ML-KEM-768 | 0x0201 | ML-KEM at the 768-bit parameter set |
| ML-KEM-1024 | 0x0202 | ML-KEM at the 1024-bit parameter set |

ML-KEM is the key encapsulation mechanism standardised as FIPS 203. A hybrid group runs a classical and a post-quantum key exchange at the same time and combines them, so the connection stays safe if one of the two is broken.

### What it decides

Each flow ends up in one of these postures, named by the `Posture` type in `internal/tlsinspect/tlsinspect.go`:

| Posture | What it means |
| --- | --- |
| `PQC_NEGOTIATED` | Both peers settled on a hybrid or pure post-quantum key exchange |
| `PQC_OFFERED` | The local application offered a post-quantum group and no answer from the server has been seen yet |
| `PQC_OFFERED_SERVER_CLASSICAL` | The local application offered a post-quantum group and the server chose a classical one |
| `CLIENT_CLASSICAL_ONLY` | The local application never offered a post-quantum group |
| `LEGACY_WEAK_TLS` | The handshake used a protocol version or a cipher suite that should not be used at all |
| `PLAINTEXT` | A connection that could have been upgraded to TLS carried on without it |
| `UNKNOWN` | The handshake could not be classified |

The distinction between `PQC_OFFERED_SERVER_CLASSICAL` and `CLIENT_CLASSICAL_ONLY` is the one that matters most in practice. `PQC_OFFERED_SERVER_CLASSICAL` means the local program is ready and the remote server is not, which is a supplier problem. `CLIENT_CLASSICAL_ONLY` means the local program is the one that needs upgrading.

On top of the posture the daemon applies an action, which comes from the policy file. There are three actions: `audit`, `ratchet` and `enforce`.

### What it records

Every decision becomes one JSON line in the event log. From those events the daemon builds a report, grouped by process, by server name or by posture, and a cryptographic bill of materials in the CycloneDX 1.6 format.

## The components and what each one owns

The daemon is assembled from packages under `internal/`. Each one owns a single job.

| Component | Package | What it owns |
| --- | --- | --- |
| The parser | `internal/tlsinspect` | Reading handshake bytes and naming the posture |
| The policy compiler | `internal/policy` | Turning the policy file into a table of zones, and swapping it without a stop |
| The decision engine | `internal/engine` | The queue, the workers, the timeout and the verdict |
| The ratchet | `internal/ratchet` | Remembering which endpoints have negotiated a post-quantum key exchange |
| The telemetry writer | `internal/telemetry` | The event log and the running counters |
| The process attributor | `internal/procinfo` | Answering which local program opened a connection |
| The bill of materials collector | `internal/cbom` | Turning observations into a CycloneDX document |
| The interceptor | `internal/interceptor` | The boundary with the operating system's network stack |
| The control plane | `internal/control` | The socket the command line and the MCP server talk over |
| The daemon | `internal/daemon` | Wiring the above together and answering control commands |
| The probe | `internal/probe` | A one-off check of a single endpoint, with no daemon running |

### The parser reads the handshake without opening it

`internal/tlsinspect/tlsinspect.go` works on the packet bytes as they arrive. It never copies the payload, and a caller can reuse one `ClientHello` and one `ServerHello` across packets, so the hot path allocates nothing.

`ParseClientHelloInto` accepts either a bare handshake message or a handshake message inside a TLS record. It reads the cipher suites, the compression methods and then the extension block, and it understands the extensions that matter here: `server_name` (0x0000), `supported_groups` (0x000A), `key_share` (0x0033), `supported_versions` (0x002B) and `application_layer_protocol_negotiation` (0x0010). `ParseServerHelloInto` reads the cipher suite the server chose, the group it chose from `key_share`, the protocol version and the negotiated application protocol.

GREASE values are handled and discarded. GREASE is a set of reserved identifiers that implementations send to see whether a peer understands an unknown value, so a parser that did not recognise them would report groups that do not exist.

`Classify` compares the two messages and returns the posture. It treats any protocol version below TLS 1.2 as `LEGACY_WEAK_TLS`, and so does it treat a cipher suite that `IsWeakCipher` names, which covers RC4, 3DES, DES, NULL and the export ciphers.

### The policy compiler turns a file into a decision table

`internal/policy/policy.go` reads a TOML file and compiles it into a `Compiled` value.

```toml
mode = "audit"

[[zones]]
name = "crown-jewels"
action = "enforce"
cidrs = ["10.0.0.0/8"]
sni = ["*.gov"]

[[zones]]
name = "public-saas"
action = "ratchet"
sni = ["*"]
```

A zone has a name, an action, and any combination of CIDR ranges, server name patterns and process name prefixes. Every criterion a zone states must match for the zone to apply, so a zone with both a CIDR and a name pattern needs both. The zones are tried in the order they appear in the file and the first match decides. A flow that matches no zone gets the global `mode`.

The compiler refuses anything it cannot understand: an unknown TOML field, an unknown action, a duplicate zone name, a malformed CIDR, or a zone that would match nothing. A configuration that fails to compile is never put into service.

`policy.Store` holds the active policy in an `atomic.Pointer[Compiled]`. `Reload` compiles a new file and swaps the pointer. If the new file does not compile, the running policy is left exactly as it was and the error is returned.

### The engine decides, and the queue decides how fast

`internal/engine/engine.go` owns the packet path. A bounded channel of `Packet` values feeds a fixed set of workers. The channel holds 4096 packets by default, there are 4 workers by default, and a caller waits up to two seconds for an answer.

The engine keeps the memory of recent flows in 16 shards. A connection is named by its two endpoints in whichever order is smaller, so the client and the server see the same key. When a shard grows past 4096 connections, the entries older than five minutes are dropped.

### The ratchet remembers who has already proved themselves

`internal/ratchet/ratchet.go` records the endpoints that have negotiated a post-quantum key exchange. The key is the server name together with the server's address. An entry holds the group identifier, the group name, the first and last time it was seen and the number of flows.

The store is sharded into 16 maps and holds 32768 entries before it starts discarding the oldest. It is persisted as JSON, written to a temporary file and renamed into place so that an interrupted write cannot leave a half-written file behind.

The ratchet is what makes the middle mode possible. A destination that has been seen doing post-quantum is pinned, and a later classical-only handshake to the same destination is a downgrade and is blocked.

### The telemetry writer keeps the record and the counters

`internal/telemetry/telemetry.go` writes events as JSON lines, one event per line, and keeps the running totals.

The `Counters` struct holds the totals, and `Snapshot` returns a copy that is safe to hand to a client:

| Counter | What it counts |
| --- | --- |
| `flows_seen` | Connections whose handshake the engine has judged. The two hellos of a connection count once |
| `flows_allowed` | Handshakes that were let through |
| `flows_blocked` | Handshakes that were dropped |
| `flows_shed` | Handshakes that were let through because the daemon could not keep up |
| `pqc_flows` | Handshakes that negotiated a post-quantum key exchange |
| `events_dropped` | Events the writer could not store |
| `events_written` | Events the writer stored |
| `parse_errors` | Payloads that were not a handshake the parser understood |
| `policy_reloads` | Policy reloads that succeeded |

The writer never blocks the packet path. Its queue holds 8192 events, and when the queue is full the oldest waiting event is dropped and counted, because the daemon must not stop inspecting traffic because a disk is slow.

### The process attributor answers who opened the connection

`internal/procinfo/procinfo.go` answers the question "which local program opened this connection".

On Linux it reads `/proc/net/tcp` (or `/proc/net/tcp6`) to find the socket that owns the local address and port, takes the socket's inode number from that table, then scans the file descriptor directories under `/proc` for the process holding `socket:[inode]`. From there it reads the executable path from `/proc/<pid>/exe`, the command line from `/proc/<pid>/cmdline`, and the unit or container from `/proc/<pid>/cgroup`.

The cgroup path is what makes containers visible. A path ending in `.service` is a systemd unit. A path containing `/docker/` or `/kubepods` is a container, and the last segment of at least twelve characters is taken as the container identifier.

On Windows it reads the connection table of the operating system with `GetExtendedTcpTable`, asking for the table that carries the process that owns each connection. A connection that is up in the table is matched on its local address and port. The image behind the process is read from the process handle, and the service that owns the process is found in the list the service control manager gives. Windows has no cheap equivalent of a command line, so the command line field stays empty.

Answers are cached for five seconds, including the answers that found nothing, so that a busy port is not searched for on every packet.

### The bill of materials collector turns observations into a document

`internal/cbom/cbom.go` gathers what the daemon has seen into assets and counts the flows for each. An asset is keyed by the protocol, the transport, the key exchange group, the cipher suite, the TLS version, the posture and the local program, so the same group seen in two programs is two assets. `Build` turns the assets into a CycloneDX 1.6 document and `Write` writes it as JSON.

### The interceptor is the boundary with the operating system

`internal/interceptor/interceptor.go` defines one interface, with five methods:

| Method | What it does |
| --- | --- |
| `Attach` | Installs whatever the operating system needs |
| `Packets` | Yields the handshake messages the operating system hands over |
| `Verdict` | Applies a decision to a packet |
| `Detach` | Removes what `Attach` installed |
| `Describe` | Says what is installed, for the doctor command |

`Notifier` is the optional extra interface an interceptor implements when it can report that the operating system changed its rules underneath it, through `Drift`.

There are two implementations. `internal/interceptor/linux` is the real one and is described later in this document. `internal/interceptor/synthetic` holds handshake messages in memory and replays them. It is what the tests, the fault suite and the demonstration use, and it is not a security control: it never sees the traffic of the host.

### The control plane is how the outside world asks questions

`internal/control/control.go` listens on a Unix domain socket and exchanges one JSON object per request. The default path is `/run/pqc-netgate/control.sock`, and on Windows it is `%PROGRAMDATA%\pqc-netgate\control.sock`.

The socket is private to the account that owns it. On Linux that is mode 0600. Windows has no mode, so the protection is an access control list that names the owner and nothing else, and the same rule is applied to the files the product keeps: the event log and the signing key that signs a rule set.

A socket path is a fixed length field in the address the kernel builds, and the platform holds at most a hundred characters of it. A path longer than that is dealt with the way the platform can: Windows keeps a short name for a long path and the socket goes there, so the daemon and the command line arrive at the same socket. On the other platforms the path is kept as it was given and the daemon refuses it, with a message that says how long it is, because moving a socket somewhere the operator did not ask for is worse than saying the path does not fit.

A `Request` carries a command and the arguments that command takes. A `Response` carries an `ok` flag, an optional error and the data. The daemon implements the commands in `internal/daemon/daemon.go`:

| Command | What it returns or changes |
| --- | --- |
| `status` | The version, the mode, the number of zones, the uptime and the name of the host |
| `stats` | The counter snapshot |
| `mode.get` | The global mode |
| `mode.set` | The global mode, changed |
| `policy.reload` | The policy compiled and loaded again, or the error that stopped it |
| `ratchet.list` | The pinned endpoints |
| `ratchet.export` | The pinned endpoints as a document |
| `ratchet.clear` | Every pin, forgotten |
| `report` | The report, grouped |
| `cbom.export` | The CycloneDX document |

## The path of one handshake

### The numbered path

1. The kernel hands the daemon a TCP packet. On Linux it arrives through the netfilter queue the daemon bound; the interceptor reads the IP and TCP headers to recover the source and destination addresses and ports, and the direction, which it takes from the hook the packet came through.
2. The daemon passes the packet on as an `engine.Packet` and calls `Submit`.
3. `Submit` puts the packet on the bounded queue and waits for an answer, up to the timeout.
4. A worker takes the packet and calls `Decide`. An outbound packet is parsed as a ClientHello and an inbound packet as a ServerHello.
5. The parser records the cipher suites, the offered groups, the key shares, the protocol versions and the server name. The bytes are borrowed from the packet, not copied.
6. For an outbound ClientHello, the engine remembers what the client said, keyed by the connection, so that the server's answer can be judged against it.
7. The engine asks the policy store for an action, passing the source address, the destination address, the destination port, the server name, the process name and the direction.
8. For an outbound ClientHello in an `enforce` zone, a client that never offered a post-quantum group is dropped, with the reason `PQC_NOT_OFFERED`. In a `ratchet` zone the same client is dropped with `PQC_DOWNGRADE_BLOCKED` only if the endpoint is already pinned.
9. For an inbound ServerHello, the group the server chose settles the question. A post-quantum group pins the endpoint and marks the flow. A classical group against a client that offered post-quantum is `PQC_OFFERED_SERVER_CLASSICAL`. A version below TLS 1.2 or a weak cipher suite is `LEGACY_WEAK_TLS`. In an `enforce` zone a classical answer is dropped with the reason `PQC_NOT_NEGOTIATED`.
10. The verdict goes back to the interceptor, which tells the kernel to accept, to bypass the queue for the rest of that connection, or to drop.
11. The event is written to the log, and the bill of materials collector is told about it.

The flow of the same path is below.

![Decision path](../diagrams/decision-path.png)

### The same path as a sequence

The same handshake as a conversation between the pieces.

![Handshake sequence](../diagrams/handshake-sequence.png)

## What happens when the daemon cannot keep up

A host firewall that blocks traffic when it is unwell is worse than no firewall, because the failure looks like an outage and the fix takes longer. Every place the daemon can fall behind ends with the traffic being let through. The engine's package comment states the rule: a panic, a full queue or an unreadable packet results in the flow being allowed, never blocked.

The three cases are visible below.

![Fail open layers](../diagrams/fail-open-layers.png)

### The queue is full

`Submit` puts the packet on the queue with a non-blocking send. If the queue is full, the send is abandoned, the counter `flows_shed` is incremented and the call returns an accepting decision with the reason "the queue was full". The handshake continues untouched.

### No answer arrives in time

If the packet reached the queue but no worker produced a decision within the timeout, which is two seconds by default, the counter `flows_shed` is incremented and the call returns an accepting decision with the reason "no answer in time".

### A worker panics

`handleSafely` runs each decision inside a deferred recover. A panic in one packet is caught, the counter `flows_allowed` is incremented, and the packet is not blocked. The worker sends no answer, so the caller waits out the timeout and then accepts the packet, and the counter `flows_shed` moves as well. The other workers are unaffected.

### The handshake cannot be read

A payload that is not a handshake the parser understands, or a ServerHello for a connection whose ClientHello was never seen, is accepted with a reason that says so. The counter `parse_errors` counts the first case. A zone that fails closed is the exception for a handshake that cannot be read: it is refused there, as the section on the kernel below describes.

### The kernel stops waiting for the daemon

On Linux the outermost layer is in the kernel, and it takes three mechanisms. If the daemon is killed, the queue goes away and the `bypass` flag on the queue rules lets packets past them. If the daemon hangs, or stops answering the packets it is given, it stops renewing an entry in the `alive` set, the kernel expires the entry after three seconds, and the rules stop matching. If the daemon is running but too slow and the queue fills, the fail open flag on the queue, `NFQNL_CFG_F_FAIL_OPEN`, lets the overflow through.

A zone with `on_failure = "block"` changes all three for its own addresses. Its rules come ahead of the `alive` check, so an expired entry does not release them. They point at a second queue, the number after the first, which is bound without the fail open flag and which the daemon reads beside the other. The rules carry no `bypass` flag, so a packet to one of the zone's address ranges is dropped when nothing is bound to the queue. A daemon that hangs leaves the packets waiting in the queue, and when the queue is full the kernel drops the overflow. A zone that fails closed for its pinned addresses on a `ratchet` zone uses the same queue, with rules that look the address up in two sets in the table, `pinned4` and `pinned6`, instead of comparing it with a range. The daemon fills the sets with the addresses that have a pin and lie in the zone's ranges, in one transaction each time a pin is made or forgotten, and follows the ratchet store once every half second. Either kind of zone refuses at the end of its own deadline a packet it did not answer in time, one whose decision path failed, and a handshake that cannot be read or put together from its segments. A daemon that is stopped leaves these rules, and the sets, and removes the rest of its table, so the zone stays closed until a daemon runs again, as it does after a kill; a daemon that starts replaces the table in one transaction. A connection the daemon has judged is still let past by the fast path, the same as any other. The daemon also refuses, at the end of its own deadline, a packet of such a zone that it did not answer in time, and one for which its decision path failed.

On Windows the same zones are held by the Windows Filtering Platform. WinDivert releases everything it holds when the daemon's handle closes, so it cannot keep a connection closed. The daemon puts two filters at the connect layers (`ALE_AUTH_CONNECT_V4` and `_V6`), in a sublayer of its own: a block filter, persistent, and a permit filter of greater weight in a session that the system ends with the process. Applying a change adds the permits before it replaces the blocks, so a running daemon never stops its own traffic, and a daemon that starts removes the filters of an earlier one before it adds its own. A stop removes the permits, which belong to its session, and leaves the blocks.

### The connection table is full

To judge a server's answer the daemon remembers what the client said, for up to five minutes. It remembers at most `--max-tracked-connections` of them, and nothing is pushed out to make room, so a flood of new connections cannot make it forget one it is already following. A quarter as many again are held in reserve for connections that could be refused: those under enforce, and those to a pinned server.

A connection that does not fit is counted in `flows_untracked`, and the daemon records a `degraded` event, at most once a minute, which the `degraded` alert picks up. Its server's answer is still judged, on less: enforce and the minimum TLS version apply as usual, and in ratchet mode a classical answer is refused if any server name is pinned at that address. Without the client's hello there is no server name, so zones and rules that match on the name do not apply to it, a pin does not follow its name to a new address, and a connection to an unpinned name that shares an address with a pinned one can be refused.

### The disk stops keeping up

The telemetry writer has its own version of the rule. When its queue is full it drops the oldest waiting event, increments `events_dropped` and moves on. Losing a record of one handshake is a smaller problem than stalling every handshake behind a slow disk.

## How Linux interception works

The interception can block on Linux and on Windows (x64). Windows holds the opening segment of each hello through WinDivert, and refuses a hello by discarding it. The Linux daemon needs root, because it writes a firewall table and binds a kernel queue. The `daemon run` command chooses the interceptor from the `--interceptor` flag: `auto` uses the nftables interceptor when the process is running as root and the in-memory interceptor otherwise, `linux` forces the nftables interceptor, and `none` selects the in-memory interceptor. A Linux daemon that is not running as root therefore inspects nothing, and the doctor command says so.

### The nftables table

The daemon owns exactly one nftables table, named `pqc_netgate` in the `inet` family. Everything it installs lives there, so a tool that flushes the rules of another table does not disturb it, and the daemon never touches rules it does not own.

The table holds three chains:

| Chain | Hook | Priority | What it does |
| --- | --- | --- | --- |
| `output` | output | -10 | Traffic the host sends |
| `prerouting` | prerouting | -10 | Traffic arriving at the host |
| `fastpath` | none | none | The place for rules that let an already inspected flow through |

The two hook chains are filter chains with an accept policy, so traffic they do not match is unaffected. Each of them first jumps to the `fastpath` chain and then carries the rule that sends inspected traffic to the daemon's queue. That rule tests that the protocol is TCP, compares the destination port against each of the inspected ports, 443 and 8443 by default, and hands the packet to netfilter queue 4200. A second rule for each port does the same for QUIC: it matches UDP packets whose first payload byte has the top bit set, which is the long header that only the packets of a QUIC handshake carry.

QUIC Initial packets are protected with keys derived from a connection ID that travels in the packet, so the daemon can open them without any secret. It collects the CRYPTO frames until the hello is whole, holds the datagrams that carry it, and hands the hello to the same engine that judges TCP. An allowed hello's datagrams are released together and a refused one's are dropped. A hello that does not become whole, or is not judged in time, is released.

The `fastpath` chain is jumped to before the queue rule, so a flow with a rule in it never reaches the daemon. The daemon does not populate that chain with per-flow rules today, and the fast path that actually runs is the bypass verdict described next.

### The netfilter queue

The queue is bound through the `NETLINK_NETFILTER` socket, which is how a user space program receives packets the kernel has selected. The binding asks for a queue length of 4096 packets and sets two flags: the fail open flag described above, and the connection tracking flag, which lets the kernel associate the packets of one connection with each other.

The daemon answers with one of three verdicts:

| Verdict | What the kernel does |
| --- | --- |
| accept | The packet continues |
| drop | The handshake message is not delivered, and the local program gets a TCP reset, so the connection fails at once |
| mark | The rest of that connection bypasses the queue |

The mark verdict is the fast path. It is the kernel's bypass flag, so once a handshake has been judged, the remaining packets of that connection are not sent to the daemon at all. The daemon only ever sees the handshake and not the traffic that follows it. The layout is below. A zone that sets `on_failure = "block"` has a second path in it: its rules point at a queue of their own, the next number after the first, which the daemon reads beside the other. That queue has neither the fail open flag nor the bypass flag, so what happens to a connection of the zone when the daemon is gone or slow is the opposite of what happens to the others.

![Linux interception](../diagrams/linux-interception.png)

### The synthetic interceptor is for tests, not for security

`internal/interceptor/synthetic` holds handshake messages in memory and hands them to the daemon on demand. It is what the unit tests, the fault suite and the demonstration drive. The daemon falls back to it when the platform's interceptor cannot be opened, and uses it with `--interceptor none`.

It never sees the traffic of the host, it blocks nothing, and it is not a security control.

## How a connection is attributed to a process or a container

The attribution has to answer two questions at once: which program opened the connection, and which service, unit or container that program belongs to.

The answer comes from the operating system's own bookkeeping rather than from anything the daemon installs. On Linux the kernel keeps a table of open sockets in `/proc/net/tcp`, with the inode number of each socket. The attributor finds the entry whose local address and port match the flow, then looks for the process that holds that inode open by scanning `/proc/<pid>/fd` for the symbolic link `socket:[inode]`.

On Windows the same table is reached through the system's own socket table, which carries the owning process with each connection. The attributor reads it through `GetExtendedTcpTable`, finds the entry whose local address and port match the flow, and takes the process id from it. The executable path then comes from the process itself, and the name of the service that owns the process comes from the service control manager.

Once the process is known, the rest is a matter of reading three more files on Linux: `/proc/<pid>/exe` for the executable path, `/proc/<pid>/cmdline` for the command line, and `/proc/<pid>/cgroup` for the unit or the container. The result is the `procinfo.Info` value, which carries the PID, the executable path, the unit and the command line.

The daemon carries these fields from the interceptor through the engine, the policy, the event log, the report and the bill of materials, and the policy can match on the process name, so a zone can apply to one program and not to another. A QUIC handshake is attributed the same way, through the UDP socket table. A connection whose socket has already closed, or belongs to a process the daemon cannot read, is reported under the key `unknown`.

## Where the data lives

| Path | What is in it |
| --- | --- |
| `/etc/pqc-netgate/policy.toml` | The policy file the daemon compiles at start |
| `/var/lib/pqc-netgate/ratchet.json` | The pinned endpoints, written when the daemon stops and when the pins are cleared |
| `/var/lib/pqc-netgate/events.jsonl` | The event log, one JSON object per line |
| `/run/pqc-netgate/control.sock` | The control socket, gone when the daemon stops |
| The `inet pqc_netgate` nftables table | The rules the daemon owns, gone when the daemon stops. A policy with a zone that sets `on_failure = "block"` leaves that zone's rules until a daemon runs again or `pqc-netgate release` removes them |

The state directory is created with mode 0700 and the files inside it with mode 0600. The daemon keeps the last 20000 events in memory as well, so the report can be answered without reading the log from disk.

### The event record

The fields of one line of `events.jsonl` are the fields of the `telemetry.Event` struct:

| Field | What it holds |
| --- | --- |
| `time` | When the event happened, in UTC |
| `direction` | `outbound` or `inbound` |
| `src_ip`, `src_port` | Where the packet came from |
| `dst_ip`, `dst_port` | Where the packet was going |
| `sni` | The server name the client asked for |
| `posture` | One of the posture names |
| `key_exchange_group` | The group, named |
| `action` | The action the policy gave |
| `zone` | The zone that decided |
| `verdict` | `accept`, `mark` or `drop` |
| `reason` | Why, for example `PQC_DOWNGRADE_BLOCKED` |
| `pid`, `process`, `unit` | The local program, when it is known |

## The interfaces the pieces expose

| Interface | Package | The calls it has |
| --- | --- | --- |
| `interceptor.Interceptor` | `internal/interceptor` | `Attach`, `Packets`, `Verdict`, `Detach`, `Describe` |
| `interceptor.Notifier` | `internal/interceptor` | `Drift` |
| `policy.Store` | `internal/policy` | `Load`, `Set`, `Reload` |
| `policy.Compiled` | `internal/policy` | `Decide`, `Describe` |
| `engine.Engine` | `internal/engine` | `Start`, `Stop`, `Submit`, `Decide` |
| `ratchet.Store` | `internal/ratchet` | `Pin`, `Lookup`, `List`, `Export`, `Import`, `Save`, `Load`, `Clear` |
| `telemetry.Writer` | `internal/telemetry` | `Emit`, `Close` |
| `telemetry.Counters` | `internal/telemetry` | `Snapshot` |
| `control.Server` | `internal/control` | `Listen`, `Close` |
| `control.Handler` | `internal/control` | `Handle` |
| `cbom.Collector` | `internal/cbom` | `Observe`, `Assets`, `Build` |
| `probe.Probe` | `internal/probe` | `Probe` |

The daemon is the `control.Handler`, and the engine is the only thing that talks to the policy, the ratchet and the telemetry writer.

## How the parts fit together

The pieces and the paths between them are below.

![Daemon components](../diagrams/daemon-components.png)

## What works on which platform

| Platform | The interception | What the daemon does |
| --- | --- | --- |
| Linux | Implemented, with nftables and a netfilter queue | Sees the handshakes, applies the policy, blocks what the policy forbids |
| Windows (x64) | Implemented, with WinDivert: a reading handle and a holding handle | Sees the handshakes and applies the policy to them. It holds only the opening segment of each hello, and refuses a hello by discarding that segment |
| macOS | Implemented as a monitor, with the packet capture devices (`/dev/bpf`) | Sees the handshakes from copies of the packets and reports them. It cannot hold or refuse a connection, and it does not name the program |

The `doctor` command says which of these applies to the host it runs on. On Windows it prints that the interceptor holds the opening segment of each hello until the policy has decided. On macOS it prints that the capture reads and reports and cannot refuse one, which interfaces it reads, and `enforcement: none` once a daemon is running.

The `probe` command works on every platform. It opens a TLS connection to one endpoint and reports what was negotiated, which is the part of the product that gives an inventory even where the daemon cannot see the traffic.

## Diagrams

- Decision path: [image](../diagrams/decision-path.png), [source](../diagrams/decision-path.mmd)
- Handshake sequence: [image](../diagrams/handshake-sequence.png), [source](../diagrams/handshake-sequence.mmd)
- Fail open layers: [image](../diagrams/fail-open-layers.png), [source](../diagrams/fail-open-layers.mmd)
- Linux interception: [image](../diagrams/linux-interception.png), [source](../diagrams/linux-interception.mmd)
- Daemon components: [image](../diagrams/daemon-components.png), [source](../diagrams/daemon-components.mmd)
