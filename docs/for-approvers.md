<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# For approvers and operators

What the product defends and what it does not, what it records, how to change
it under control, and what to do on day two. If you only need to run it, read
[Getting started](getting-started.md) instead.

## Limits and bounds

The product covers one surface: **the TLS handshakes this host made.** It sees
the key exchange that was agreed, so "post-quantum" in its output is a statement
about key exchange and not about certificates or signatures. It does not see:

- the traffic after the handshake (it reads the handshake, never the content)
- traffic on ports that are not inspected. By default that is everything except
  443 and 8443 (TLS over TCP, and QUIC versions 1 and 2 over UDP); the policy
  can add ports, and can turn on SSH and STARTTLS inspection on Linux
- connections made from inside bridged containers
- the code the applications run, data at rest, the certificates behind the
  servers, or appliances and operational technology

One surface is not an inventory. The report and the bill of materials carry a
**coverage block** that says which surface the figures come from and what was
not covered, so a document handed to an assessor is not wider than it looks.
Quote that block rather than writing your own summary.

| Platform | Sees handshakes | Blocks |
| --- | --- | --- |
| Linux | Yes | Yes |
| Windows (x64) | Yes | Yes. The opening segment of each hello is held for the verdict |
| macOS | Yes, from a copy of the traffic | No |

## Fail open

If the daemon cannot decide, the connection is allowed. That is deliberate: a
host firewall that breaks the host when it is degraded is worse than none. This
holds in every zone and every mode, `enforce` included, unless a zone chooses
otherwise. `enforce` refuses every handshake the daemon judges to be classical,
and it is not a guarantee about the ones it could not judge. All of these end
with the connection allowed:

| What happened | Counter |
| --- | --- |
| The packet queue is full | `flows_shed` |
| No decision within two seconds | `flows_shed` |
| A worker panicked on one packet | `flows_shed` |
| The payload is not a handshake the parser understands | `parse_errors` |
| The daemon is killed or hung | none (nothing is there to count) |

`ratchet` fails open in the same way: a downgrade of a pinned endpoint is
refused only when the daemon judges it, and a daemon that is overloaded or gone
lets it through. A firewall cannot tell a pinned endpoint from the rest of its
address, because a pin belongs to a server name and an address together and the
firewall sees only the address. A zone that must hold when the daemon cannot
judge uses `on_failure = "block"`, as described below. On an `enforce` zone it
holds every address of the zone. On a `ratchet` zone, on Linux, it holds the
addresses that have a pin, and the endpoints that never did post-quantum are
left alone.

The coverage block of the report and the bill of materials says how many
connections in the period were inspected, for example "3710 of 3710 connections in
the period were inspected (100.00%)". Quote it with any claim about enforcement.
Treat any non-zero `flows_shed` as a gap in coverage. A host whose daemon is
down looks the same as a host whose cryptography is fine, so watch the
counters, not just the report.

### Strict zones

A zone on Linux or Windows can choose the opposite for the destinations it names. With
`on_failure = "block"` on an `enforce` zone that matches by address, a
connection the daemon cannot judge is refused, including after the daemon has
stopped, crashed, hung or been killed. A handshake that cannot be read counts as
one the daemon cannot judge. On Linux a `ratchet` zone can do the same for the
addresses that have a pin. It is how a destination that must never
be reached over a classical key exchange is held to that. The cost is that those
destinations are unreachable whenever no daemon runs, so the zone suits a short
list of addresses and not a whole network. A restart or an upgrade keeps the zone
closed between the old daemon and the new one, and `pqc-netgate release` opens
it without starting a daemon. The settings, and what they do not cover, are in
[Strict zones](configuration.md#strict-zones).

## What is recorded

One handshake is one JSON line in `events.jsonl`: time, addresses, server
name, posture, key exchange group, action, zone, verdict (`accept`, `mark`,
`drop`, `shed`), reason (for example `PQC_DOWNGRADE_BLOCKED`), the local
process when known, TLS version and cipher suite, the score and the rule
identifiers that matched.

The daemon also records changes to itself, on lines with these verdicts:

| Verdict | Written when | The reason says |
| --- | --- | --- |
| `policy-loaded` | The daemon starts | Mode, number of zones, SHA-256 of the policy file, any warnings |
| `policy-reloaded` | `policy reload` succeeds | The same, for the new policy |
| `rules-loaded` | The daemon starts with a rule file of yours | Which file, and whether it was signed and by which key |
| `mode-set` | `mode set` succeeds | The mode before and after, any warnings |
| `ratchet-cleared` | `ratchet clear` succeeds | How many pins were forgotten |
| `ratchet-forgot` | `ratchet forget` succeeds | Which server or address was forgotten |
| `degraded` | A log destination, webhook or read-only socket could not be opened, or a zone that sets `on_failure = "block"` cannot be held | What could not be opened or held and why |

| Record | Where (Linux) | Notes |
| --- | --- | --- |
| Event log | `/var/lib/pqc-netgate/events.jsonl` | Appended. Rotated at 256 MB, one previous file kept as `events.jsonl.1` |
| Pins | `/var/lib/pqc-netgate/ratchet.json` | Written shortly after a new pin, and on shutdown. Up to 32768 endpoints, oldest dropped |
| History | `/var/lib/pqc-netgate/history/` | Hourly counts per program and destination, kept 400 days. Reports are built from this and survive a restart |
| First-seen records | `/var/lib/pqc-netgate/first-seen.json` | Program and destination pairs, dropped after 90 days unseen |
| Host id | `/var/lib/pqc-netgate/host-id` | Random. Stamped on every event as `host_id` |
| Name key | `/var/lib/pqc-netgate/name-key` | Only with `hostnames = "hashed"`. Anyone who has it can test guesses against the hashed names |
| Counters | in memory | Reset on restart. `stats` shows them |
| Bill of materials | where you write it | `cbom export --out` writes it with mode 0600 |

`[logging]` in the policy can narrow what the event log holds. For anything an
auditor will ask about, check that it is `events = "all"`.

### Limits to state alongside the evidence

- The event log has **no hash chain or signature**. An altered line cannot be
  detected from the file, and whoever can read or remove the state directory
  can read or remove the trail. Copy it off the host on a schedule.
- The log records that the mode or the policy changed, but **not who changed
  it**. Keep your own change record.
- A checksum of a snapshot proves it has not changed since the snapshot. It
  does not prove the original was never altered.

### Handing it to an auditor

```bash
sudo install -m 0640 /var/lib/pqc-netgate/events.jsonl "/var/tmp/events-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
sudo pqc-netgate cbom export --out /var/tmp/cbom.json
sha256sum /var/tmp/events-*.jsonl /var/tmp/cbom.json
```

Say what the snapshot covers: the period from the file's timestamp to the
copy, the flows the daemon judged (not the ones in `flows_shed`), the
inspected ports of this host only, and not the policy in force. Keep the
policy file with its own checksum.

Useful reads of the log:

```bash
sudo jq -r '.posture' /var/lib/pqc-netgate/events.jsonl | sort | uniq -c | sort -rn
sudo jq -r 'select(.verdict == "drop") | [.time, .sni, .posture, .reason] | @tsv' /var/lib/pqc-netgate/events.jsonl
```

## Security controls

| Control | What it does |
| --- | --- |
| One nftables table | `inet pqc_netgate` with one rule per inspected port. The daemon touches no other rule |
| Capabilities | `CAP_NET_ADMIN` and `CAP_NET_RAW` for the firewall table and the queue, `CAP_SETUID` and `CAP_SETGID` to start helpers as an unprivileged user, and `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` to name programs owned by other users. See [Why the daemon can read other users' processes](#why-the-daemon-can-read-other-users-processes). The unit also sandboxes the file system |
| State directory | Mode 0700, files 0600, owned by the daemon's user |
| Policy file | `/etc/pqc-netgate/policy.toml`, mode 0640, owned by root. The daemon reloads only the file it was started with |
| Control socket | Mode 0600. On Linux the daemon also checks the connecting user id against the socket's owner |
| Read-only socket and dashboard | Opened only when the policy sets `read_group`. It answers questions and refuses every change. It shows which programs on the host connect to which servers, and it can export the bill of materials, so name the group accordingly. The packaged Windows policy names the Users group on Windows 10 and 11, and the installer closes the socket on Windows Server |
| Policy compile | A file with an unknown field or action, a duplicate zone, a bad range or a zone that matches nothing is rejected. A failed reload leaves the running policy in force |
| MCP server | Read-only by default, per-client tokens over HTTP. The packaged service runs as an unprivileged account and uses the daemon's read-only socket. See [MCP](mcp.md) |

### Why the daemon can read other users' processes

To say which program made a connection, the daemon reads `/proc/<pid>/fd`.
Linux shows another user's descriptors only to a process that holds
`CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. Without them the connection is
still seen and judged, but its program is reported as `unknown`, so a zone
that names the program does not match it. A program that runs as root is not
affected. A service that runs under its own account, such as a log forwarder
or a web server's workers, is.

`CAP_SYS_PTRACE` is a strong capability, so it is worth knowing what limits it.
The daemon listens only on local sockets. The unit keeps the file system
read-only, forbids new privileges and writable executable memory, and
restricts the address families and namespaces it may use. With
`--experimental-parser-sandbox` the bytes a remote server sends are parsed in a
child process that has no capabilities. That option is off by default.

To run without the two capabilities, remove them from `CapabilityBoundingSet`
in the unit. The daemon keeps working, `pqc-netgate doctor` prints
`attribution: limited` and names what is missing, and the coverage block in the
report and the bill of materials says the same.

### Parsing in a separate process

The daemon reads bytes that a remote server chose: TLS and QUIC handshake
messages, and the unencrypted start of SSH and STARTTLS connections. With
`--experimental-parser-sandbox`, a child process does that parsing. It runs as
`nobody`, holds no capabilities, cannot gain any, and runs under a filter that
refuses opening files, creating sockets, running programs and tracing other
processes. It answers over a pipe, and an answer that is late, malformed or
missing counts as no answer: the connection is let through and the child is
replaced.

The option is Linux only and off by default, because the work to make it the
default is not finished. It measures at about 80 microseconds at the median and
under one millisecond at the 99th percentile per handshake message on a
five-core virtual machine, against a design budget of 250 microseconds and one
millisecond. It has not been measured on bare metal. The daemon still does the
IP and TCP header parsing, TCP reassembly, and the holding of QUIC datagrams
itself, and an external review of the boundary is still to be done. On Windows
the parsing stays inside the service.

To turn it on, run `systemctl edit pqc-netgate.service`, clear `ExecStart=`,
repeat the command with `--experimental-parser-sandbox` added, and restart the
daemon.

### What is confined on each platform

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| The daemon runs as | root, with the capabilities listed above | `LocalSystem`, with the privileges it does not use taken out once the driver is open | root, to read `/dev/bpf`. It reads copies and cannot refuse a connection |
| File system and system calls | Read-only file system, no new privileges, restricted address families and namespaces | No further confinement | No further confinement |
| Parsing what remote servers send | In the daemon, or in a separate process with no capabilities under `--experimental-parser-sandbox` | In the daemon | Not applicable |
| Reading without administrator rights | The read-only socket, for the members of `read_group` | The read-only socket, with an access list that names the group | The read-only socket |

Check the three that are easiest to get wrong:

```bash
sudo ls -l /run/pqc-netgate/control.sock
sudo ls -ld /var/lib/pqc-netgate /etc/pqc-netgate
sudo nft list table inet pqc_netgate
```

## Threat model

| Boundary | Main abuse | Answer | What remains |
| --- | --- | --- | --- |
| Operating system | Traffic the parser cannot read, or on an uninspected port, passes unclassified | Unreadable payloads are counted in `parse_errors` and recorded as `UNKNOWN` | Fail open is deliberate, so such traffic is allowed |
| The daemon | A local user reads the trail, or an admin edits it | 0700 and 0600 permissions, minimal capabilities | Root can do anything, including editing the log |
| Control socket | A non-owner sets `enforce` or clears the pins | Mode 0600 plus the owner check on Linux | Root can do both. Both are logged, without the name of who did it. On Windows and macOS the permissions are the only control |
| Policy file | An attacker with admin rights uses an `enforce` zone to cut an EDR or antivirus agent off from its servers | `policy check`, `policy reload` and `mode set` warn about known agents. Policy and mode changes are logged. A refused connection that looks like a known agent carries `security_tool` | It is a warning, not a block: exempting agents by server name would let any program bypass enforcement. The list of agents is not complete |
| Strict zones | An attacker with root or administrator rights lists addresses in a strict zone to make them unreachable, or leaves the filters behind | Changing the policy needs the rights that change the firewall directly, so it adds no power an attacker with those rights lacks. Policy changes are logged. The filters carry the name `pqc-netgate` (`nft list table inet pqc_netgate` on Linux, `netsh wfp show filters` on Windows), and `pqc-netgate release` or removing the program takes them out | A zone refuses connections to its addresses while no daemon runs. That is the purpose of the setting, so keep the list short and review it as you would a firewall rule |
| MCP server | An assistant weakens enforcement or erases the pins | Read-only mode, destructive annotations, per-client tokens and allowlists | stdio has no authentication of its own: the client you start can do what the server can do |

Accepted by design: fail open; an unsigned, non-tamper-evident event log; root
on the host is trusted; only the configured ports are inspected; `ratchet`
never refuses an endpoint that never did post-quantum (use `enforce` on the
zones that must be strong); macOS reads and reports and does not enforce; and
Windows enforces on x64 only.

## Running alongside an EDR

Security agents and log forwarders can be kept out of blocking altogether with
an `audit` zone on their program path. See
[Running alongside your EDR](configuration.md#running-alongside-your-edr) for
ready-made policy files.

## Who decides what

| Role | Decides | Leaves behind |
| --- | --- | --- |
| Policy owner | The zones, their actions and the global mode | The policy file with the date and reason |
| Host owner | Whether and when the daemon is on a host | The host's place in the rollout |
| Operator | Reading the report, answering blocked flows, housekeeping | The records below |
| Approver of a mode change | `audit` to `ratchet`, and `ratchet` to `enforce` | The approval and the reports before and after |

The person who signs for risk should approve a move to `enforce`, because it
is the mode that refuses traffic.

**A policy change is a change.** Record the mode before (`mode get`), the
report before and after, the pins (`ratchet list`) and the policy file applied:

```bash
sudo pqc-netgate report --since 24h --group-by sni --format json | tee report-before.json
sudo pqc-netgate policy reload --config /etc/pqc-netgate/policy.toml
sudo pqc-netgate report --since 24h --group-by sni --format json | tee report-after.json
```

A mode set at run time is logged but not saved to the policy file. If the
estate's mode is `ratchet`, put `ratchet` in the file.

**Rollout.** One representative host first (a jump host or build server), then
cohorts. For each host and phase keep the date it entered, the reports read
before and after, the mode from `mode get`, and who agreed the move. A week of
healthy running is evidence; an hour is a sample.

**Exceptions** are zones with the weaker action. Each needs an owner, a
reason, a criterion and an expiry date. The expiry is a note in your own
records, because the product will not retire it. Make an exception narrower
than the rule it replaces: a zone matching `*` exempts everything, and if it
comes first it makes every later zone unreachable. `ratchet clear` is not an
exception. It forgets every pin on the host, so treat it as an incident
response and approve it like one.

**Review cadence**

| Read | How often |
| --- | --- |
| The report | Daily in `audit`, weekly afterwards |
| The pins | Weekly |
| The policy file | Quarterly, and after any change to the estate |
| The bill of materials | Monthly. Export it on a schedule so it has a date |
| The MCP token policy | Monthly, and whenever a client changes |

Review out of cycle after a blocked flow that broke a service, an unexpected
MCP state change, another tool rewriting the firewall, a new egress path or
supplier, a new release, or any incident touching the control socket or the
state directory.

**Supply chain.** Apache 2.0 with third-party notices. CI runs on Linux, macOS
and Windows with the same coverage floors. Every action is pinned by commit
hash, CodeQL runs on every push and weekly, Dependabot opens weekly update
pull requests, and the release workflow publishes a CycloneDX bill of
materials for the binaries.

## Day two

Read in this order:

```bash
sudo pqc-netgate stats
sudo pqc-netgate report --since 24h --group-by sni
sudo pqc-netgate ratchet list
```

| Alarm | Meaning | First check |
| --- | --- | --- |
| `flows_blocked` rises sharply | Endpoints are falling back to classical | Log lines with `verdict` `drop` |
| A `drop` with `security_tool` set | A security agent may have been cut off | Whether the agent is healthy, and who last changed the policy |
| `flows_shed` above zero | Handshakes were let through unjudged | Load, and the `flows_seen` rate |
| `events_dropped` above zero | The log has gaps | The disk under the state directory |
| `connections not tracked` above zero | The connection table filled, and some answers were judged without their server name | Whether the host really makes that many connections, then `--max-tracked-connections` |
| `parse_errors` climbing | Traffic that is not a readable handshake | Which port, and whether it is TLS |
| Report empty on a host that makes TLS connections | Not intercepting | `doctor`, and the `nfnetlink_queue` module |
| nftables table missing | Another tool rewrote the rules | `nft list table inet pqc_netgate`, then restart the daemon |
| MCP log shows a state change | Something changed the daemon | The tool and the client in the log |

### A blocked flow

1. **Confirm it was the daemon:**
   `sudo grep '"verdict":"drop"' /var/lib/pqc-netgate/events.jsonl | tail -20`.
   If there is nothing, look at the application instead.
2. **Read the reason:**

| Reason | Meaning |
| --- | --- |
| `PQC_NOT_OFFERED` | The local application never offered a post-quantum group, in an `enforce` zone. Upgrade it, or use a weaker zone |
| `PQC_NOT_NEGOTIATED` | The server answered with a classical group, in an `enforce` zone. Upgrade the server, or use `ratchet` or `audit` |
| `PQC_DOWNGRADE_BLOCKED` | An endpoint that did post-quantum did not this time, in a `ratchet` zone. This is the case the product exists for. Find out whether the server changed or something in the path did |
| `LEGACY_WEAK_TLS` | A version below TLS 1.2 or a weak cipher suite, in an `enforce` zone. Handle it as an exception |

3. **Decide:** is the endpoint genuinely classical, or did it fall back? If
   the rule is right, the flow stays blocked and you record an exception. If
   it is wrong, move the destination to a weaker zone.
4. **Change the file, not the runtime:** write the zone, run `policy check`,
   then `policy reload`.

Do not stop the daemon to clear a block, do not edit or delete the event log,
do not clear the pins as a first step, and do not widen a zone to `*`.

### Housekeeping

- **Event log.** Rotated at 256 MB. To rotate by hand, copy it aside and
  `truncate -s 0` the original (the daemon appends, so this is safe). Ship the
  copy off the host.
- **Pins.** 32768 endpoints, oldest discarded. A host that reaches more than
  that loses the oldest protection.
- **Logs.** `sudo journalctl -u pqc-netgate --since "1 hour ago"`. The MCP
  server writes one JSON line per tool call to standard error.
- **Upgrade and roll back.** See [Platforms](platforms.md). The state stays.
