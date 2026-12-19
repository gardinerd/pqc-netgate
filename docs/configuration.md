<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Configuring pqc-netgate

## Where the configuration lives

The daemon is configured by one file, the policy file. Everything else it needs it finds itself.

| Path | What it holds | Who writes it |
| --- | --- | --- |
| `/etc/pqc-netgate/policy.toml` | The policy: the global mode and the zones | You |
| `/var/lib/pqc-netgate/ratchet.json` | The endpoints that have negotiated a post-quantum key exchange | The daemon |
| `/var/lib/pqc-netgate/events.jsonl` | The event log, one JSON object per line | The daemon |
| `/run/pqc-netgate/control.sock` | The socket the command line uses to ask the daemon questions | The daemon |

The daemon reads the policy file at start. The state directory and the socket path are set with the `--state-dir` and `--control-socket` flags, and the defaults are the ones above. The daemon creates the state directory with mode `0700` if it does not exist, and writes the ratchet store when it stops.

## The policy file

The policy file is TOML, a plain text format of keys and values. It has two parts: the `mode` line, which says what happens to a flow that matches no zone, and the `zones` array, which says what happens to a flow that does.

```toml
mode = "audit"

[[zones]]
name = "crown-jewels"
action = "enforce"
sni = ["*.gov", "vault.internal"]
cidrs = ["10.0.0.0/8"]

[[zones]]
name = "pinned-saas"
action = "ratchet"
sni = ["payments.example"]
```

### The top level fields

| Field | Type | Default | What it does |
| --- | --- | --- | --- |
| `mode` | string | `audit` | The action applied to a flow that matches no zone. One of `monitor`, `audit`, `ratchet` or `enforce` |
| `zones` | array of tables | empty | The named groups of destinations, each with its own action |
| `min_tls` | string | none | The lowest TLS version a server may answer with: `1.0`, `1.1`, `1.2` or `1.3`. Applies where the action is `ratchet` or `enforce`. A zone can set its own |
| `ports` | array of integers | `[443, 8443]` | The ports inspected for TLS and QUIC. Add `853` for DNS over TLS and DNS over QUIC |
| `pin_scope` | string | `name` | With `name`, a pinned server stays pinned when its address changes. With `address`, a pin covers one address |
| `first_seen_learning` | string | `7d` | How long the daemon learns what is normal before it marks a program's first connection to a destination |
| `protocols` | tables | none | SSH and STARTTLS inspection. See below |
| `logging` | table | see below | What is written to the event log and where else it goes |
| `alerts` | table | none | What raises an alert, and a webhook to send it to |
| `dashboard` | table | none | Who may read what the daemon has seen |

Any other top level key makes the file invalid. The compiler rejects a file it does not understand rather than ignoring part of it.

### The zone fields

| Field | Type | Default | What it does |
| --- | --- | --- | --- |
| `name` | string | none | The name of the zone. Required, and no two zones may share one |
| `action` | string | the global `mode` | What happens to a flow that matches this zone. One of `audit`, `ratchet` or `enforce` |
| `min_tls` | string | the top level `min_tls` | The lowest TLS version allowed in this zone |
| `cidrs` | array of strings | empty | The destination address ranges that match, written in CIDR form |
| `sni` | array of strings | empty | The server name patterns that match, written as globs |
| `process` | array of strings | empty | The path prefixes of the local program that match |
| `scorethreshold` | table | empty | The score at which the zone's action takes effect. See below |

A zone with no `name` is rejected. A zone that lists none of `cidrs`, `sni` and `process` is rejected as well, because it would match every flow.

### The score thresholds

The rules score every flow, and a zone can wait for the score before it acts.
The thresholds say at what score each action takes effect:

```toml
[[zones]]
name = "crown-jewels"
action = "enforce"
sni = ["*.gov", "vault.internal"]

[zones.scorethreshold]
audit = 0
ratchet = 20
enforce = 50
```

A zone with no thresholds acts at every score, which is what a policy file
did before the rules existed. A zone with thresholds acts only once the rules
have scored the flow that high, and until then the global mode applies. The
zone still matches, and the report still names it, so an operator can see
that the zone is in place and waiting.

The thresholds are in the policy rather than in the rules, because the rules
say what is suspicious and the policy says what suspicious means for this
estate.

### Monitor mode

`mode = "monitor"` takes the daemon out of the packet path. It reads a copy of
the handshakes, installs no firewall rules and can refuse nothing, whatever the
zones say. It is the mode to start with on a server you cannot risk.

`pqc-netgate mode set monitor` removes the rules from a running daemon, and
setting another mode installs them again. No restart is needed.

### The three actions

| Action | What happens to the flow |
| --- | --- |
| `audit` | The handshake is recorded and allowed |
| `ratchet` | The handshake is allowed, unless it is a downgrade against an endpoint that has already negotiated a post-quantum key exchange. That flow is refused |
| `enforce` | The handshake is allowed only if a post-quantum key exchange was negotiated |

A zone's action wins over the global mode. A flow that matches two zones is decided by the one that appears first in the file.

## How a zone matches

A zone can match on three things: where the connection is going, what the client asked for, and which local program opened it.

### Destination addresses with `cidrs`

Each entry is an address range in CIDR form, which is an address followed by a prefix length. `10.0.0.0/8` is the whole of the 10.0.0.0 network, and `203.0.113.0/24` is the 256 addresses from 203.0.113.0 to 203.0.113.255.

The range is compared against the destination address of the packet the daemon sees, which for an outbound connection is the server. A malformed range, such as `10.0.0.0/99`, makes the file invalid. The network part of a range is normalised before it is stored, so `10.1.2.3/8` is held as `10.0.0.0/8`.

### Server names with `sni`

Each entry is a glob, a pattern with a `*` standing for any run of characters. The pattern has to match the whole name, and the comparison is not case sensitive.

| Pattern | Matches | Does not match |
| --- | --- | --- |
| `*.gov` | `example.gov`, `mail.example.gov` | `gov`, `example.com` |
| `vault.internal` | `vault.internal` | `internal`, `vault.internal.example.com` |
| `*` | every server name | nothing |

The server name is the one the client asked for in the handshake, which is the name in the URL the application opened. `payments.example` and `payments.example:443` both arrive as `payments.example`.

### Local programs with `process`

Each entry is a path prefix of the local executable that opened the connection. `/usr/bin/curl` matches `/usr/bin/curl` and `/usr/bin/curl-something`, but not `/usr/bin/wget`.

The daemon looks up the program that owns the connection, on Linux and on Windows. When the lookup fails, for example because the program has already exited, the value is empty and a `process` criterion does not match.

### Criteria combine with or, not and

A zone applies when any of the criteria it states matches. A zone with `cidrs = ["10.0.0.0/8"]` and `sni = ["*.gov"]` applies to a government destination and to a destination inside the 10.0.0.0 network, and to nothing else.

A zone with no criteria at all is refused when the policy is compiled, because it would apply to every flow.

### The order zones are tried in

The zones are tried in the order they appear in the file, and the first one that matches decides the action. Everything after that is not consulted.[^policy-zone-matching]

```mermaid
flowchart TD
  F["A handshake on its way out"] --> Z1{"Does the first zone match?<br/>any criterion it states"}
  Z1 -->|"yes"| A1["That zone's action decides"]
  Z1 -->|"no"| Z2{"Does the second zone match?"}
  Z2 -->|"yes"| A1
  Z2 -->|"no"| A2["No zone matched, the global mode decides"]
```

A flow that matches no zone gets the global `mode`. This is what makes the two common shapes work. A policy with no zones at all puts the whole host in one mode, and a policy with zones leaves everything outside them in the global mode.

Because the first match wins, put the specific zones first. A zone with `sni = ["*"]` matches every flow that names a server, so a file that has it before anything else makes every later zone unreachable.

## SSH and STARTTLS

These are inspected only when the policy names them, and on Linux only.

```toml
mode = "ratchet"

[protocols.ssh]
block = true

[protocols.smtp]
ports = [25, 587]

[protocols.imap]

[protocols.postgres]
block = true
```

| Table | Default ports | What is read |
| --- | --- | --- |
| `protocols.ssh` | 22 | The key exchange methods both sides list, and the software named in their banners |
| `protocols.smtp` | 25, 587 | Whether `STARTTLS` was offered and used, then the TLS handshake |
| `protocols.imap` | 143 | The same, for IMAP |
| `protocols.postgres` | 5432 | Whether the server accepted the TLS request, then the TLS handshake |

Without `block = true` a protocol is recorded and never refused, whatever the
mode. With it, the connection's action applies:

| | `ratchet` refuses | `enforce` refuses |
| --- | --- | --- |
| SSH | A classical key exchange with a server that has done a post-quantum one before | Any classical key exchange |
| SMTP, IMAP, PostgreSQL | A classical handshake with a pinned server, and a login or message in plaintext when the server used to offer TLS | A classical handshake, and any login or message in plaintext |

A plaintext refusal happens at the client's first `MAIL`, `AUTH`, `LOGIN` or
PostgreSQL startup message, before that command reaches the server.

Only connections this host opens are inspected. SSH sessions into the host and
sessions that were open before the daemon started are left alone.

### If blocking SSH locks you out of somewhere

Turning `block` on for SSH can stop you reaching a machine from this one. Keep
a way to change the policy that does not go over SSH from this host, such as a
console. To undo it:

- `sudo pqc-netgate mode set audit` stops all refusing at once, or
- remove `block = true` and run `sudo pqc-netgate policy reload`, or
- `sudo systemctl stop pqc-netgate`. The daemon fails open.

## Logging

```toml
[logging]
events = "findings"
max_size = "100MB"
keep = 7
forward = ["journald"]
hostnames = "hashed"
```

| Field | Default | What it does |
| --- | --- | --- |
| `events` | `all` | `all`, `findings` (leaves out connections that were post-quantum and unremarkable), `blocked` or `off`. Changes to the daemon itself, such as a mode change, are always logged |
| `max_size` | `256MB` | When `events.jsonl` is rotated |
| `keep` | `1` | How many rotated files are kept |
| `forward` | none | Also send events to `journald`, `syslog` or, on Windows, `eventlog` |
| `hostnames` | `full` | `hashed` writes server names as a keyed hash that is different on every host; `omit` leaves them out |

`events` and `hostnames` change the event log and what is forwarded. Reports
are counted before they apply. `events`, `why` and `simulate` read the event
log, so they see only what was written to it. `hostnames` does not change the
pins, the history or the first-seen records, which need the names to work.

## Alerts

```toml
[alerts]
on = ["refused", "downgrade", "first-seen", "degraded"]
webhook = "https://hooks.example/your-path"
```

| Trigger | Raised when |
| --- | --- |
| `refused` | A connection was refused |
| `downgrade` | A connection was refused because the server used to do better |
| `first-seen` | A program connected to a destination for the first time, after the learning period |
| `degraded` | The daemon let a connection through unjudged, its firewall rules were changed by something else, or a log destination could not be opened |

Alerts go to the `forward` destinations and, if set, to the webhook as a JSON
`POST` with `alert`, `text` and `event` fields. The same alert is sent at most
once every ten minutes, and at most 30 are sent a minute.

The webhook is called by a separate process running as `nobody`. Webhooks are
available on Linux and macOS. A daemon that has been killed cannot alert about
it: monitor the service itself for that.

## Letting somebody read without being root

```toml
[dashboard]
read_group = "pqc-readers"
```

Members of the group can run `pqc-netgate dashboard`, and can use `events`,
`why` and `report` with `--control-socket /run/pqc-netgate/read.sock`. That
socket answers questions and nothing else. It shows what every user on the
host has connected to, so grant it accordingly. The setting takes effect when
the daemon starts.

The packaged policy sets this group to `pqc-netgate`, the account the MCP service
runs as. Add your own account to that group, or name a group of your own.

## Warnings about security software

An `enforce` zone refuses any connection that does not use post-quantum key exchange, and most EDR and antivirus agents do not use it yet. A policy can therefore switch one off by cutting it off from its servers.

`policy check`, `policy reload` and `mode set` print a warning when the global mode is `enforce`, when an `enforce` zone covers every address, or when an `enforce` zone matches the server names or program paths of a known agent:

```text
warning: zone "example" enforces on traffic used by CrowdStrike Falcon: if the agent does not use post-quantum key exchange, this policy will cut it off
```

A warning does not make the policy invalid. The list of known agents is not complete, so no warning is not proof that every agent will keep working.

## Running alongside your EDR

To make sure a security agent or log forwarder is never refused, put its program in an `audit` zone, first in the file. Its connections are still recorded and still appear in the inventory.

Ready-made files are in [examples](../examples). The Linux packages install them in `/usr/share/pqc-netgate/examples/` and the Windows installer in `C:\ProgramData\pqc-netgate\examples\`:

| File | For |
| --- | --- |
| [audit-only.toml](../examples/audit-only.toml) | A first look at any host. Blocks nothing |
| [edr-linux.toml](../examples/edr-linux.toml) | Linux with CrowdStrike, SentinelOne, Defender, Cortex XDR, Splunk, Elastic or Wazuh |
| [edr-windows.toml](../examples/edr-windows.toml) | The same on Windows |

To set it up:

1. Run with `audit-only.toml` until the report shows your normal traffic.
2. Run `pqc-netgate report --since 24h --group-by process` and find the paths of your agents.
3. Copy the EDR example for your platform, delete the agents you do not run and correct any paths that differ.
4. Check it with `pqc-netgate policy check --config <file>`, then put it in place and run `pqc-netgate policy reload`.

Four things to get right:

- **Match the program, not the server name.** A client chooses the server name it sends, so a zone that exempts `*.crowdstrike.com` exempts any program that asks for that name.
- **Paths are case-sensitive, on Windows as well.** `/opt/crowdstrike/` does not match `/opt/CrowdStrike/`. Copy the path as the report shows it.
- **A program owned by another user needs the daemon to hold two capabilities.** The packaged unit grants them. If `pqc-netgate doctor` prints `attribution: limited`, a service that runs under its own account is reported as `unknown` and misses its zone. See [Why the daemon can read other users' processes](for-approvers.md#why-the-daemon-can-read-other-users-processes).
- **A program that cannot be identified matches no `process` zone** and gets the global `mode`. Keep the global mode at `audit` or `ratchet`, and use `enforce` only in zones.

The MCP server is separate from the daemon and is not running unless you start it. See [Enable or disable](mcp.md#enable-or-disable) if you want it off, or want to confirm that it is.

## What a bad policy file does

The compiler refuses anything it cannot understand. These all make `policy check` fail with status 1 and stop the daemon from starting:

| Mistake | The message it produces |
| --- | --- |
| An unknown top level key | `strict mode: fields in the document are missing in the target struct` |
| An unknown action, in `mode` | `unknown action "block": expected audit, ratchet or enforce` |
| An unknown action, in a zone | The zone name, then the same message |
| A malformed address range | The zone name, then `netip.ParsePrefix("10.0.0.0/99"): prefix length out of range` |
| Two zones with the same name | `zone "twice" is defined twice` |
| A zone with no `name` | `zone 0 has no name`, where the number is the position of the zone in the file |
| A zone with no criterion at all | `zone "matches-nothing" matches nothing` |

Every message is prefixed with the path of the file it came from.

Check a file before you put it in place:

```bash
sudo pqc-netgate policy check --config /etc/pqc-netgate/policy.toml
```

### What happens to a running daemon

A daemon keeps the last policy that compiled. When a reload fails, the running policy is left exactly as it was and still being enforced, and the command reports the error:

```bash
sudo pqc-netgate policy reload --config /etc/pqc-netgate/policy.toml
```

```text
pqc-netgate: /etc/pqc-netgate/policy.toml: zone "crown-jewels": unknown action "block": expected audit, ratchet or enforce
```

The swap itself does not stop the packet path. A daemon that has a working policy never has an unwatched moment because of a file edit.

## The example policies that ship with the product

### The one the packages install

The rpm and deb packages install `/etc/pqc-netgate/policy.toml`, and it starts the host in audit mode:

```toml
mode = "audit"
```

That is the safe default. The daemon watches and records and blocks nothing, so an install cannot break a host that already runs.

### The one the demonstration uses

`demo/policy.demo.toml` shows a policy with two zones, one ratchet and one enforce:

```toml
mode = "audit"

[[zones]]
name = "demo-peer"
action = "ratchet"
sni = ["demo.internal", "tls"]

[[zones]]
name = "crown-jewels"
action = "enforce"
sni = ["*.gov", "vault.internal"]
```

### The ones the tests check against

The repository holds a small set of policy files that are used to check that good policies are accepted and bad ones are refused. `internal/policy/testdata/valid_single.toml` is the smallest useful policy, a mode and nothing else. `internal/policy/testdata/valid_zones.toml` has two zones, one matching on addresses and server names and one matching on every server name. The five files whose names start with `invalid_` each hold one mistake, one per kind, and are refused.

## Changing the mode without editing the file

The global mode can be set at run time, which is useful while you are experimenting. It applies to the running daemon and is not written to the policy file:

```bash
sudo pqc-netgate mode set ratchet
sudo pqc-netgate mode get
```

The daemon can also be started with a mode that overrides the one in the file:

```bash
sudo pqc-netgate daemon run --config /etc/pqc-netgate/policy.toml --mode ratchet
```

Both are forgotten when the policy file is loaded again. The file is the place where a mode survives a restart, and the run time command is the place where you try something out.

## The environment variables the daemon and the CLI read

There is one. The control socket path on Windows is built from it, so a different value puts the socket somewhere else.

| Variable | Used by | What it does |
| --- | --- | --- |
| `PROGRAMDATA` | The command line and the daemon, on Windows only | The base directory for the control socket, which is then at `%PROGRAMDATA%\pqc-netgate\control.sock`. On Linux the socket path is fixed at `/run/pqc-netgate/control.sock`, and on macOS at `/var/run/pqc-netgate/control.sock`, and this variable is not read |

The build and test script reads a few more, which affect the test run and not the product:

| Variable | Default | What it does |
| --- | --- | --- |
| `GO` | `go` | The Go tool to use |
| `GOTOOLCHAIN` | `auto` | Which Go toolchain to fetch when the one installed is too old |
| `CGO_ENABLED` | `1` | Whether the C compiler is used |
| `COVERAGE_FLOOR` | `83.0` | The percentage of code the tests must cover |
| `FUZZ_SECONDS` | `30` | How long the fuzzer runs |

## The two things that are not configuration

### The interceptor

Which interceptor the daemon uses is chosen with the `--interceptor` flag, not with the policy file, because it decides what the daemon can see at all rather than what it does with what it sees. The values are `auto`, `linux` and `none`, and the meaning of each is in the [command line reference](cli-reference.md).

### The service

The daemon is started by the operating system's service manager, and the unit file is written for you:

```bash
sudo pqc-netgate service install --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate
```

The paths you pass there are the ones the service is registered with, so a policy file somewhere other than `/etc/pqc-netgate/policy.toml` has to be named in both places.

[^policy-zone-matching]: [Policy zone matching](../diagrams/policy-zone-matching.png), source [policy-zone-matching.mmd](../diagrams/policy-zone-matching.mmd)
