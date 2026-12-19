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
| `on_failure` | string | `allow` | What happens to a connection the daemon cannot judge: `allow` or `block`. See [Strict zones](#strict-zones) |

A zone with no `name` is rejected. A zone that lists none of `cidrs`, `sni` and `process` is rejected as well, because it would match every flow.

### Strict zones

By default a connection the daemon cannot judge is allowed and counted. A zone
can ask for the opposite. With `on_failure = "block"`, a connection to the
zone's addresses that the daemon cannot judge is refused.

```toml
[[zones]]
name = "payments"
action = "enforce"
cidrs = ["203.0.113.0/24"]
on_failure = "block"
```

The setting is accepted only where it can be honoured, and `policy check`
refuses a zone that asks for it otherwise:

- The action is `enforce` or `ratchet`. An `audit` zone refuses nothing. A
  `ratchet` zone refuses only a downgrade of an endpoint that has already
  negotiated post-quantum key exchange, and a pin belongs to a server name and
  an address together. The firewall sees only the address, so it cannot tell
  those connections from the ones that `ratchet` promises to allow, and holding
  every address of the zone would refuse endpoints that never offered
  post-quantum key exchange. A `ratchet` zone therefore holds only the
  addresses that have a pin: see [Pinned endpoints](#pinned-endpoints).
- The zone matches by `cidrs` alone. The firewall sees the address of a
  connection before the daemon has read it, and sees neither the server name nor
  the program. A zone that lists `sni` or `process` as well is refused.
- The zone has no `scorethreshold`, because a zone that waits for a score does
  not always act.
- All the strict zones together name at most 32 address ranges.

**On Linux** the kernel holds the handshake of a connection to the zone until
the daemon answers, in a queue of its own that the daemon reads beside the
ordinary one. If the daemon stops, crashes or is killed, the firewall rules stay
in place and those connections do not complete until a daemon is running again,
and `policy check` warns of this. A daemon that is running but cannot answer in
time refuses the connection as well, and the event log records it as a refusal
with the reason. A daemon that hangs holds the connections where they are, and
when the queue is full the kernel drops the overflow, so neither a hang nor an
overload lets a connection of the zone through. The ordinary queue lets its
overflow through, as it always did.

**On Windows** the daemon keeps filters in the Windows Filtering Platform, which
belongs to the system and not to the daemon. A block filter for the zone's
addresses is persistent, and survives a crash and a restart of the computer. A
permit filter belongs to the daemon's own session, and the system removes it
when the process ends however it ends. While the daemon runs the permit wins and
the connection reaches the policy. When the daemon is gone only the block is
left. The filters hold a new connection, TCP and UDP, to the inspected ports:
one that is already established is not asked about again. They appear in
`netsh wfp show filters` under the provider `pqc-netgate`, and `pqc-netgate
doctor` says when they are in place.

**What is left behind.** A zone that fails closed stays closed for as long as
no daemon runs, however the daemon ended: stopped with `systemctl stop` or
`sc.exe stop`, killed, or crashed. A restart or an upgrade keeps the zone closed
between the old daemon and the new one, and the new daemon takes the rules over
when it starts. Everything else the daemon installed is removed when it stops,
and traffic that is not to such a zone is not touched. `pqc-netgate release`
opens the zone without starting a daemon, and removing the program opens it
too. A daemon that starts with no such zone in its policy removes what an
earlier one left. Only the ports the policy inspects are held: other traffic to
the same addresses is not touched.

**What the zone refuses.** A connection to the zone is refused when the daemon
cannot judge it, and that includes a handshake that cannot be read. A client
hello or server hello on an inspected port that the parser cannot read, one that
cannot be put together from its segments, and a QUIC handshake that cannot be
followed are refused, and the event log records the refusal with the reason. In
any other zone the same payload is allowed and counted in `parse_errors`. The
zone does not refuse traffic that does not start a handshake: a payload on an
inspected port that does not begin with a TLS record is not held, because it is
not a connection the daemon is asked about.

**Where it does not apply.** macOS cannot refuse a connection at all, and the
setting has no effect there. On Windows and Linux it has no effect while the
daemon only observes, in `monitor` mode, because a
daemon that never answers would refuse the zone for good. `policy check` cannot
know any of this, because it reads only the file, so the daemon says so itself:
the `policy-loaded` event, and the answer to `policy reload` and `mode set`,
carry a warning that names the zone and its addresses and says why. The daemon also records it as a `degraded` event, so that the `degraded` alert reaches the people who were promised that the zone holds, and not only whoever ran the command.

### Pinned endpoints

On Linux a `ratchet` zone can set `on_failure = "block"` too:

```toml
[[zones]]
name = "partners"
action = "ratchet"
cidrs = ["198.51.100.0/24"]
on_failure = "block"
```

The zone holds the addresses of its ranges that have a pin, and only those. An
endpoint that has negotiated post-quantum key exchange once is pinned, and from
then on a connection to its address stays closed when the daemon cannot judge
it, including after the daemon has stopped, crashed or been killed. An address
of the zone that has no pin is not held: the connection to it is allowed and
counted, as it is in any zone. The ratchet's promise is unchanged, because a
connection to a pinned address that the daemon judges is judged by the pin.

The daemon keeps the pinned addresses in sets inside its firewall table and
updates them as pins are made and forgotten, within a second. The sets stay in
the table when the daemon stops, so the addresses stay closed until a daemon
runs again or `pqc-netgate release` removes them. The table holds at most 8192
addresses; the daemon records a `degraded` event when there are more.

Two things follow from the firewall seeing only the address:

- An address is held for every server name served from it. When several sites
  share an address, one of them being pinned holds the address for all of them
  while no daemon runs.
- A pin forgotten with `ratchet forget` or `ratchet clear` stops holding its
  address within a second. A pin that is dropped because the store is full does
  the same.

The zone matches by `cidrs` alone, has no `scorethreshold`, and counts toward
the same limit of 32 address ranges as an `enforce` zone. Windows keeps its
filters by address range and cannot hold single addresses, and macOS cannot
refuse a connection at all, so on both the setting has no effect: the daemon
says so when the policy is loaded, and records it as a `degraded` event.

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
| `enforce` | The handshake is allowed only if a post-quantum key exchange was negotiated. This applies to a handshake the daemon judges. One it cannot judge is allowed and counted, unless the zone sets `on_failure = "block"` (see [Fail open](for-approvers.md#fail-open) and [Strict zones](#strict-zones)) |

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

The zones are tried in the order they appear in the file, and the first one that matches decides the action. Everything after that is not consulted.

![Policy zone matching](../diagrams/policy-zone-matching.png)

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
- `sudo systemctl stop pqc-netgate`. The daemon removes its rules and fails open. A zone that sets `on_failure = "block"` is the exception: its rules stay in place, and those addresses stay unreachable until the daemon runs again. `sudo pqc-netgate release` opens them without starting a daemon.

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
| `degraded` | The daemon let a connection through unjudged, its firewall rules were changed by something else, a log destination could not be opened, or a zone that sets `on_failure = "block"` cannot be held on this host |

Alerts go to the `forward` destinations and, if set, to the webhook as a JSON
`POST` with `alert`, `text` and `event` fields. The same alert is sent at most
once every ten minutes, and at most 30 are sent a minute.

The webhook is called by a separate process running as `nobody`. Webhooks are
available on Linux and macOS. A daemon that has been killed cannot alert about
it: monitor the service itself for that.

## Read-only access without root

```toml
[dashboard]
read_group = "pqc-readers"
```

Members of the group can run `pqc-netgate dashboard`, and can use `events`,
`why` and `report` with `--control-socket /run/pqc-netgate/read.sock`. That
socket answers questions and nothing else. It shows what every user on the
host has connected to, so grant it accordingly. That includes the bill of
materials, which the dashboard offers as a download and which lists program
paths and server names. The setting takes effect when the daemon starts.

The packaged policy sets this group to `pqc-netgate`, the account the MCP service
runs as. Add your own account to that group, or name a group of your own.

On Windows the group is the Users group, written as its security identifier,
`S-1-5-32-545`, which is the same on every installation whatever its language.
Any other value is looked up as a group name, and an identifier that starts with
`S-1-` is used as it is. The installer leaves the socket closed on Windows
Server (see [Platforms](platforms.md#windows)). Set the value from the command
line with `pqc-netgate policy readers --group <name|none>`: `none` closes the
socket, and the service has to be restarted to read it.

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

## Changing the mode without editing the file

The global mode can be set at run time, which is useful for trying a change. It applies to the running daemon and is not written to the policy file:

```bash
sudo pqc-netgate mode set ratchet
sudo pqc-netgate mode get
```

The daemon can also be started with a mode that overrides the one in the file:

```bash
sudo pqc-netgate daemon run --config /etc/pqc-netgate/policy.toml --mode ratchet
```

Both are forgotten when the policy file is loaded again. A mode survives a restart only if it is in the file. The run-time command is for trying a change.

## The environment variables the daemon and the CLI read

The daemon and the command line read one environment variable. The control socket path on Windows is built from it, so a different value puts the socket somewhere else.

| Variable | Used by | What it does |
| --- | --- | --- |
| `PROGRAMDATA` | The command line and the daemon, on Windows only | The base directory for the control socket, which is then at `%PROGRAMDATA%\pqc-netgate\control.sock`. On Linux the socket path is fixed at `/run/pqc-netgate/control.sock`, and on macOS at `/var/run/pqc-netgate/control.sock`, and this variable is not read |

## Settings outside the policy file

### The interceptor

Which interceptor the daemon uses is chosen with the `--interceptor` flag, not with the policy file, because it decides what the daemon can see at all rather than what it does with what it sees. The values are `auto`, `linux` and `none`, and the meaning of each is in the [command line reference](cli-reference.md).

### The service

The daemon is started by the operating system's service manager, and the unit file is written for you:

```bash
sudo pqc-netgate service install --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate
```

The paths you pass there are the ones the service is registered with, so a policy file somewhere other than `/etc/pqc-netgate/policy.toml` has to be named in both places.

## Diagrams

- Policy zone matching: [image](../diagrams/policy-zone-matching.png), [source](../diagrams/policy-zone-matching.mmd)
