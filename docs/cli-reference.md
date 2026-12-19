<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Command line reference

`pqc-netgate` is one binary. Some commands run the daemon or manage it. The rest ask a running daemon what it has seen, by writing a JSON object to a local socket.

Each command below has a one-line purpose, an example, and the shape of what it prints. The commands appear in the order the help text lists them.

## The commands at a glance

| Command | What it does | Needs a running daemon | Needs root |
| --- | --- | --- | --- |
| `daemon run` | Runs the daemon in the foreground | No | Yes, on Linux |
| `service install` | Writes and enables the operating system's service | No | Yes |
| `service uninstall` | Removes the service | No | Yes |
| `service start` | Starts the service | No | Yes |
| `service stop` | Stops the service | No | Yes |
| `service restart` | Restarts the service | No | Yes |
| `service status` | Shows the state of the service | No | No |
| `policy check` | Checks that a policy file is valid | No | No |
| `policy reload` | Asks the running daemon to load a policy file again | Yes | No |
| `policy migrate` | Repairs the read group of a policy that an earlier Windows package installed. The installer runs it on an upgrade | No | No |
| `policy readers` | Sets who may use the read-only socket: a group, a security identifier, or `none`. The installer runs it for `READERS` | No | No |
| `mode get` | Shows the global mode | Yes | No |
| `mode set` | Sets the global mode | Yes | No |
| `ratchet list` | Lists the pinned endpoints | Yes | No |
| `ratchet export` | Exports the pinned endpoints | Yes | No |
| `ratchet forget` | Forgets the pins for one server or address | Yes | No |
| `ratchet clear` | Forgets every pinned endpoint | Yes | No |
| `report` | Shows what the daemon has seen | Yes | No |
| `events` | Shows the recorded connections, and can follow them live | Yes | No |
| `why` | Explains what happened to the last connection to a server | Yes | No |
| `simulate` | Shows what a mode or a policy would have refused | Yes | No |
| `dashboard` | Opens a read-only view in the browser | Yes | No |
| `cbom export` | Exports the cryptographic bill of materials | Yes | No |
| `probe` | Checks whether an endpoint offers post-quantum key exchange | No | No |
| `stats` | Shows the daemon's counters | Yes | No |
| `doctor` | Checks that this host can run the daemon | No | No |
| `release` | Removes the firewall rules a stopped daemon leaves behind | Yes, or an elevated prompt on Windows | No |

"Needs root" means the command has to run as the root user. The service commands write to `/etc/systemd/system` on Linux, to `/Library/LaunchDaemons` on macOS and to the Windows service manager, all of which need it.

The commands that talk to a running daemon need permission to open the control socket. The daemon creates it with mode `0600`, so on a host where the daemon runs as root those commands need root too.

## The global options

| Option | What it does |
| --- | --- |
| `--help`, `-h` | Prints the help for the command and exits with status 0 |
| `--version`, `-v` | Prints the version and exits with status 0 |

```bash
pqc-netgate --version
```

```text
pqc-netgate version 1.0.0
```

## The answer forms

Every command that answers something takes a `--format` flag. The default is `table`, which is the form a person reads, and `json` is the form a pipeline reads.

| Command | The forms it takes |
| --- | --- |
| `policy check`, `policy reload`, `mode get`, `mode set`, `ratchet list`, `ratchet export`, `ratchet clear`, `stats`, `doctor`, `probe` | `table`, `json` |
| `report` | `table`, `summary`, `json` |
| `cbom export` | `cyclonedx-json`, `json`, `table` |

The JSON form is the shape the control plane uses, so a pipeline and the control plane read the same thing. It is an object with three fields.

| Field | What it holds |
| --- | --- |
| `ok` | Whether the answer is good |
| `error` | The reason, when the answer is not good |
| `data` | The answer itself |

A command whose answer is negative prints the object with `ok` set to false and the reason in `error`, and stops with the exit code the table at the end of this document gives.

## `daemon run`

Runs the daemon in the foreground. A service manager normally starts it for you; you run it yourself when you are testing a policy.

| Flag | Default | What it does |
| --- | --- | --- |
| `--config` | `/etc/pqc-netgate/policy.toml` | The policy file the daemon reads at start |
| `--state-dir` | `/var/lib/pqc-netgate` | Where the ratchet store and the event log live |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--mode` | the mode in the policy file | Overrides the mode in the policy file for this run |
| `--interceptor` | `auto` | Which packet interceptor to use: `auto`, `linux` or `none` |
| `--experimental-parser-sandbox` | off | On Linux, parse what remote servers send in a separate process that holds no capabilities and runs under a system call filter. See [Parsing in a separate process](for-approvers.md#parsing-in-a-separate-process) |
| `--observe-only` | off | On Windows, read the handshakes and never hold or refuse one |
| `--workers` | `4` | How many workers read the packet queue |
| `--queue` | `4096` | How many packets may wait for a worker |
| `--max-tracked-connections` | `131072` | How many connections are tracked at once, at about 500 bytes each. See [when the connection table is full](architecture.md#the-connection-table-is-full) |
| `--require-signed-rules` | off | Refuse to start unless the operator's rule file and exclusions file are signed. See [requiring a signature](rules.md#requiring-a-signature) |

```bash
sudo pqc-netgate daemon run --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate
```

The `--interceptor` flag decides what the daemon can see.

| Value | What it does |
| --- | --- |
| `auto` | Uses the platform's interceptor when the process has the rights it needs, and the in-memory interceptor otherwise |
| `linux` | Forces the nftables interceptor. On a host where that is not permitted the daemon stops with an error |
| `windows` | Forces the WinDivert interceptor. On a host where the driver cannot be opened the daemon stops with an error |
| `none` | Uses the in-memory interceptor, which intercepts nothing |

The rights each platform needs are root on Linux and the rights of an administrator on Windows. On macOS the rights are those that read `/dev/bpf`, which root has, and every value except `none` gives the packet capture, which reads and reports and cannot refuse a connection.

The daemon prints nothing while it runs. It answers commands on the control socket instead.

## `service`

Manages the operating system's service, so the daemon starts at boot and is restarted if it stops.

| Flag | Default | What it does |
| --- | --- | --- |
| `--config` | `/etc/pqc-netgate/policy.toml` | The policy file the service is registered with |
| `--state-dir` | `/var/lib/pqc-netgate` | The state directory the service is registered with |

```bash
sudo pqc-netgate service install --config /etc/pqc-netgate/policy.toml --state-dir /var/lib/pqc-netgate
```

On Linux the command writes `/etc/systemd/system/pqc-netgate.service`, reloads the service manager and enables the service at boot. On macOS it writes `/Library/LaunchDaemons/io.github.gardinerd.pqc-netgate.plist` and loads it with `launchctl`. On Windows it registers the service with the Windows service manager.

The other five subcommands take no flags:

```bash
sudo pqc-netgate service start
sudo pqc-netgate service stop
sudo pqc-netgate service restart
sudo pqc-netgate service status
sudo pqc-netgate service uninstall
```

`service status` passes the request to the service manager and prints what it answers. On Linux that is the output of `systemctl status pqc-netgate`.

## `policy check`

Checks that a policy file is valid and prints the compiled policy. It does not need a running daemon and it does not need root.

| Flag | Default | What it does |
| --- | --- | --- |
| `--config` | `/etc/pqc-netgate/policy.toml` | The policy file to check |
| `--format` | `table` | `table` for the columns below, or `json` for the answer as the control plane returns it |

```bash
pqc-netgate policy check --config /etc/pqc-netgate/policy.toml
```

```text
mode: audit
zone crown-jewels: enforce sni=*.gov,vault.internal
the policy is valid
```

Each zone is printed on one line with its action and the criteria it carries, and with `on_failure=block` when the zone refuses what the daemon cannot judge. When the file cannot be compiled the command exits with status 1 and the message names the zone and the field at fault.

With `--format json` the answer carries the mode, the file it came from and every zone with its criteria:

```bash
pqc-netgate policy check --config /etc/pqc-netgate/policy.toml --format json
```

```json
{
  "ok": true,
  "data": {
    "mode": "audit",
    "source": "/etc/pqc-netgate/policy.toml",
    "zones": [
      {
        "action": "enforce",
        "cidrs": [],
        "name": "crown-jewels",
        "process": [],
        "sni": [
          "*.gov",
          "vault.internal"
        ]
      }
    ]
  }
}
```

## `policy reload`

Asks the running daemon to compile a policy file and make it the active policy. The swap happens without stopping the packet path.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--config` | the daemon's own policy file | The policy file to load |
| `--format` | `table` | `table` for the two lines below, or `json` for the answer as the control plane returns it |

The daemon reloads the policy file it was started with, and refuses any other
path. A caller who could point the daemon at a different file could switch the
enforcement off without leaving a trace in the policy, so the path in the
request has to be the one the daemon was configured with.

```bash
sudo pqc-netgate policy reload --config /etc/pqc-netgate/policy.toml
```

```text
mode: audit
zones: 1
```

With `--format json` the answer is the control plane's own object:

```bash
sudo pqc-netgate policy reload --format json
```

```json
{
  "ok": true,
  "data": {
    "mode": "audit",
    "zones": 1
  }
}
```

If the file cannot be compiled, the command exits with status 1, the running policy is left exactly as it was, and the message says what was wrong.

## `policy readers`

Sets who may use the read-only socket and the dashboard, by changing the `read_group` line of the `[dashboard]` table in a policy file. It changes that one value and nothing else, and it needs write access to the file.

| Flag | Default | What it does |
| --- | --- | --- |
| `--config` | `/etc/pqc-netgate/policy.toml` | The policy file to change |
| `--group` | none | Required. A group name, a security identifier such as `S-1-5-32-545`, or `none` to close the socket |
| `--only-if` | none | Changes the group only while the policy names this one. The installer uses it to close the socket on Windows Server without overriding a group that was chosen |

```bash
sudo pqc-netgate policy readers --group none
```

```text
the read-only socket in /etc/pqc-netgate/policy.toml is open to nobody: the read-only socket is closed; the daemon reads the setting when it starts
```

The daemon reads the setting when it starts, so restart the service afterwards. Running the command again with the same value says there is nothing to change. See [Read-only access without root](configuration.md#read-only-access-without-root).

## `mode get`

Shows the global mode, which is the action that applies to a flow matching no zone.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--format` | `table` | `table` for the one line below, or `json` for the answer as the control plane returns it |

```bash
sudo pqc-netgate mode get
```

```text
mode: audit
```

```bash
sudo pqc-netgate mode get --format json
```

```json
{
  "ok": true,
  "data": {
    "mode": "audit"
  }
}
```

## `mode set`

Sets the global mode. The change applies to the running daemon and is not written to the policy file.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--format` | `table` | `table` for the one line below, or `json` for the answer as the control plane returns it |

The argument is one of `audit`, `ratchet` or `enforce`, and it goes after the flags:

```bash
sudo pqc-netgate mode set --control-socket /run/pqc-netgate/control.sock enforce
```

```text
mode: enforce
```

The daemon refuses a word it does not know, and the command line exits with status 1 and the message `unknown action "bogus": expected audit, ratchet or enforce`. A missing argument gives `give one mode: audit, ratchet or enforce` and exits with status 2.

## `ratchet list`

Lists the endpoints that have negotiated a post-quantum key exchange.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--format` | `table` | `table` for the columns below, or `json` for the entries as the control plane returns them |

```bash
sudo pqc-netgate ratchet list
```

```text
SERVER NAME                             ADDRESS              KEY EXCHANGE     LAST SEEN
payments.example                        203.0.113.10         X25519MLKEM768   2026-12-11T17:41:55Z
```

With `--format json` each entry is an object with the same fields the daemon holds:

```bash
sudo pqc-netgate ratchet list --format json
```

```json
{
  "ok": true,
  "data": [
    {
      "dst_ip": "203.0.113.10",
      "first_seen": "2026-12-11T09:14:02Z",
      "flows": 214,
      "key_exchange_group": 4588,
      "key_exchange_group_name": "X25519MLKEM768",
      "last_seen": "2026-12-11T17:41:55Z",
      "sni": "payments.example"
    }
  ]
}
```

When nothing is pinned the table form says `no endpoints are pinned` and the JSON form carries an empty list.

## `ratchet export`

Exports the pinned endpoints in the same shape as `ratchet list`. It takes the same flags.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--format` | `table` | `table` for the columns above, or `json` for the entries as the control plane returns them |

```bash
sudo pqc-netgate ratchet export --control-socket /run/pqc-netgate/control.sock
```

## `ratchet forget`

For a server that has deliberately stopped offering post-quantum key exchange.
Give a server name or an address. The change is written to the event log.

```sh
sudo pqc-netgate ratchet forget payments.example
```

## `ratchet clear`

Forgets every pinned endpoint. The pins are removed from the store and the file on disk is rewritten.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--format` | `table` | `table` for the one line below, or `json` for the answer as the control plane returns it |

```bash
sudo pqc-netgate ratchet clear
```

```text
the pinned endpoints were forgotten
```

## `report`

Shows what the daemon has seen, grouped. Each row carries the flows, the number that were refused and the number that negotiated a post-quantum key exchange.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--since` | `24h` | How far back to look, written as a duration such as `30m`, `1h` or `24h` |
| `--group-by` | `process` | What to group the rows by: `process`, `sni`, `posture` or `transport` (`tcp` or `quic`) |
| `--format` | `table` | `table` for the columns below, `summary` for the one screen form, or `json` for the answer as the control plane returns it |

```bash
sudo pqc-netgate report --since 24h --group-by sni
```

```text
GROUP                                       FLOWS  BLOCKED      PQC
payments.example                              12     0            12
vault.internal                                 3     1             2
```

With `--format json` you get the rows as JSON objects, each with a `key`, `flows`, `blocked` and `pqc` field, and either a `processes` or an `snis` field naming the other side of the flow:

```bash
sudo pqc-netgate report --since 1h --group-by sni --format json
```

```json
{
  "ok": true,
  "data": [
    {
      "blocked": 0,
      "flows": 12,
      "key": "payments.example",
      "pqc": 12
    }
  ]
}
```

Rows grouped by process carry an `snis` field naming the server names they reached, and rows grouped by server name carry a `processes` field naming the local programs. Both list up to five names and add `...` when there are more. Rows grouped by posture carry neither. A connection whose program cannot be resolved is grouped under the key `unknown`.

A duration that cannot be read is ignored, and the daemon falls back to the last 24 hours. Durations are the ones Go understands, so `24h` works and `7d` does not.

### The summary form

`--format summary` is the one screen form. It is for a person who has to decide what to fix first, and it counts connections rather than handshake messages, so that a connection seen from both ends is counted once.

```bash
sudo pqc-netgate report --since 24h --format summary
```

```text
window:                         2026-12-10T18:11:24Z to 2026-12-11T18:11:24Z (24h)
flows seen:                     128
flows allowed:                  124
flows blocked:                  4
flows shed:                     0
classical only flows:           20
pqc offered, answered classical: 5
post-quantum flows:             91
offers with no answer seen:     0
pinned endpoints:               12
parse errors:                   0
events dropped:                 0
connections not tracked:        0
policy age:                     3h12m4s

top programs by classical flows
PROGRAM                  UNIT              CLASSICAL    FLOWS
curl                     web.service              12       40
wget                     batch.service             8       20

blast radius
PROGRAM                  UNIT             DESTINATIONS    FLOWS
curl                     web.service               6       40
wget                     batch.service             4       20

coverage
  platform:        linux/amd64
  interception:    complete on this host
  sees:            the daemon reads the handshake and never the traffic, so it knows the cryptography that was agreed and not the content
  does not count:  a connection that makes no handshake is not counted
  surface:         the TLS handshakes this host made
  does not cover:  the code, the data at rest, the certificates behind the servers, the appliances
  window:          2026-12-10T18:11:24Z to 2026-12-11T18:11:24Z
```

| Line | What it counts |
| --- | --- |
| `window` | The period the figures cover |
| `flows seen` | The connections the daemon judged in that period |
| `flows allowed` | The connections that were let through |
| `flows blocked` | The connections the policy refused |
| `flows shed` | The connections that were let through because the daemon could not keep up |
| `classical only flows` | The connections that never offered a post-quantum key exchange |
| `pqc offered, answered classical` | The connections that offered a post-quantum key exchange and were answered with a classical one |
| `post-quantum flows` | The connections that negotiated a post-quantum key exchange |
| `offers with no answer seen` | The connections that offered a post-quantum key exchange where no answer was seen |
| `pinned endpoints` | The endpoints that are pinned |
| `parse errors` | The payloads the parser could not read, since the daemon started |
| `events dropped` | The events the writer could not store, since the daemon started |
| `connections not tracked` | The connections that arrived while the connection table was full, since the daemon started |
| `policy age` | How long the running policy has been in force |

The two lists under the figures are the ones a planner needs. The first names the five local programs with the most classical flows, and the second says how many distinct destinations each program talked to, which is how much of the estate one program touches.

The coverage block at the end says what the daemon saw and what it did not. It is described in [For approvers](for-approvers.md).

### What is new

`report --new` lists each program's first connection to a destination, leaving
out everything seen during the learning period (`first_seen_learning` in the
policy, seven days by default).

```sh
sudo pqc-netgate report --new --since 24h
```

## `events`

```sh
sudo pqc-netgate events --since 1h
sudo pqc-netgate events --follow --blocked
sudo pqc-netgate events --since 7d --process curl --host payments.example
```

| Flag | What it does |
| --- | --- |
| `--since` | How far back to look. Default `1h` |
| `--follow`, `-f` | Keep printing events as they happen |
| `--blocked` | Only refused connections |
| `--process` | Only programs whose path contains this |
| `--host` | Only servers whose name contains this, or with this address |
| `--posture` | Only one posture, such as `CLIENT_CLASSICAL_ONLY` |
| `--transport` | `tcp` or `quic` |
| `--json` | One JSON object per line, as in `events.jsonl` |

## `why`

Give a server name or an address. The answer is about the last refused
connection to it, or the last connection if none was refused: which program,
what it offered, what the server answered, which rules matched, and the policy
change that would allow it.

```sh
sudo pqc-netgate why payments.example
```

## `simulate`

`simulate` judges recorded connections again, under another mode or another
policy file, and lists what would have been refused. It changes nothing.

```sh
sudo pqc-netgate simulate --mode enforce --since 7d
sudo pqc-netgate simulate --config ./candidate.toml --since 30d
```

It can only judge traffic the daemon has recorded. Something that runs once a
quarter will not be in last week's events, and a connection that was refused
at the time has no server answer to judge.

## `dashboard`

```sh
pqc-netgate dashboard
```

It serves a read-only page on a loopback port, with a token that is new each
time, and opens it in your browser. Ctrl+C closes it. To use it without root,
see [Read-only access without root](configuration.md#read-only-access-without-root).
`--no-open` prints the address and does not start a browser.

The overview opens with the share of connections that used post-quantum key
exchange, and splits the rest into programs that never offered it, servers that
answered classically and offers that got no answer. When the daemon has less
history than the period you picked, a note above every page says how much it
has.

The events page lists each connection once, with its server, its posture and the
program that made it. A connection is the program's hello and the server's
reply shown as one row. You can search by program or server, narrow the list to
one posture, or tick "Refused only" to see what was blocked. The page shows the
latest 500 connections and says when there are more.

The programs page groups the connections by program, server or transport.
Copies of one program in different folders are shown as one, and a box lets you
treat them as separate programs. Choosing a program or a server opens its events.

The rules page lists what each handshake is checked against, and how often each
rule matched in the period.

The bill of materials page lists the key exchange, posture, program, server,
TLS version and cipher suite of everything the daemon has seen, with the number
of connections, and a button that downloads the CycloneDX document. The file is named after the host and the date, and it lists program paths and server names, so store it like a log. A key
exchange shown as "TLS 1.2 (key exchange not read)" is a TLS 1.2 handshake,
whose key exchange the daemon does not read. "Resumed session (no key share)" is
a TLS 1.3 handshake whose reply carried no key share, which is what a resumed
session looks like.

## `cbom export`

Exports the cryptographic bill of materials as a CycloneDX 1.6 document. The document lists every cryptographic asset the daemon has seen, with the key exchange group, the TLS version and the number of flows.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--format` | `cyclonedx-json` | `cyclonedx-json` for the document itself, `json` for the answer as the control plane returns it, or `table` for a short summary |
| `--out` | the standard output | The file to write the document to, written with mode `0600` |

```bash
sudo pqc-netgate cbom export --out /root/cbom.json
```

Without `--out` the document is printed. It looks like this when the daemon has not seen a handshake yet:

```json
{
  "bomFormat": "CycloneDX",
  "components": [],
  "metadata": {
    "component": {
      "bom-ref": "pqc-netgate",
      "name": "pqc-netgate",
      "properties": [
        {
          "name": "pqc-netgate:coverage:interception_complete",
          "value": "true"
        },
        {
          "name": "pqc-netgate:coverage:flows_seen",
          "value": "0"
        },
        {
          "name": "pqc-netgate:surface",
          "value": "the TLS handshakes this host made"
        },
        {
          "name": "pqc-netgate:surface:not_covered",
          "value": "the code, the data at rest, the certificates behind the servers, the appliances"
        }
      ],
      "type": "application",
      "version": "1.0.0"
    },
    "timestamp": "2026-12-11T18:11:24Z",
    "tools": [
      {
        "name": "pqc-netgate",
        "vendor": "pqc-netgate",
        "version": "1.0.0"
      }
    ]
  },
  "serialNumber": "urn:uuid:2f24320e-05cb-d509-2f24-320e05cbd509",
  "specVersion": "1.6",
  "version": 1
}
```

The `components` array holds one entry per cryptographic asset the daemon has seen. The key exchange group is the component's `name`, the TLS version and cipher suite are in its `cryptoProperties`, and the number of flows is in its `properties`. The fields are described in [the evidence guide](pqc-compliance-guide.md#how-to-read-an-export).

The `properties` of the metadata's component carry the coverage block and the surface the document was taken from, so that a document handed to an assessor says what it covers. The properties are named `pqc-netgate:coverage:...` and `pqc-netgate:surface`, and the notes carry the statements in words. The coverage block is described in [For approvers](for-approvers.md).

With `--format table` the command prints a short summary instead of the document:

```bash
sudo pqc-netgate cbom export --format table
```

```text
produced:     2026-12-11T18:11:24Z
components:   0
surface:      the TLS handshakes this host made
interception: complete on this host
```

## `probe`

Dials an endpoint and reports what was negotiated. It needs neither root nor a running daemon, and it does not need a firewall rule, because it makes the connection itself.

| Flag | Default | What it does |
| --- | --- | --- |
| `--expect-pqc` | off | Fail unless the endpoint negotiates a post-quantum key exchange |
| `--timeout` | `5s` | How long the whole handshake may take |
| `--insecure` | off | Do not verify the server's certificate |
| `--format` | `table` | `table` for the lines below, or `json` for the answer as the control plane returns it |

The argument is one address in the form `host:port`. The flags may be written before or after the address:

```bash
pqc-netgate probe --timeout 10s example.com:443
```

```text
endpoint:        example.com:443
address:         172.66.147.243:443
tls version:     TLS1.3
post-quantum:    true
key exchange:    X25519MLKEM768
offered groups:  X25519MLKEM768, X25519, SecP256r1
posture:         PQC_NEGOTIATED
```

The output fields are:

| Field | What it holds |
| --- | --- |
| `endpoint` | The address you asked for |
| `address` | The address the connection actually reached |
| `tls version` | The protocol version that was negotiated, for example `TLS1.3` |
| `post-quantum` | Whether a post-quantum key exchange was negotiated |
| `key exchange` | The group the server chose |
| `offered groups` | The groups the client offered, in the order it offered them |
| `posture` | The classification of the handshake |
| `error` | The reason the handshake did not complete, when it did not |

With `--expect-pqc` the command exits with status 1 unless the endpoint negotiated a post-quantum key exchange, which makes it usable as a check in an automated pipeline. An endpoint that could not be reached exits with status 3 instead.

```bash
pqc-netgate probe --expect-pqc payments.example:443
```

Without `--expect-pqc` a failed handshake is reported in the `error` line and the command still exits with status 0.

With `--format json` the answer carries the same fields, and says whether the endpoint was reached at all:

```bash
pqc-netgate probe --format json payments.example:443
```

```json
{
  "ok": true,
  "data": {
    "address": "172.66.147.243:443",
    "endpoint": "payments.example:443",
    "key_exchange": "X25519MLKEM768",
    "offered_groups": [
      "X25519MLKEM768",
      "X25519",
      "SecP256r1"
    ],
    "post_quantum": true,
    "posture": "PQC_NEGOTIATED",
    "reachable": true,
    "tls_version": "TLS1.3"
  }
}
```

## `stats`

Shows the daemon's running totals.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line talks to |
| `--format` | `table` | `table` for the counters below, or `json` for the answer as the control plane returns it |

```bash
sudo pqc-netgate stats
```

```text
flows_seen       128
flows_allowed    124
flows_blocked      4
flows_shed         0
pqc_flows        91
events_written  128
events_dropped    0
parse_errors      0
policy_reloads    1
```

```bash
sudo pqc-netgate stats --format json
```

```json
{
  "ok": true,
  "data": {
    "events_dropped": 0,
    "events_written": 128,
    "flows_allowed": 124,
    "flows_blocked": 4,
    "flows_seen": 128,
    "flows_shed": 0,
    "parse_errors": 0,
    "policy_reloads": 1,
    "pqc_flows": 91
  }
}
```

| Field | What it counts |
| --- | --- |
| `flows_seen` | Connections whose handshake the engine has judged. The two hellos of a connection count once |
| `flows_allowed` | Handshakes that were let through |
| `flows_blocked` | Handshakes that were refused |
| `flows_shed` | Handshakes that were let through because the daemon could not keep up |
| `pqc_flows` | Handshakes that negotiated a post-quantum key exchange |
| `events_dropped` | Events the writer could not store |
| `events_written` | Events the writer stored |
| `parse_errors` | Payloads that were not a handshake the parser understood |
| `policy_reloads` | Policy reloads that succeeded |

## `doctor`

Checks that this host can run the daemon, and whether it is running. It needs neither root nor a running daemon, so it is safe to run anywhere.

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command line looks for |
| `--format` | `table` | `table` for the lines below, or `json` for the answer as the control plane returns it |

```bash
sudo pqc-netgate doctor
```

```text
platform:        linux/amd64
go version:      go1.26.0
daemon socket:   /run/pqc-netgate/control.sock
daemon:          running
                 privileges:     root, the nftables interceptor is available
                 netfilter queue: loaded
                 interceptor:    nftables and a netfilter queue

The exit codes are:
  0  the command ran and the answer is good
  1  the command ran and the answer is negative
  2  the command was used wrongly
  3  the daemon or the endpoint could not be reached
```

| Line | What it means |
| --- | --- |
| `platform` | The operating system and architecture the binary was built for |
| `go version` | The Go runtime the binary carries |
| `daemon socket` | The socket the command line will talk to |
| `daemon` | `running` when the daemon answers on the socket, `not responding` when it is there and does not answer within two seconds, `not running` when nothing is listening. If the account may not open the socket, the line says so |
| `privileges` | Whether the platform's interceptor is available, which needs root on Linux and the rights of an administrator on Windows |
| `netfilter queue` | Whether the `nfnetlink_queue` kernel module is loaded. The line is Linux only |
| `interceptor` | Which interceptor this platform provides |
| `fail closed` | With a daemon running and a zone that sets `on_failure = "block"`: whether the zone is held, so that a connection to it stays closed if the daemon stops working, or why it is not. The line is absent when no zone asks for it |

On Windows the `interceptor` line reads "interceptor: WinDivert, which holds the opening segment of each hello until the policy has decided". On macOS it reads "interceptor: packet capture through /dev/bpf, which reads and reports the handshakes and cannot refuse one". With a daemon running, `doctor` also prints `enforcement: none` there.

With `--format json` the answer carries the same facts and the exit code table:

```bash
sudo pqc-netgate doctor --format json
```

```json
{
  "ok": true,
  "data": {
    "control_socket": "/run/pqc-netgate/control.sock",
    "daemon": "running",
    "daemon_running": true,
    "details": [
      "privileges:     root, the nftables interceptor is available",
      "netfilter queue: loaded",
      "interceptor:    nftables and a netfilter queue"
    ],
    "exit_codes": [
      {
        "code": 0,
        "meaning": "the command ran and the answer is good"
      },
      {
        "code": 1,
        "meaning": "the command ran and the answer is negative"
      },
      {
        "code": 2,
        "meaning": "the command was used wrongly"
      },
      {
        "code": 3,
        "meaning": "the daemon or the endpoint could not be reached"
      }
    ],
    "go_version": "go1.26.0",
    "platform": "linux/amd64"
  }
}
```

## `release`

Removes the firewall rules that a stopped daemon leaves behind. A zone that sets `on_failure = "block"` stays closed while no daemon runs, whether the daemon was stopped, killed or crashed, so this is how those addresses are opened without starting a daemon. It is needed only when such a zone is in the policy. See [Strict zones](configuration.md#strict-zones).

| Flag | Default | What it does |
| --- | --- | --- |
| `--control-socket` | `/run/pqc-netgate/control.sock` | The socket the command looks for a daemon on |
| `--force` | off | Removes the rules even though a daemon answers |

```bash
sudo pqc-netgate release
```

On Linux it removes the nftables table `pqc_netgate`, and needs root. On Windows it removes the filters, the sublayer and the provider that the daemon put in the Windows Filtering Platform, and needs an elevated prompt. On macOS there is nothing to remove. The command refuses while a daemon answers, because the daemon would lose its rules; stop the service first, or pass `--force`. Removing what is not there is not an error.

## How the command line talks to the daemon

The commands that need a running daemon write one JSON object to the control socket and read one JSON object back.

![Command line and control plane](../diagrams/cli-control-plane.png)

The socket is a Unix domain socket, a local file. On Linux the default path is `/run/pqc-netgate/control.sock`. On macOS, which has no `/run`, it is `/var/run/pqc-netgate/control.sock`. On Windows it is `%PROGRAMDATA%\pqc-netgate\control.sock`. The daemon creates it with mode `0600`, so only the user that owns it can talk to it.

Every command that talks to the daemon takes `--control-socket`, so you can point it at a socket in another location.

### When no daemon is running

The command line cannot find the socket and stops with status 3 and a message that names the path it tried:

```text
pqc-netgate: cannot reach the daemon on /run/pqc-netgate/control.sock: dial unix /run/pqc-netgate/control.sock: connect: no such file or directory
```

`doctor` is the command to run first, because it tells you whether the daemon is running and where its socket is, and it never fails on that account.

### The requests the daemon answers

Each command maps to one request on the socket. The names are useful if you want to talk to the daemon from something other than this command line.

| Request | What it returns or changes | The command that sends it |
| --- | --- | --- |
| `status` | The version, the mode, the number of zones, the uptime and the name of the host, and whether the zones that fail closed are held | none, the command line has no subcommand for it |
| `stats` | The counter snapshot | `stats` |
| `mode.get` | The global mode | `mode get` |
| `mode.set` | The global mode, changed | `mode set` |
| `policy.reload` | The policy compiled and loaded again, or the error that stopped it | `policy reload` |
| `ratchet.list` | The pinned endpoints | `ratchet list` |
| `ratchet.export` | The pinned endpoints | `ratchet export` |
| `ratchet.clear` | Every pin, forgotten | `ratchet clear` |
| `ratchet.forget` | The pins for one name or address, forgotten | `ratchet forget` |
| `events` | Recorded events, filtered | `events` |
| `why` | The last connection to a server, explained | `why` |
| `simulate` | What a mode or policy would have refused | `simulate` |
| `rules.list` | The rule set in force | `dashboard` |
| `report.new` | First connections by program and destination | `report --new` |
| `report` | The report, grouped | `report` |
| `report.summary` | The summary of the window, with the coverage block | `report --format summary` |
| `cbom.export` | The CycloneDX document, with the coverage block | `cbom export` |

A request that the daemon does not know comes back with `ok` set to false and the name of the unknown command in the error.

## Exit codes

Every command stops with one of four codes, and the code says what kind of answer it got.

| Code | What it means |
| --- | --- |
| `0` | The command ran and the answer is good |
| `1` | The command ran and the answer is negative: the policy is invalid, the endpoint did not negotiate a post-quantum key exchange, or a flow would have been blocked |
| `2` | The command was used wrongly: an unknown flag, a missing argument, a format the command does not know |
| `3` | The daemon or the endpoint could not be reached |

The same four codes apply to every command, so a pipeline can tell the failures apart without reading the output. The command prints the reason on the standard error, prefixed with `pqc-netgate:`, and the JSON form carries the same reason in its `error` field.

```bash
pqc-netgate probe --expect-pqc payments.example:443 --format json > answer.json
case $? in
  0) echo "the endpoint negotiated a post-quantum key exchange" ;;
  1) echo "the endpoint answered without a post-quantum key exchange" ;;
  2) echo "the command was used wrongly" ;;
  3) echo "the endpoint could not be reached" ;;
esac
```

The table is the one the program carries, so it cannot drift from the code. `pqc-netgate doctor` prints it, and so does `pqc-netgate --help`.

## Diagrams

- Command line and control plane: [image](../diagrams/cli-control-plane.png), [source](../diagrams/cli-control-plane.mmd)
