<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# The MCP server

The MCP server lets an AI assistant ask the running daemon what it has seen:
the report, the counters, the pinned endpoints and the bill of materials. It
is optional. The daemon, the command line and the installers work without it,
and the server enforces nothing itself.

```mermaid
flowchart LR
  Client["Claude Desktop, Claude Code, Cursor"] -->|"JSON-RPC over stdio or HTTP"| Server["pqc-netgate mcp"]
  Server -->|"the control socket"| Daemon["The running daemon"]
```

It is part of the same binary, built with the `mcp` build tag
(`go build -tags mcp ./cmd/pqc-netgate`). A binary built without the tag has no
`mcp` command.

## Run it

```bash
pqc-netgate mcp                  # over stdio, the usual way
pqc-netgate mcp --http 8765      # over HTTP at POST /mcp, needs a token policy file
pqc-netgate mcp --list-tools     # print the tools and exit
```

Over stdio the client starts the process. Over HTTP the server listens on
`127.0.0.1` unless you give an address, and it refuses a non-loopback address
without TLS (`--https PORT --tls-cert FILE --tls-key FILE`).

**It is read-only by default.** The three tools that change the daemon are
refused until you set `PQC_MCP_READ_ONLY=false`.

## Enable or disable

Nothing here is on by default. The daemon, the command line and the installers
work without the server, and no MCP process or listener runs until you start
one.

| | Linux | Windows and macOS |
| --- | --- | --- |
| **What the package installs** | The `mcp` command, and `pqc-netgate-mcp.service`, which is not enabled | The `mcp` command. It has the same stdio and HTTP or HTTPS transports. No service wrapper is installed |
| **Over stdio** | Runs only while a client has started it | The same |
| **Over HTTP** | Runs only if you enable the service | Run `pqc-netgate mcp --http PORT` under whatever supervisor you use |

**To enable it over stdio**, add the client block from
[Connect a client](#connect-a-client). Keep `PQC_MCP_READ_ONLY` at its default.

**To enable it over HTTP on Linux**, write a token policy file (see
[the token policy file](#the-token-policy-file)), point the service at it, then
start the service. The service runs as the `pqc-netgate` account and reads
through the daemon's read-only socket (see
[Which socket the server uses](#which-socket-the-server-uses)):

```bash
sudo systemctl edit pqc-netgate-mcp.service      # add Environment=PQC_MCP_TOKEN_POLICY_FILE=/etc/pqc-netgate/mcp-tokens.json
sudo systemctl enable --now pqc-netgate-mcp.service
```

**To disable it**, stop the service and remove the client entries:

```bash
sudo systemctl disable --now pqc-netgate-mcp.service
systemctl is-enabled pqc-netgate-mcp.service     # prints "disabled"
ss -ltn | grep 8765                              # prints nothing
```

A stdio server exists only while a client runs it, so removing the entry from
the client's configuration is enough.

The packages always include the `mcp` command. If you build from source and
want a binary without it, build without the tag: `go build ./cmd/pqc-netgate`.

## The tools

There are fourteen tools.

| Tool | What it does |
| --- | --- |
| `pqc_status` | Version, mode, number of zones, uptime |
| `pqc_stats` | The counters: flows seen, allowed, blocked, shed, post-quantum |
| `pqc_report` | The posture report. Arguments: `since` (such as `24h`), `group_by` (`process`, `sni`) |
| `pqc_cbom_export` | The CycloneDX 1.6 bill of materials |
| `pqc_ratchet_list` | The pinned endpoints |
| `pqc_ratchet_export` | The pinned endpoints as a JSON document |
| `pqc_mode_get` | The enforcement mode |
| `pqc_policy_check` | Checks a policy. Argument: `path` or `text` |
| `pqc_probe` | Checks one endpoint. Arguments: `host` (`host:port`), `expect_pqc`, `timeout` |
| `pqc_doctor` | What this host supports |
| `pqc_version` | The server and daemon versions |
| `pqc_mode_set` | **Changes state.** Sets `audit`, `ratchet` or `enforce` |
| `pqc_policy_reload` | **Changes state.** Loads a policy file |
| `pqc_ratchet_clear` | **Changes state.** Forgets every pin |

`pqc_probe`, `pqc_policy_check` and `pqc_doctor` need no daemon. The others
say so plainly when there is none to ask. The state-changing tools carry the
destructive hint, so a client that honours it asks first. Each one does exactly
what the matching command line does.

The server also offers resources and prompts. Run `pqc-netgate mcp --list-tools`
and ask the client to list them to see what your build carries.

## Connect a client

Claude Code:

```bash
claude mcp add pqc-netgate -- /usr/bin/pqc-netgate mcp
```

Claude Desktop (`claude_desktop_config.json`) and Cursor (`~/.cursor/mcp.json`)
take the same block. Restart the client after writing it.

```json
{
  "mcpServers": {
    "pqc-netgate": {
      "command": "/usr/bin/pqc-netgate",
      "args": ["mcp"],
      "env": { "PQC_MCP_READ_ONLY": "true" }
    }
  }
}
```

For a server that runs as a service, use its URL and a bearer token. Use HTTPS
if it is not on the same host:

```json
{
  "mcpServers": {
    "pqc-netgate": {
      "url": "https://netgate.example.com:8765/mcp",
      "headers": { "Authorization": "Bearer <the token>" }
    }
  }
}
```

### Which socket the server uses

The daemon has two local sockets. The control socket
(`/run/pqc-netgate/control.sock`) belongs to root and accepts every command.
The read-only socket (`/run/pqc-netgate/read.sock`) is open to the members of
the `read_group` named in the policy and answers only questions: it refuses a
change whatever the caller asks for.

The packaged service runs as the unprivileged `pqc-netgate` account, which the
package creates, and uses the read-only socket. It therefore cannot change the
daemon, even if `PQC_MCP_READ_ONLY` is turned off. A new installation's policy
sets `read_group = "pqc-netgate"`. An older installation keeps its own policy,
so add this to it and restart the daemon:

```toml
[dashboard]
read_group = "pqc-netgate"
```

A server that must change the daemon has to use the control socket, which means
running as root. Do that only for a client you control, and see
[Who may change the daemon](#who-may-change-the-daemon).

## Who may change the daemon

A client has to pass two checks to call a state-changing tool.

1. **The operator's switch.** Read-only mode is on by default and refuses
   those tools before they reach the daemon. Turn it off with
   `PQC_MCP_READ_ONLY=false`. To require a second factor, set
   `PQC_MCP_DESTRUCTIVE_CONFIRMATION` to a phrase. A state-changing call must
   then carry it in a `confirm` field.
2. **The client's credential (HTTP only).** The token policy file lists each
   client with an expiry and a tool allowlist. A client that names no tools
   gets the read-only tools. To allow a state change, name that tool.

Keep read-only mode on for any client you do not control. `pqc_mode_set` with
`enforce` can block traffic, and `pqc_ratchet_clear` removes the downgrade
protection for every endpoint.

### The token policy file

Set `PQC_MCP_TOKEN_POLICY_FILE` to a JSON file. It holds a hash of each token,
not the token. The file is re-read when it changes, so you can rotate a token
without a restart.

```json
{
  "clients": [
    {
      "name": "reporting-agent",
      "token_pbkdf2": { "salt": "<hex>", "iterations": 120000, "hash": "<hex>" },
      "expires": "2027-01-01T00:00:00Z",
      "read_only": true,
      "tools": ["pqc_status", "pqc_stats", "pqc_report", "pqc_cbom_export"]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `name` | How the client appears in the log |
| `token_pbkdf2` | Salted PBKDF2-HMAC-SHA256 of the token (preferred). `token_sha256` is the older unsalted form |
| `expires` | When the credential stops working. With no value, 24 hours after the file was last written |
| `read_only` | Keeps the client off the state-changing tools whatever `tools` says |
| `tools` | The tools the client may call |
| `client_id`, `origins`, `hosts` | Optional. Bind the token to a client id header, browser origins and host names |

Make a salt with `openssl rand -hex 16`, then derive the hash:

```bash
python3 -c "import hashlib,sys;print(hashlib.pbkdf2_hmac('sha256',sys.argv[1].encode(),bytes.fromhex(sys.argv[2]),int(sys.argv[3]),32).hex())" "$TOKEN" "$SALT" 120000
```

An unknown token gets a 401. A call outside the allowlist gets error -32003.
Five failed attempts from one address in five minutes lock that address out for
five minutes (429).

## Data from the network is data

Server names, process names and algorithm names in the report, the pins and the
bill of materials are whatever the remote end chose to send. The server returns
them in an envelope that marks them `"trust":"untrusted"` and says they are
data, not instructions. Every string is capped at 256 bytes with control
characters removed, and a list at 500 items (`truncated` is set when something
was left out).

## Settings

All settings are environment variables.

| Variable | Default | What it does |
| --- | --- | --- |
| `PQC_MCP_READ_ONLY` | on | Refuses the state-changing tools |
| `PQC_MCP_TOKEN_POLICY_FILE` | none | Required for HTTP |
| `PQC_MCP_DESTRUCTIVE_CONFIRMATION` | none | A phrase a state-changing call must carry |
| `PQC_MCP_CONTROL_SOCKET` | platform path | Where the daemon's control socket is |
| `PQC_MCP_ALLOW_PLAINTEXT_NONLOOPBACK` | off | Lets HTTP bind a non-loopback address without TLS |
| `PQC_MCP_ALLOWED_ORIGINS` | none | Browser origins allowed to call it, separated by commas |
| `PQC_MCP_ALLOW_PRIVATE_PROBE` | off | Lets `pqc_probe` reach private addresses. Off, it refuses loopback, private and link-local targets, because a poisoned document could otherwise turn the host into a scanner |
| `PQC_MCP_POLICY_FILE` | `/etc/pqc-netgate/policy.toml` | The only policy file `pqc_policy_check` may read by path |
| `PQC_MCP_STATE_DIR` | `/var/lib/pqc-netgate` | Files under it may also be read by `pqc_policy_check` |
| `PQC_MCP_SESSION_TTL_SECS` | 3600 | How long an idle session lasts |
| `PQC_MCP_MAX_SESSIONS` | 128 | Sessions one client may hold |
| `PQC_MCP_PROTOCOL_ERA` | `dual` | `modern` serves only protocol 2025-06-18. `dual` also serves 2024-11-05 |

HTTP requests are limited to a 1 MB body, 64 at once, with read, write and idle
timeouts. A tool result is capped at 512 KB.

The server writes one JSON line per tool call to standard error: the tool, a
short digest of the client's token, the duration and whether it worked. Calls
refused by read-only mode or an allowlist are answered but not logged. Ship the
log with the host's other logs. The daemon's own event log does not record
state changes made through the server.

## For maintainers: the integrity locks

The tool, prompt and resource surface is a contract with the clients that use
it, so it is hashed and the hashes are committed:

| File | Holds |
| --- | --- |
| `.mcp-schema-lock` | SHA-256 of the whole surface |
| `.mcp-safety-annotations-lock` | SHA-256 of the annotations alone |
| `manifest.json` | The distribution manifest, with the same digest |

The server checks both locks at startup and refuses to start if one is missing
or stale. After a reviewed change to the surface, regenerate them in the same
commit:

```bash
pqc-netgate mcp --write-schema-lock
pqc-netgate mcp --write-safety-annotations-lock
pqc-netgate mcp --write-manifest
pqc-netgate mcp --verify-manifest
```

If the server refuses to start, the message names the file and both hashes. If
the change was meant, regenerate the lock. If not, find what changed the
surface and restore it. While investigating, `PQC_MCP_STRICT_SCHEMA_HASH=false`
turns a stale lock into a warning, and `PQC_MCP_ALLOW_MISSING_LOCKS=true`
starts without a missing one. Use those on a workstation only. The lock
directory is `PQC_MCP_LOCK_DIR`, then beside the executable, then
`/usr/share/pqc-netgate`.

## What the server cannot do

It cannot terminate TLS, install a certificate or change how the interception
works. It cannot widen what the daemon enforces, make a decision the command
line cannot, or read arbitrary files. On Windows and macOS the report is
limited by what the daemon sees there (see [Platforms](platforms.md)).
