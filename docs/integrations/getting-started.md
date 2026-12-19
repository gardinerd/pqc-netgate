![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../../pqc-netgate.jpg)

# Sending pqc-netgate events to your SIEM or EDR

pqc-netgate records what cryptography each program on a host negotiated, and
what it refused. It does not detect malware or respond to incidents. This page
is about getting its records into a system that does.

## What is emitted

One JSON object per line. There are two kinds.

A line about a connection:

```json
{"schema":1,"time":"2026-12-17T06:08:39Z","direction":"inbound","src_ip":"203.0.113.7","src_port":443,"dst_ip":"192.0.2.10","dst_port":51234,"sni":"payments.example","posture":"PQC_OFFERED_SERVER_CLASSICAL","key_exchange_group":"X25519","tls_version":"TLS1.3","action":"enforce","verdict":"drop","reason":"PQC_NOT_NEGOTIATED","process":"/usr/bin/curl","pid":4121,"host_id":"9f2c..."}
```

A line about the daemon itself, with no addresses:

```json
{"schema":1,"time":"2026-12-17T06:08:35Z","verdict":"mode-set","action":"enforce","reason":"the enforcement mode was changed from audit to enforce","host_id":"9f2c..."}
```

A connection usually produces two lines: what the client offered
(`outbound`) and what the server answered (`inbound`).

## Fields

`schema` is `1`. It changes only if a field is removed or changes its meaning.
New fields can appear without it changing, so ignore fields you do not know.

| Field | Meaning | ECS field |
| --- | --- | --- |
| `time` | When, in UTC | `@timestamp` |
| `direction` | `outbound` for the client's message, `inbound` for the server's | `network.direction` |
| `src_ip`, `src_port` | Source of the message | `source.ip`, `source.port` |
| `dst_ip`, `dst_port` | Destination of the message | `destination.ip`, `destination.port` |
| `transport` | `quic`, or absent for TCP | `network.transport` |
| `protocol` | `ssh`, `smtp`, `imap`, `postgres`, `dot`, `doq`, or absent for plain TLS and QUIC | `network.protocol` |
| `sni` | Server name the client asked for | `tls.client.server_name` |
| `posture` | How the key exchange was classified | custom |
| `key_exchange_group` | Group or SSH method offered or agreed | `tls.curve` |
| `tls_version` | Negotiated version | `tls.version` |
| `cipher_suite` | Negotiated cipher suite | `tls.cipher` |
| `verdict` | `accept`, `mark` (allowed, inspection finished), `drop` (refused), `shed` (allowed unjudged), or the name of a daemon event | `event.action` |
| `reason` | Why, as a stable code for connections and as text for daemon events | `event.reason` |
| `action`, `zone` | The policy action and zone that applied | custom |
| `score`, `rules` | Rule score and the rule numbers that matched | `event.risk_score`, `rule.id` |
| `process`, `pid`, `unit` | Local program, when it could be identified | `process.executable`, `process.pid`, custom |
| `software` | Software named in an SSH banner | custom |
| `first_seen` | `true` on a program's first connection to a destination | custom |
| `security_tool` | On a refusal, the security product the connection appears to belong to | custom |
| `host_id` | Random id of the host that wrote the line | `host.id` |
| `policy`, `rules_hash` | SHA-256 of the policy file and of the rule set in force | custom |
| `replay` | Handshake details that `pqc-netgate simulate` uses. Not intended for collection | drop it |

## Where the file is

| Platform | Path |
| --- | --- |
| Linux | `/var/lib/pqc-netgate/events.jsonl` |
| Windows | `%PROGRAMDATA%\pqc-netgate\state\events.jsonl` |

The file is readable only by the account the daemon runs as. It is rotated by
rename to `events.jsonl.1`, at 256 MB unless `max_size` says otherwise, so use
a collector that follows a file name and reopens it.

## Ways to collect it

1. **Tail the file.** Point your agent at the path above as newline-delimited
   JSON. This needs no configuration in pqc-netgate. See the
   [Wazuh](wazuh.md) and [Elastic](elastic.md) guides for worked examples.
2. **journald or syslog.** Set `forward = ["journald"]` or `["syslog"]` under
   `[logging]`. journald entries carry `PQC_VERDICT`, `PQC_REASON`,
   `PQC_PROCESS` and similar fields; syslog messages carry the JSON.
3. **Windows Event Log.** Set `forward = ["eventlog"]`. Source `pqc-netgate`;
   event IDs 1000 allowed, 1001 refused, 1002 unjudged, 1003 daemon event,
   1101 to 1104 alerts (refused, downgrade, first seen, degraded).
4. **Webhook.** Set `webhook` under `[alerts]` to receive alerts only.

The options are described in [Configuring pqc-netgate](../configuration.md#logging).

## Searches worth having

| Question | Filter |
| --- | --- |
| What was refused? | `verdict: drop` |
| Did a server stop doing post-quantum? | `reason: PQC_DOWNGRADE_BLOCKED` |
| Did a mail or database server stop offering TLS? | `reason: STARTTLS_STRIPPED` |
| Which programs still need upgrading? | `posture: CLIENT_CLASSICAL_ONLY`, grouped by `process` |
| Was enforcement turned off? | `verdict: mode-set` or `verdict: policy-reloaded` |
| Is the daemon keeping up? | `verdict: shed` |
