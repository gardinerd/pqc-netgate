<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Getting started

`pqc-netgate` watches the TLS handshakes a host makes and tells you which ones
used a post-quantum key exchange and which still use a classical one. It reads
the handshake only. It never decrypts traffic, terminates TLS or installs a
certificate.

"Post-quantum" on this page always refers to the key exchange, which is what
protects recorded traffic from being decrypted later. The server's certificate
is a separate question: a connection can use a post-quantum key exchange and
still present an RSA or ECDSA certificate, and `pqc-netgate` does not assess
certificates. See [Limits and bounds](for-approvers.md#limits-and-bounds).

This page takes you from nothing to a running daemon in four steps.

## 1. Ask about an endpoint (no install, no root)

The probe dials an endpoint and reports what was negotiated:

```bash
pqc-netgate probe example.com:443
```

```text
endpoint:        example.com:443
tls version:     TLS1.3
post-quantum:    true
key exchange:    X25519MLKEM768
offered groups:  X25519MLKEM768, X25519, SecP256r1
posture:         PQC_NEGOTIATED
```

`X25519MLKEM768` is a hybrid group: a classical and a post-quantum exchange
run together, so the connection survives either one being broken. Add
`--expect-pqc` and the command exits non-zero when an endpoint is not ready,
which makes it usable in a script.

## 2. Check the host

```bash
pqc-netgate doctor
```

It says whether this host can run the daemon, and whether it is running. On
Linux the lines to read are `privileges` (needs root) and `netfilter queue`
(needs the `nfnetlink_queue` kernel module).

## 3. Run the daemon

Install the package for your platform (see [Platforms](platforms.md)), or try
the demo first. It runs the product in a container and touches nothing on your
host:

```bash
./demo/run-demo.sh --smoke
```

On a Linux host the package installs the service. Start it with the policy
that ships, which only records:

```bash
sudo modprobe nfnetlink_queue
sudo systemctl enable --now pqc-netgate
sudo pqc-netgate doctor
```

## 4. Read what it saw

```bash
sudo pqc-netgate report --since 24h --group-by process
sudo pqc-netgate report --since 24h --group-by sni
sudo pqc-netgate cbom export --out cbom.json
```

`sudo pqc-netgate dashboard` shows the same figures in a read-only page in your
browser. On Windows the tray icon opens it.

The report has one row per group: flows, how many were blocked, and how many
negotiated a post-quantum key exchange. The bill of materials is a CycloneDX
1.6 document for auditors and supply chain reviewers.

## The three modes

You move through them in this order.

![The order the modes are adopted in](../diagrams/modes-adoption-order.png)

| Mode | What it does |
| --- | --- |
| `audit` | Records each handshake it inspects and lets it through. Nothing breaks. Start here, for a full business cycle. |
| `ratchet` | Remembers endpoints that negotiated a post-quantum key exchange and blocks a later fall-back to a classical one. Endpoints that never did post-quantum are left alone. |
| `enforce` | Blocks any handshake that does not negotiate a post-quantum key exchange. |

The diagram has one more step. A zone that uses `enforce` and matches by address can also set `on_failure = "block"` on Linux and Windows, so that those addresses stay closed if the daemon cannot judge a connection, or is not running. It is optional, it suits a short list of addresses, and it is described in [Strict zones](configuration.md#strict-zones).

```bash
sudo pqc-netgate mode set ratchet
sudo pqc-netgate mode get
sudo pqc-netgate ratchet list
```

Do not set `enforce` as the global mode on a host that talks to things you
have not watched. Put it on a **zone** that covers only the destinations that
must be strong, and leave the rest in `ratchet`. Edit
`/etc/pqc-netgate/policy.toml`:

```toml
mode = "ratchet"

[[zones]]
name = "crown-jewels"
action = "enforce"
sni = ["*.gov", "vault.internal"]
```

Then check and load it:

```bash
sudo pqc-netgate policy check --config /etc/pqc-netgate/policy.toml
sudo pqc-netgate policy reload --config /etc/pqc-netgate/policy.toml
```

A zone's action wins over the global mode. A bad file never replaces a good
one: if a reload fails, the running policy stays in force. The full policy
format is in [Configuration](configuration.md).

If the host runs an EDR agent or a log forwarder, start from one of the
ready-made policy files in [Running alongside your EDR](configuration.md#running-alongside-your-edr).

## If it does not behave

| You see | Cause | Fix |
| --- | --- | --- |
| The report is empty, `doctor` says the netfilter queue is not loaded | The kernel module is missing | `sudo modprobe nfnetlink_queue`, then restart the daemon |
| The report is empty, `doctor` says the interceptor is not available | The daemon is not root (Linux) or not an administrator (Windows) | Run the service as root or an administrator |
| The report is empty on macOS, `doctor` says the capture is not available | The daemon cannot read `/dev/bpf` | Run the daemon as root |
| `doctor` says the daemon is not running | The service is stopped | `sudo systemctl start pqc-netgate` |
| A command cannot reach the daemon | Wrong or missing control socket | Pass `--control-socket`, or check `doctor` |
| `policy check` fails | A mistake in the file | The message names the zone and field |

## Glossary

| Term | Meaning |
| --- | --- |
| Hybrid key exchange | A post-quantum and a classical exchange run together, such as X25519MLKEM768 |
| Downgrade | A server that once used a stronger algorithm falling back to a weaker one |
| Pin | An endpoint remembered as having negotiated a post-quantum key exchange |
| Zone | A named group of destinations in the policy, with one action |
| Posture | How a handshake is classified: `PQC_NEGOTIATED`, `PQC_OFFERED`, `PQC_OFFERED_SERVER_CLASSICAL`, `CLIENT_CLASSICAL_ONLY`, `LEGACY_WEAK_TLS` or `UNKNOWN` |
| CBOM | Cryptographic bill of materials |

## Diagrams

- The order the modes are adopted in: [image](../diagrams/modes-adoption-order.png), [source](../diagrams/modes-adoption-order.mmd)
