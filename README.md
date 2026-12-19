<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](pqc-netgate.jpg)

# pqc-netgate

**See which programs on a host use post-quantum key exchange, catch the
connections that slip back to classical, and export the inventory in a
standard format.**

[![Build and test](https://github.com/gardinerd/pqc-netgate/actions/workflows/build-test.yml/badge.svg?branch=main)](https://github.com/gardinerd/pqc-netgate/actions/workflows/build-test.yml)
[![Release](https://github.com/gardinerd/pqc-netgate/actions/workflows/releases.yml/badge.svg)](https://github.com/gardinerd/pqc-netgate/actions/workflows/releases.yml)
[![Go version](https://img.shields.io/badge/go-1.26%2B-00ADD8?logo=go)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Upgrading to OpenSSL 3.5 or a new OpenSSH doesn't tell you that your
connections use post-quantum key exchange. If the other end, a proxy or an old
library doesn't support it, the connection falls back to a classical exchange
and still works, so nobody notices. Standards such as NIST IR 8547 and NSA's
CNSA 2.0 set out when classical key exchange is to be retired, and a migration
plan needs a record of what each host actually negotiates. The
[evidence guide](docs/pqc-compliance-guide.md) lists what each standard asks
for and what this tool can show.

`pqc-netgate` watches the TLS handshakes a host makes, over TCP and over QUIC
(HTTP/3), and reports which key exchange each one used and which program made
it. It reads only the handshake. It does not decrypt your traffic, terminate
TLS or install a certificate.

## What you do with it

1. **Inventory your exposure.** See which programs use post-quantum key
   exchange and which are still classical. `monitor` and `audit` modes block
   nothing.
2. **Assess the impact.** Find out what would break before you require
   anything: `pqc-netgate simulate --mode enforce --since 7d`
3. **Prevent regression.** Once a server has negotiated post-quantum key
   exchange, `ratchet` mode blocks it from falling back to classical.
4. **Enforce where it matters.** Require post-quantum key exchange for your
   most sensitive systems, such as your identity provider or key vault, using
   an `enforce` zone. Leave the rest in `audit`.

`enforce` refuses every handshake the daemon judges to be classical. A
handshake the daemon cannot judge is allowed and counted, and the report says
how many connections were judged and how many were not. On Linux and Windows, a zone that
matches by address can ask for the opposite with `on_failure = "block"`, as
described in [Strict zones](docs/configuration.md#strict-zones).

When a connection is blocked, `pqc-netgate why <server>` explains why. The
inventory exports as a cryptographic bill of materials in
[CycloneDX](https://cyclonedx.org/) 1.6 format, so it can go into the tools you
already use for software and asset inventory.

## Limits and bounds

| | In scope | Out of scope |
| --- | --- | --- |
| **Cryptography** | Key exchange | Certificates and signatures |
| **Traffic** | TLS and QUIC on ports 443 and 8443 by default. The policy can add ports, and on Linux can turn on SSH, and SMTP, IMAP and PostgreSQL with STARTTLS | Ports that are not inspected, connections from inside bridged containers |
| **Depth** | The handshake | Payloads, data at rest |
| **Evidence** | What this host was observed negotiating | What is installed or configured but never used |
| **Enforcement** | Linux, and Windows on x64 | macOS, which reads and reports but cannot refuse a connection |
| **Failure** | Fails open by default: a connection the daemon cannot judge is allowed and counted, in `ratchet` and `enforce` alike. A zone that is `enforce`, matches by address and sets `on_failure = "block"` fails closed for those addresses on Linux and Windows, and a `ratchet` zone that does so on Linux fails closed for the addresses that have a pin | A guarantee that all traffic is post-quantum, or that a `ratchet` zone holds for an endpoint it has not pinned |

The full version is in [For approvers](docs/for-approvers.md#limits-and-bounds).

## Try it

No install and no daemon are needed to ask about an endpoint:

```bash
pqc-netgate probe pq.cloudflareresearch.com:443 --expect-pqc
pqc-netgate doctor
```

With the daemon running:

```bash
sudo pqc-netgate events --follow
sudo pqc-netgate report --since 24h --group-by process
sudo pqc-netgate dashboard
sudo pqc-netgate cbom export --out cbom.json
```

`dashboard` opens a read-only page in your browser. On Windows the tray icon
opens the same page in a window of its own. This one is from a Windows 11
computer in audit mode.

The overview counts the connections the host made and sorts them into four
groups: those that used post-quantum key exchange, those where the program
offered it and the server answered classically, those where no reply was
recorded, and those where the program offered only classical cryptography:

![The overview of the dashboard on Windows 11: the share of connections that used post-quantum key exchange, the four groups they fall into, what was done with them and the state of the daemon](docs/dashboard/pqc-netgate-win11-view-1.jpg)

The other pages list each connection once, with its server, posture and the
program that made it, group the connections by program, server or transport,
show the rules and how often each matched, and offer the bill of materials as a
download.

To see the whole thing work in a container, without touching your host:

```bash
./demo/run-demo.sh --smoke
```

## Install

| Platform | Package | What it does |
| --- | --- | --- |
| Linux | `.rpm`, `.deb` | Sees, reports and blocks |
| Windows (x64) | `.msi` | Sees, reports and blocks |
| macOS | `.pkg` | Sees and reports. Cannot block |

```bash
sudo dnf install ./pqc-netgate_1.0.0_linux_amd64.rpm    # RHEL, Rocky, Alma
sudo apt install ./pqc-netgate_1.0.0_linux_amd64.deb    # Debian, Ubuntu
```

Linux needs root and the `nfnetlink_queue` kernel module. The daemon fails
open: if it cannot decide, the connection is allowed. Details for each
platform are in [Platforms](docs/platforms.md).

## Documentation

- [Getting started](docs/getting-started.md): from the demo to a running daemon
- [Commands](docs/cli-reference.md): every command and flag
- [Policy file](docs/configuration.md): zones and modes
- [Example policies](examples): ready to copy
- [Platforms](docs/platforms.md): Linux, Windows and macOS
- [Integrations](docs/integrations/getting-started.md): send events to a SIEM or EDR
- [MCP server](docs/mcp.md): let an assistant ask the daemon (optional)
- [Rules](docs/rules.md): the shipped rules and how to write your own (advanced)
- [For approvers](docs/for-approvers.md): security, audit trail, change control and the threat model
- [Evidence for a post-quantum migration](docs/pqc-compliance-guide.md): what it does and does not show for CNSA 2.0 and NIST IR 8547
- [Architecture](docs/architecture.md): how the daemon is built
- [Security policy](SECURITY.md): how to report a vulnerability
- [Acceptable use](docs/acceptable-use.md): what the project is and is not for

## Build from source

Go 1.26 or later. `./build_test.sh` runs the full test suite
(`.\build_test.ps1` on Windows). [Contributing](CONTRIBUTING.md) lists the
options.

## License

Apache License 2.0. See [LICENSE](LICENSE). The software the programs are built
from is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), and the full
text of each licence is in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
All three files are installed with the product: in `/usr/share/doc/pqc-netgate`
on Linux, `/usr/local/share/doc/pqc-netgate` on macOS and the install folder on
Windows.
