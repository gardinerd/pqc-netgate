<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](pqc-netgate.jpg)

# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: on the repository page, open the
**Security** tab and choose **Report a vulnerability**. Include:

- the version (`pqc-netgate version`), the operating system and the mode
- what an attacker needs to start with, and what they get
- the steps to reproduce it, and a packet capture or policy file if one helps

Remove hostnames, addresses and event log lines that identify you or your
users before you attach them.

This is a small project. Reports are handled on a best-effort basis. You will
be told whether the report is accepted, and credited in the release notes if
you would like to be.

## Supported versions

Security fixes are made to the latest release.

## In scope

- A crash, hang or code execution caused by network traffic
- A handshake that should be refused under the active policy and is allowed
  because of a parsing or decision bug
- A way for an unprivileged user to change the mode, the policy, the rules or
  the pins, or to read the event log
- A way to make the daemon block traffic its policy does not cover
- A way for an MCP client to exceed the access it was granted
- A problem in the packages or the release process

## Known and accepted

These are design decisions, described in the
[threat model](docs/for-approvers.md#threat-model):

- The daemon fails open.
- Root on Linux and Administrator on Windows are trusted. They can change the
  policy, stop the daemon and edit the event log.
- Only the configured ports are inspected: TLS and QUIC on 443 and 8443 unless
  the policy says otherwise, plus SSH and STARTTLS where the policy turns them
  on. Traffic from bridged containers is not inspected.
- The event log is not tamper-evident.

A way to get more than those statements imply is still worth reporting.

## Testing safely

Test on machines you own or are authorised to test. `./demo/run-demo.sh` runs
the product against local containers. See also
[Acceptable use](docs/acceptable-use.md).
