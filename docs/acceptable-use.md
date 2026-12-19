<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Acceptable use

pqc-netgate is for seeing how well the encrypted connections of a machine are
protected, and for refusing the ones that are not protected well enough.

This page says what the project is intended for. It is not an additional
licence term: the software is licensed under [Apache 2.0](../LICENSE).

## Intended use

- Your own computers and servers
- Machines you administer for an employer or a client, with their authorisation
- Security assessment and research that you are authorised to carry out
- Teaching, and testing in a lab

## Uses the project does not support

- Watching another person without their knowledge, including a partner or a
  family member
- Monitoring employees without the notice, consultation or legal basis that
  applies where they work
- Cutting off antivirus, EDR, logging, backup or update software in order to
  weaken a machine's defences
- Disrupting a service or a person's access to it
- Any use on a machine you are not authorised to manage

Features whose main purpose is one of these will not be accepted, including a
stealth mode, hiding the service from the machine's users, and exempting the
daemon's own changes from the event log.

## If you deploy it for other people

The event log records which programs connected to which server names, and
when. On a personal device that is close to a browsing history. It is likely
to be personal data.

- Tell the people who use the machines, where the law or your own policy
  requires it. Check before you deploy, not after.
- Start in `audit`. It refuses nothing.
- Limit who can read the event log, and keep it only as long as you need it.
- Keep the policy under change control, and give a named person the decision
  to move to `enforce`.

## Before you enforce

`enforce` refuses any connection that does not use post-quantum key exchange.
That can include security agents and other software a machine depends on. Run
`pqc-netgate policy check` and read its warnings, and try the policy on one
machine first. See [For approvers](for-approvers.md).

## Reporting misuse or a vulnerability

To report a vulnerability, see [SECURITY.md](../SECURITY.md). The project
cannot investigate what a third party has done with the software. If you think
you are being monitored or your machine has been interfered with, contact your
organisation's security team, or the police or a support service where you
live. If the person responsible may see what you do on this machine, use a
different device to ask for help.
