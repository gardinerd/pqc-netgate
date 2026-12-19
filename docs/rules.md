<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Writing rules for pqc-netgate

The daemon already decides things. It classifies every handshake it sees,
judges it against your policy, blocks the weak and the downgraded, and pins
the endpoints that negotiated a hybrid key exchange. Those decisions are
rules, and they ship with the product.

This document is about the second half: how you extend that set, how you
turn a shipped rule off, and how you know the rules your daemon is running
are the ones you wrote.

## What the rule set is

A rule set is a list of named checks. Each check looks at what the daemon
knows about a connection, and each one carries a number that says how much it
matters. The rules add up to a score, and your policy says what score is
enough to do something.

Two kinds of rule set are in play.

The **shipped rule set** is in the binary. It is the product's own
knowledge: what a post-quantum negotiation looks like, what a downgrade
looks like, what a protocol version that should not be used looks like. It
is hashed, and the hash ships beside it in a lock file, so a change to it is
visible rather than silent.

**Your own file** sits beside your policy. It extends the shipped set with
the things your estate has decided and the product does not know about, and
it turns shipped rules off when they do not fit.

Your file is yours. An upgrade of the product never overwrites it.

## The shipped rules

Seven rules. That is the whole baseline, and it is meant to be read in one
sitting.

| Identifier | What it matches |
| --- | --- |
| 100100 | The handshake negotiated a post-quantum key exchange. |
| 100110 | The client offered a post-quantum group and the server answered with a classical one. |
| 100120 | The client offered only classical cryptography. |
| 100130 | The protocol version or the cipher suite is one that should not be used. |
| 100140 | The server named a key exchange group the client never offered. |
| 100150 | A pinned endpoint answered classically, which is a downgrade. |
| 100160 | A client offered only classical cryptography to a pinned endpoint, which is a downgrade. |

A minimum TLS version is set in the policy, with
[`min_tls`](configuration.md#the-top-level-fields), and not in the rules.

## Telling the daemon about your rules

The daemon takes the rule set on the command line, and the service unit
passes the same settings.

| Flag | Default | What it does |
| --- | --- | --- |
| `--rules` | `/usr/share/pqc-netgate/rules` | The directory the shipped rule set lives in |
| `--rules-lock` | the fingerprint beside it | The fingerprint of the shipped rule set |
| `--rules-overlay` | none | Your own rule file, laid over the shipped rules |
| `--rules-exclusions` | none | The rules you have turned off |
| `--rules-trusted-keys` | `trusted-keys.toml` beside the policy file | The keys whose signatures on your rule file and your exclusions file are accepted |
| `--require-signed-rules` | off | Refuse to start unless your rule file and your exclusions file are signed |

The shipped rules are checked against the committed fingerprint when the
daemon starts, and a rule set that does not match it is refused. Your own
file is loaded on top of the shipped rules, and the exclusions are applied
last, so an exclusion always wins.

A daemon with no rule set still runs. It judges the flow the way it did
before the rules existed, and says so in the doctor output.

## Turning a shipped rule off

Sometimes a rule does not fit your estate. You turn it off in the
exclusions file, and you say why, who owns the decision, and when it is
reviewed.

```toml
[[exclusions]]
id = 100120
reason = "The supplier's appliance cannot offer a hybrid group until its next release."
owner = "platform-security@example.com"
review_by = "2027-03-01"
```

The reason is not optional. Neither is the owner. The review date is how
the exclusion stops outliving the incident that caused it: an exclusion
whose date has passed is reported by the policy check and refused by the
daemon when it starts, so it cannot quietly become permanent.

A rule file that names a rule that does not exist, or that has no reason or
no owner, is refused with the line and the reason.

## Checking what you wrote

Before a daemon runs your file, check it:

```bash
pqc-netgate rules check --file /etc/pqc-netgate/rules.toml
```

The command compiles the file and reports every problem it finds, one per
line, naming the file, the rule and the reason. It exits with status zero
when the file compiles.

The other two commands tell you what you have:

```bash
pqc-netgate rules list
pqc-netgate rules hash --file /etc/pqc-netgate/rules.toml
```

The hash is the fingerprint of the rule set. It is what the lock file holds
and what the daemon checks.

## Signing your file

A rule set changes what is blocked. A file that arrives from somewhere else
is a piece of executable policy, and the same care applies to it as to any
other executable code you accept.

So a rule file may be signed, and the daemon checks the signature before it
runs the file.

A signing key is 32 random bytes in base64, in a file only you can read:

```bash
(umask 077; head -c 32 /dev/urandom | base64 > rules.key)
pqc-netgate rules sign --file /etc/pqc-netgate/rules.toml --key rules.key --name platform-security
```

This writes the signature to `rules.toml.sig`, beside the file, and prints the
public key. A key file that anybody else can read is refused. The public key
goes in the trusted keys file, `/etc/pqc-netgate/trusted-keys.toml` unless
`--rules-trusted-keys` says otherwise, under the name the file was signed
with:

```toml
[[keys]]
name = "platform-security"
public_key = "BASE64_OF_THE_PUBLIC_KEY"
owner = "platform-security@example.com"
expires = "2028-01-01"
```

The signature covers every field of every rule, including the description
and the message. Changing the comments or the layout of the file does not
break it.

A signature that does not match, a key that is not in the trusted list, a
key that has expired and a malformed signature are all refused: the daemon
says which file and why, and does not start.

An exclusions file can turn any rule off, so it is signed and checked the same
way, with the same command:

```sh
pqc-netgate rules sign --file /etc/pqc-netgate/exclusions.toml --key rules.key --name platform-security
```

### Requiring a signature

By default a file with no signature loads, and the daemon records that it was
not signed. That includes a file whose `.sig` was deleted. To refuse those
instead, start the daemon with `--require-signed-rules`. It then does not
start if:

- the file given to `--rules-overlay` has no signature
- the file given to `--rules-exclusions` has no signature
- the shipped rules are missing, or their lock file is

The shipped rules are checked against their lock file, which is a fingerprint
and not a signature, so keep the rules directory and the lock writable only by
root. The same goes for the trusted keys file and for the service definition
that carries the flag.

If you keep these files in version control, store the public key and the signature, never the private key.

## How the rules are protected

The shipped rule set is hashed, and the hash is in the `.rules.lock` file
beside it. The daemon checks the hash when it loads the rules, and a rule
set that does not match the lock does not load.

Your own file is hashed too, and the hash goes into the trail with the
events, so that the rules that were in force when a decision was made can
be shown afterwards.

## Where the detail lives

- [The configuration reference](configuration.md) for the policy file, the
  zones and the thresholds.
- [The architecture](architecture.md) for where the rules run and what
  happens when one of them fails.
- [For approvers](for-approvers.md) for what is recorded about the rules in
  force.
- [Getting started](getting-started.md) for the first hour with the
  product.
