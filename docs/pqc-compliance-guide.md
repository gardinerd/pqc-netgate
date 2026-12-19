<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Using pqc-netgate as evidence for a post-quantum migration

pqc-netgate is a runtime instrument for TLS key exchange on the host it runs on. It shows which key exchange the connections it inspected actually used, and which programs made them. That is evidence a questionnaire cannot produce, and it is one input to a compliance position. It does not make a system compliant, and most of what the standards ask about is outside TLS key exchange.

This guide explains why the question is being asked, what the three standards people usually cite ask for, and what pqc-netgate can and cannot show for each.

## Limits and bounds

- **Key exchange only.** Certificates and signatures are not assessed. A connection can use a post-quantum key exchange and still present an RSA or ECDSA certificate.
- **Inspected traffic only.** Ports the policy does not inspect, connections from inside bridged containers, and handshakes let through unjudged are not in the evidence.
- **Observed use only.** An algorithm that is installed or configured but never negotiated does not appear.
- **Fails open.** If the daemon cannot decide, the connection is allowed, so `enforce` is not a guarantee that all traffic in a zone is post-quantum.

The full list, with platform support, is in [For approvers](for-approvers.md#limits-and-bounds).

## Why you are being asked about this now

Governments and standards bodies have published which algorithms replace RSA and elliptic curve key exchange, and the dates by which the old ones have to be retired. Procurement, audit and regulatory questions follow those dates, whatever the state of quantum hardware.

Key exchange is the first thing to move. A recorded session stays exposed for as long as its contents need to stay confidential, so the exchange that protects it has to change before the data's lifetime runs out. A signature only has to hold at the moment it is checked, which is why signatures follow later in most schedules.

Post-quantum cryptography is the replacement. It uses different mathematical problems, mostly lattices, that are not known to be solvable efficiently by classical or quantum algorithms. The standardised schemes are ML-KEM (FIPS 203) for key establishment and ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures.

Most of what an organisation runs today still uses the classical algorithms. The sections below set out what each published requirement asks for.

## What each standard asks for

### CNSA 2.0 asks for approved algorithms and a date

CNSA 2.0 is the Commercial National Security Algorithm Suite 2.0, published by the National Security Agency. It names the algorithms that may be used for national security systems and sets the timelines for moving to them.

The algorithm choices are specific:

| Use | The algorithm CNSA 2.0 names |
| --- | --- |
| Key establishment | ML-KEM-1024, from FIPS 203 |
| Digital signatures | ML-DSA-87, from FIPS 204 |
| Software and firmware signing | LMS or XMSS, from NIST SP 800-208 |
| Symmetric encryption | AES-256 |
| Hashing | SHA-384 or SHA-512 |

The timelines are set in CNSSP 15 and restated in NSA's CNSA 2.0 FAQ, which NSA has revised since the suite was first published. Take them from the current FAQ rather than from this guide.

Two features of the list matter for the rest of this guide. First, the hybrid key exchange that most deployments use today, X25519MLKEM768, is not on the CNSA 2.0 list; CNSA 2.0 names ML-KEM-1024 on its own. NSA does not require hybrids, and its FAQ says something marketed as hybrid is not necessarily quantum resistant for national security systems. Second, CNSA 2.0 is about national security systems and their suppliers. If you are not in that category, it reaches you through procurement language rather than through law.

### NIST IR 8547 sets the retirement dates for everything else

NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", is the final version of NIST's schedule for retiring quantum-vulnerable algorithms. Where CNSA 2.0 is a list of approved algorithms for one audience, IR 8547 is a schedule for the whole of NIST's standards.

Its core is a two-date rule applied to every quantum-vulnerable public key algorithm in the NIST standards, including ECDSA, EdDSA, RSA for signatures, and finite-field Diffie-Hellman, MQV, elliptic curve Diffie-Hellman and RSA for key establishment. Each is first deprecated and later disallowed, and the tables in [the publication](https://doi.org/10.6028/NIST.IR.8547) give the dates for each algorithm. It also says hybrid key establishment may be used as a transitional measure and expects it to be temporary.

The dates in IR 8547 describe the status of the NIST standards themselves. For a private organisation the document is informative: it tells you when a NIST-validated implementation of an algorithm will lose its standing, and it tells you when you should have moved. The obligation for a federal agency comes from the executive order and the OMB memorandum that direct the migration, which IR 8547 cites and which set earlier deadlines for the most sensitive systems.

### OMB M-23-02 asks for the inventory and the funding

OMB M-23-02, "Migrating to Post-Quantum Cryptography", is the memorandum that implements the national security memorandum for federal agencies. It is the document that turned the migration into something with reporting dates.

The central requirement is an inventory. Each federal agency has to submit, every year until the migration is complete or superseding guidance says otherwise, a prioritised inventory of the systems that contain quantum-vulnerable cryptography to the Office of National Cyber Director and to CISA. Only cryptography that is actively used is inventoried: the memorandum excludes implementations that are unused or inactive.

The memorandum also sets out what an inventory has to contain. Nine data items are required for each system in it:

| Data item | What it says |
| --- | --- |
| The system's identifier in the agency's FISMA inventory | Which system this is |
| The FIPS 199 categorisation | Low, moderate or high impact |
| Whether the system is a High Value Asset | The designation that drives priority |
| The algorithm, service and key length in use | The cryptography itself |
| The software package or hardware it comes from, and the vendor | What you have to upgrade |
| The operating system version | The platform dependency |
| The hosting model | On premises, commercial cloud, government cloud or hybrid |
| The data the system holds, and how long it is kept | How long the data stays exposed |
| Any additional notes | Anything else that affects the migration |

Alongside the inventory there are working instructions: appoint a migration lead, and report an assessment of the funding needed for the following fiscal year after each inventory.

CISA's strategy for automated discovery and inventory tools is the part that matters most for a tool like this one. It says automated tools may be able to collect three of the nine items: the algorithm, service and key length in use, the software package, and the operating system. The other six, such as the system's identifier, its categorisation and the lifecycle of its data, have to be collected by hand. It also says some software with embedded cryptography may not be discoverable by tools at all, so agencies may need to ask vendors.

### Current federal direction: EO 14412 and OMB M-26-15

Executive Order 14412, "Securing the Nation Against Advanced Cryptographic Attacks", and OMB M-26-15, "Execution of the Migration to Post-Quantum Cryptography", are the current federal direction. M-26-15 requires each agency to submit a migration plan and to prioritise high impact systems and high value assets, with key establishment moving before signatures. It does not apply to national security systems. It also says that manual approaches to discovering cryptography are often insufficient, and that agencies should use automation for inventory management, policy enforcement and compliance reporting. Take the deadlines from the documents themselves. M-26-15 does not say whether it replaces the M-23-02 inventory, so confirm with your agency which one governs.

### The three standards in one view

| | CNSA 2.0 | NIST IR 8547 | OMB M-23-02 |
| --- | --- | --- | --- |
| Published by | NSA | NIST | The Office of Management and Budget |
| What it is | An approved algorithm list with dates | A retirement schedule for the old algorithms | An instruction to inventory and to plan funding |
| Who it binds | National security systems and their suppliers | Federal agencies directly; everyone else through procurement and validation status | Federal agencies |
| What it asks you to do | Use the named algorithms by the published timelines | Deprecate, then disallow, quantum-vulnerable public key cryptography | Produce an annual prioritised inventory of vulnerable systems |
| The part you can measure | Which algorithm each connection used | Which algorithm each connection used | Which algorithm each connection used, by which program, on which host |

## What the evidence looks like

pqc-netgate produces evidence of one specific kind: what the cryptography of an actual TLS connection was, at the moment it happened, on the host that made it.

That kind of evidence has one property the other two do not. It is drawn from the wire rather than from a declaration, so it reflects the runtime including its libraries and configuration. The daemon carries the local program through the whole path, from the interceptor to the event log and the bill of materials, and the policy can match on the program name.

The attribution comes from the operating system's own socket tables, on Linux and on Windows. A connection whose owner cannot be resolved is grouped under the key `unknown`, and a report grouped by server name does not depend on it.

The evidence takes three forms:

| Form | What it is | Where it comes from |
| --- | --- | --- |
| The event log | One JSON line per handshake | `/var/lib/pqc-netgate/events.jsonl` |
| The report | The events grouped by process, by server name or by posture | `pqc-netgate report` |
| The bill of materials | A CycloneDX document of the cryptographic assets observed | `pqc-netgate cbom export` |

The report is what you put in front of an audience. Grouped by server name, it shows which destinations your hosts still reach with a classical key exchange:

```bash
pqc-netgate report --since 24h --group-by sni
```

```text
GROUP                                       FLOWS  BLOCKED      PQC
login.example.com                                12        0       12
vault.internal                                     6        0        6
legacy-saas.example.net                           88       88        0
```

The `GROUP` column is the key the report was grouped by. With `--group-by process` it is the executable path of the program that opened the connection, which is the grouping that answers the question the compliance conversation actually turns on, which is which of my programs is still using classical key exchange. A flow whose program could not be attributed is grouped under `unknown`.

### Where the evidence comes from in the path

The evidence is a byproduct of the inspection itself, not a separate scan.[^compliance-evidence]

```mermaid
flowchart LR
  H["A TLS handshake on the wire"] --> P["Parse the handshake"]
  P --> C["Classify the posture"]
  C --> E["Record the event"]
  E --> R["Report by process or by server name"]
  E --> B["CycloneDX bill of materials"]
  R --> S["Evidence for the inventory"]
  B --> S
  C --> D{"Policy zone"}
  D -->|"audit"| E
  D -->|"ratchet"| Pin["Pin the endpoint"]
  D -->|"enforce"| Blk["Block the handshake"]
  Pin --> E
```


## What the bill of materials contains

### What the format is

A cryptographic bill of materials, or CBOM, is a list of the cryptographic things a piece of software or a host uses. The daemon writes one in the CycloneDX 1.6 JSON format.

The document has these parts:

| Part | What it holds |
| --- | --- |
| `bomFormat` | `CycloneDX` |
| `specVersion` | `1.6` |
| `serialNumber` | A URN built from the timestamp and the contents |
| `metadata.timestamp` | When the document was built |
| `metadata.tools` | The producer, here pqc-netgate and its version |
| `metadata.component` | The application that produced it, `pqc-netgate` |
| `components` | One entry per combination of protocol, transport, key exchange group, cipher suite, TLS version, posture and local program that was observed |

An export from the daemon also carries the coverage block, as properties named `pqc-netgate:coverage:...` and `pqc-netgate:surface`. See [Commands](cli-reference.md) for those.

### How to read an export

Here is a document with one component in it: `curl`, using a post-quantum key exchange. The coverage properties are left out to keep it short.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "serialNumber": "urn:uuid:9105c0c5-f394-7c40-9105-c0c5f3947c40",
  "metadata": {
    "timestamp": "2026-12-11T17:29:52Z",
    "tools": [
      {
        "vendor": "pqc-netgate",
        "name": "pqc-netgate",
        "version": "1.0.0"
      }
    ],
    "component": {
      "type": "application",
      "bom-ref": "pqc-netgate",
      "name": "pqc-netgate",
      "version": "1.0.0"
    }
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/-usr-bin-curl-X25519MLKEM768-TLS_AES_128_GCM_SHA256",
      "name": "X25519MLKEM768",
      "properties": [
        {
          "name": "pqc-netgate:flows",
          "value": "1"
        },
        {
          "name": "pqc-netgate:local",
          "value": "/usr/bin/curl"
        },
        {
          "name": "pqc-netgate:remote",
          "value": "login.example.com"
        },
        {
          "name": "pqc-netgate:transport",
          "value": "tcp"
        },
        {
          "name": "pqc-netgate:posture",
          "value": "PQC_NEGOTIATED"
        }
      ],
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "combiner",
          "parameterSetIdentifier": "X25519MLKEM768",
          "cryptoFunctions": [
            "keygen",
            "encapsulate",
            "decapsulate",
            "keyderive"
          ]
        },
        "protocolProperties": {
          "type": "tls",
          "version": "TLS1.3",
          "cipherSuites": [
            {
              "name": "TLS_AES_128_GCM_SHA256"
            }
          ]
        }
      }
    }
  ]
}
```

The fields to read:

| Field | What it holds |
| --- | --- |
| `name` | The key exchange that was negotiated, such as `X25519MLKEM768` or `X25519`. `unknown key exchange` when none was read from the handshake |
| `algorithmProperties.primitive` | `combiner` for a hybrid of a classical and a post-quantum exchange, `kem` for ML-KEM on its own, `key-agree` for a classical exchange, `unknown` otherwise |
| `algorithmProperties.parameterSetIdentifier` | The group or SSH method as the daemon recorded it |
| `algorithmProperties.cryptoFunctions` | The operations that kind of key exchange performs. They follow from `primitive` and are not measured separately |
| `protocolProperties.type` | `tls`, or `ssh` |
| `protocolProperties.version` | The TLS version |
| `protocolProperties.cipherSuites` | The negotiated cipher suite |
| `pqc-netgate:posture` | How the handshake was classified, such as `PQC_NEGOTIATED` |
| `pqc-netgate:transport` | `tcp` or `quic` |
| `pqc-netgate:starttls` | The protocol that upgraded to TLS, when the connection began with STARTTLS |
| `pqc-netgate:local` | The local program, empty when it could not be attributed |
| `pqc-netgate:remote` | The server name on the first handshake recorded for this component. It is one example and not a list of servers; use the report grouped by `sni` for that |
| `pqc-netgate:flows` | How many handshakes the component stands for |

To split an inventory into post-quantum and classical, filter on `primitive`: `combiner` and `kem` are post-quantum, `key-agree` is classical.

### What the export does not contain

The export does not list the algorithms inside a certificate, algorithms available in a library but never negotiated, or algorithms used by firmware. It does not carry a security strength level. The absence of an algorithm means the daemon did not observe it, not that it is not in use.

Because the export can contain program paths and server names, treat it as internal when deciding who receives it.

## The three modes in a compliance conversation

The modes are a progression, and each one produces a different kind of evidence.

### Audit records and changes nothing

In audit mode the daemon classifies each handshake it inspects, writes the event and lets the traffic through. Every zone may set its own action, and a zone set to audit does the same.

What you get is the inventory itself: the report, the bill of materials, the list of endpoints that have already negotiated a post-quantum key exchange. Nothing is blocked, so nothing breaks. The evidence is as complete as the coverage, so read it with the [limits and bounds](#limits-and-bounds).

This is the mode to run first, and the mode to return to whenever you have changed a library and want to see what changed.

### Ratchet blocks only the downgrades

In ratchet mode the daemon pins every endpoint that negotiates a post-quantum key exchange. From that moment, a classical-only handshake to the same endpoint is a downgrade and is blocked, with the reason `PQC_DOWNGRADE_BLOCKED`.

The property that makes this mode useful in a compliance conversation is that it leaves alone a server it has never seen use a post-quantum key exchange. A supplier who has not migrated is unaffected. A supplier who has migrated and then regressed, or who is being interfered with, is caught. So is a supplier who has migrated only some of the machines behind one server name, so check for that before turning it on.

The pins are the evidence here too. The list of pinned endpoints is a short list you can put in front of a supplier and ask about.

### Enforce requires a post-quantum key exchange

In enforce mode the daemon requires the zone's traffic to negotiate a post-quantum key exchange, and blocks anything that does not. The reasons recorded are `PQC_NOT_OFFERED` when the local program never offered one, and `PQC_NOT_NEGOTIATED` when the server chose a classical group.

This mode refuses a classical key exchange on the connections the daemon can judge. Because the daemon fails open, it is a strong control and not a proof that every connection in the zone was post-quantum. It is also the mode that breaks a service when the other end has not migrated, which is why it belongs in a zone with a chosen set of destinations rather than on a whole host.

### Choosing between them

| Mode | What it blocks | What it proves | When to use it |
| --- | --- | --- | --- |
| audit | Nothing | What the inspected handshakes negotiated | At the start, and after any library change |
| ratchet | Classical handshakes to endpoints already known to do post-quantum | That regressions on pinned endpoints are refused | While suppliers migrate |
| enforce | Any handshake without a post-quantum key exchange | That classical handshakes the daemon can judge are refused | For the destinations where the answer must be yes |

## What each requirement gets, and what it does not

The table below maps each requirement to what this product does. The last column is the honest one.

| Requirement | What pqc-netgate does | What it does not cover |
| --- | --- | --- |
| CNSA 2.0: use ML-KEM-1024 for key establishment | Classifies every TLS handshake by the key exchange group that was negotiated, records it in the event log and the bill of materials, and can block anything that did not negotiate a post-quantum group | The daemon does not check that the group is on the CNSA 2.0 list, and the hybrid group X25519MLKEM768 that most deployments use is not on it. The daemon also cannot see an algorithm a program was configured with but did not use |
| CNSA 2.0: use ML-DSA-87 for digital signatures | Nothing. The daemon does not parse certificates and does not record the signature algorithm of a certificate | Every signature, everywhere. Certificates, code signing, document signing and firmware signing are all outside what the daemon can see |
| CNSA 2.0: use LMS or XMSS for software and firmware signing | Nothing | Firmware signing. The daemon has no visibility into a signing pipeline |
| CNSA 2.0: use AES-256 and SHA-384 or SHA-512 | The daemon parses the negotiated cipher suite and classifies a handshake that used a weak suite as `LEGACY_WEAK_TLS`, which a policy can block | The cipher suite is recorded in the event log and the bill of materials, but the daemon does not report whether it meets a CNSA 2.0 profile |
| IR 8547: deprecate, then disallow, quantum-vulnerable public key algorithms | Produces per-connection evidence of which key establishment algorithm was used, on the TLS connections the daemon inspects | The signature half of the problem. IR 8547 covers signatures and key establishment, and the daemon sees only key establishment |
| IR 8547: move to FIPS 203, 204 and 205 | Detects the ML-KEM group identifiers, the two hybrid groups and the earlier draft, and can require a post-quantum key exchange | Detection of ML-DSA and SLH-DSA in use, which would need certificate parsing |
| OMB M-23-02: maintain an inventory of systems with quantum-vulnerable cryptography | Produces an inventory of observed TLS key exchange on each host, grouped by program, and exports it as CycloneDX JSON | The systems inventory itself. The nine required data items are properties of the system and its data, and only two of them, the algorithm in use and the software it came from, are something the daemon can see at runtime |
| OMB M-23-02: record the algorithm, service and key length in use | Records the algorithm, the service and the key exchange group per connection. The key length is implied by the named group | Key lengths for algorithms the daemon cannot see, such as a certificate's RSA modulus size |
| OMB M-23-02: record the software package and vendor | The daemon carries the local executable path with each flow, which is the strongest available evidence of the library in use | The library version. The daemon records the executable path, not the version of the cryptographic library inside it |
| OMB M-23-02: record the operating system version, the hosting model and the data the system holds | Nothing | These are properties of the asset and its data, not of a connection |
| OMB M-23-02: submit the inventory annually to ONCD and CISA | Produces the per-host input to that submission | The submission itself, the prioritisation, and the funding assessment |
| CISA's strategy for automating discovery, and M-26-15's call for automation | Collects part of data item 4, the key exchange algorithm in use, from running connections, which is the kind of item CISA's strategy says tools can collect | Discovery of cryptography that is not exercised over TLS, which includes certificates, email, code signing and anything inside a stored credential |

### Summary

Use pqc-netgate for the question it can answer well: what key exchange did the programs on this host actually use, and did that get worse. Bring other sources for certificates, signatures, data at rest and the system-level items OMB M-23-02 asks for.

### Two limits that belong in the same place as the table

First, only Linux and Windows (x64) can block. On Windows the daemon holds the opening segment of each hello for the verdict, and a daemon started with `--observe-only` refuses nothing. On macOS the interception is not implemented: the daemon sees no traffic, reports no flows and blocks nothing there. The `probe` command works everywhere.

Second, what the daemon sees is what the host did. A program that holds a vulnerable algorithm in memory but never negotiates it does not appear in the inventory. This makes the inventory a record of what was observed in use, within the limits and bounds above, and not a list of what is installed.

## Using the product in the sequence a compliance conversation expects

1. Run in audit mode across the estate. The report tells you which destinations are still classical, and which programs.
2. Export the bill of materials per host. This is one machine-readable input to the inventory.
3. Move to ratchet mode. Nothing that was never post-quantum breaks, and anything that regresses is caught.
4. Put the destinations that must answer yes into an enforce zone, and watch the reason codes. `PQC_NOT_OFFERED` usually means a local program to upgrade, `PQC_NOT_NEGOTIATED` usually means a server or supplier to chase.
5. Keep the exports. A dated bill of materials is the artifact that shows the position was measured rather than asserted.

The last step is the one that matters most in an audit. A policy file says what you intended. A dated export says what was true.

[^compliance-evidence]: [Compliance evidence](../diagrams/compliance-evidence.png), source [compliance-evidence.mmd](../diagrams/compliance-evidence.mmd)
