<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# The demo sandbox

The demo runs the whole product inside a container on your machine. It builds
the daemon and a TLS peer, starts both, generates real TLS handshakes between
them over TCP and over QUIC, and prints what the daemon saw. It tries audit,
ratchet and enforce mode, and checks what happens when the daemon hangs or is
killed.

It is the fastest way to see the product work before you install it on a host
that matters. Nothing on your machine is changed: the daemon installs its
firewall rules inside the container's network namespace, and the teardown
removes every container and volume it created.

## What you need

- Docker with Linux containers.
- About a minute of build time for the image the first time.
- A checkout of the source.

## Running it

From a checkout of the source:

```bash
./demo/run-demo.sh --smoke
```

The `--smoke` flag builds the image, starts the sandbox, drives the traffic
through it, prints the results and then takes the sandbox down again. It is
the same run the automated checks perform.

To keep the sandbox running so that you can query it yourself:

```bash
./demo/run-demo.sh
```

The script prints the two commands that reach the running daemon when it
finishes:

```text
  the report:   docker compose -f demo/compose.yaml exec netgate pqc-netgate report --since 1h
  the teardown: ./demo/run-demo.sh --teardown
```

## What each step prints

The run is a series of steps, and each one prints a heading followed by its
output.

**Building the sandbox.** Docker builds the image from `demo/Dockerfile`. The
image holds the daemon and a small TLS peer, and it is based on a slim Debian
with nftables, iproute2 and the TLS root certificates in it.

**Starting the sandbox.** Two containers start: `netgate`, which runs the
daemon, and `tls`, which runs the TLS peer. The peer waits for the daemon to
report healthy before it starts listening.

**Waiting for the daemon to be healthy.** The script asks the daemon for its
health until it answers. If the daemon does not come up, the run continues and
the later steps show why.

**The firewall rules the daemon installed.** The nftables table the daemon
owns, in the `inet` family, under the name `pqc_netgate`. It holds the chains
that catch the handshakes and the queue they are handed to. On a host where
the netfilter queue is not available, the table is empty and the daemon says
so.

**The health of the host.** The output of `pqc-netgate doctor`. It reports
whether the daemon is running, whether the privileges it needs are present,
whether the netfilter queue module is loaded, and which interceptor is in
use.

**A hybrid post-quantum handshake to the demo peer.** The TLS peer offers
`X25519MLKEM768`, a hybrid key exchange that combines a classical curve with
a post-quantum one. The client connects and prints the cipher suite it
negotiated. Because the peer is inside the sandbox, the handshake crosses the
firewall rules the daemon installed, so the daemon observes it.

**A classical handshake to the demo peer.** The same peer, but the client
offers only `X25519`. The demo policy names this peer in a `ratchet` zone:
once the peer has been seen negotiating a post-quantum key exchange it is
pinned, and a later classical handshake to it is refused. The daemon closes
the connection with a TCP reset, so the client prints `connection reset by
peer` straight away.

**What happens when the daemon hangs, and when it is killed.** A second daemon,
in a container of its own, refuses the same classical handshake. It is then
frozen with `SIGSTOP`, and the handshake goes through. It is unfrozen, and the
handshake is refused again. Finally it is killed with `SIGKILL`, with its
firewall rules still installed, and the handshake goes through. A daemon that
hangs or crashes does not take the network with it.

**What the daemon saw.** The report for the last hour, grouped by server
name. It is a table with one row per group, holding the number of flows, the
number that were blocked and the number that negotiated a post-quantum key
exchange.

**The endpoints that are pinned.** The ratchet store. It lists the endpoints
the daemon has pinned because they negotiated a post-quantum key exchange.
A classical handshake to a pinned endpoint is blocked from then on.

**The cryptographic bill of materials.** The first lines of the CycloneDX
document the daemon exports. It describes the cryptographic assets the daemon
observed: the algorithms, the transport versions and the posture of each one.
The export is in the CycloneDX JSON format that supply chain and compliance
tools already read.

**The event log.** The last few lines of the event log, one JSON object per
flow. This is the raw record the report and the bill of materials are built
from.

**The smoke run finished, tearing the demo down.** Only printed in the smoke
run. The script removes the containers and the volume.

## The policy the demo uses

The demo runs with the policy in `demo/policy.demo.toml`, which has three
parts.

The global mode is `audit`, so ordinary traffic is recorded and never
blocked.

The `demo-peer` zone has the action `ratchet` and matches the demo peer by
server name. The peer is pinned once it has been seen negotiating a
post-quantum key exchange, and a classical handshake to it is refused from
then on. The server name `tls` is in the same zone because that is the name
the certificate carries.

The `crown-jewels` zone has the action `enforce` and matches `*.gov` and
`vault.internal`. Inside that zone a handshake without a post-quantum key
exchange is blocked.

## Tearing it down

```bash
./demo/run-demo.sh --teardown
```

That removes both containers, the network the sandbox created and the volume
that holds the event log and the ratchet store. The image itself is left in
place, so the next run does not have to build it again. To remove the image
as well:

```bash
docker compose -f demo/compose.yaml down --volumes --remove-orphans --rmi local
```

## What the demo does not cover

It is a sandbox, not a deployment. In particular:

- It runs on Linux only. The interception is not implemented on Windows and
  macOS yet, so there is no equivalent sandbox for those platforms.
- It does not touch your host firewall. The daemon installs its rules inside
  the container's network namespace, so nothing on the host is filtered.
- It uses a throwaway policy and a throwaway self signed certificate. It does
  not show how a real policy is written for a real estate.
- The traffic is generated from inside the sandbox. It proves the daemon
  classifies and enforces what it sees, but it does not show how the daemon
  behaves alongside the rest of a real host's traffic.
- It shows a single peer and a single zone pair. The three modes and the
  zoned policy are described in [the platform guide](../docs/platforms.md),
  not exercised here in full.
- It is not a performance measurement. The handshakes are made one at a time.
- It does not exercise the MCP server. The agent interface is described in
  [the MCP guide](../docs/mcp.md).
