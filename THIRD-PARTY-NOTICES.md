<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](pqc-netgate.jpg)

# Third-party notices

`pqc-netgate` is distributed under the Apache License 2.0. It builds against
the Go modules listed below. Each module keeps its own licence, and the copy
that ships with a build is the one inside the module cache.

| Module | Version | Licence |
| --- | --- | --- |
| `github.com/google/nftables` | v0.3.0 | Apache-2.0 |
| `github.com/mdlayher/netlink` | v1.7.3-0.20250113171957-fbb4dce95f42 | MIT |
| `github.com/mdlayher/socket` | v0.5.0 | MIT |
| `github.com/pelletier/go-toml/v2` | v2.2.3 | MIT |
| `github.com/urfave/cli/v2` | v2.27.5 | MIT |
| `golang.org/x/sys` | v0.31.0 | BSD-3-Clause |
| `golang.org/x/net` | v0.38.0 | BSD-3-Clause |
| `golang.org/x/sync` | v0.6.0 | BSD-3-Clause |

The modules below are pulled in indirectly, through `github.com/urfave/cli/v2`
and `github.com/mdlayher/netlink`.

| Module | Version | Licence |
| --- | --- | --- |
| `github.com/cpuguy83/go-md2man/v2` | v2.0.5 | MIT |
| `github.com/google/go-cmp` | v0.6.0 | BSD-3-Clause |
| `github.com/russross/blackfriday/v2` | v2.1.0 | BSD-2-Clause |
| `github.com/xrash/smetrics` | v0.0.0-20240521201337-686a1a2994c1 | MIT |

The Go standard library is distributed under the BSD-3-Clause licence and is
covered by the Go project's own distribution terms.

## Components shipped with the product

The Windows package carries the WinDivert packet diversion driver, because the
daemon reads the host's TLS handshakes through it. The files are the ones the
project publishes, unmodified, and are fetched at build time by
`packaging/windows/windivert/fetch.sh`.

| Component | Version | Licence |
| --- | --- | --- |
| WinDivert | 2.2.2 | LGPL-3.0-or-later or GPL-2.0-or-later, at the publisher's choice |

The WinDivert licence text is installed beside the driver, as
`WinDivert-LICENSE`, and is fetched with the driver itself.

## Licence texts

The full text of every licence named above is available at the address the
module records, and is shipped with the module in the build environment. The
Apache License 2.0 text for this project is in `LICENSE` and
`LICENSES/Apache-2.0.txt`.
