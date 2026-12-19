<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](pqc-netgate.jpg)

# Third-party notices

`pqc-netgate` is distributed under the Apache License 2.0. The programs it ships
are built from the software listed here, each under its own licence. The full
text of every licence is in `THIRD-PARTY-LICENSES.txt`, which is installed
with the product, and the text of the project's own licence is in `LICENSE`.

## The daemon

The daemon and the command line are one program. Each platform's build links
only the modules that platform needs, so the last column says where each one is
used.

| Module | Version | Licence | Used on |
| --- | --- | --- | --- |
| `github.com/cpuguy83/go-md2man/v2` | v2.0.7 | MIT | Linux, macOS, Windows |
| `github.com/pelletier/go-toml/v2` | v2.4.3 | MIT | Linux, macOS, Windows |
| `github.com/russross/blackfriday/v2` | v2.1.0 | BSD-2-Clause | Linux, macOS, Windows |
| `github.com/urfave/cli/v2` | v2.27.7 | MIT | Linux, macOS, Windows |
| `github.com/xrash/smetrics` | v0.0.0-20261013231157-39c47d93efba | MIT | Linux, macOS, Windows |
| `golang.org/x/sys` | v0.51.0 | BSD-3-Clause | Linux, macOS, Windows |
| `golang.org/x/net` | v0.65.0 | BSD-3-Clause | Linux, macOS |
| `github.com/google/nftables` | v0.3.0 | Apache-2.0 | Linux |
| `github.com/mdlayher/netlink` | v1.11.2 | MIT | Linux |
| `github.com/mdlayher/socket` | v0.8.0 | MIT | Linux |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause | Linux |
| `github.com/tailscale/wf` | v0.0.0-20261217075928-a7e78b7e3968 | BSD-3-Clause | Windows |
| `go4.org/netipx` | v0.0.0-20260823151212-3075585bcbeb | BSD-3-Clause | Windows |

`github.com/tailscale/wf` controls the Windows Filtering Platform. It holds the
filters of the zones that fail closed, and `go4.org/netipx` is the address
library it builds on. `github.com/google/nftables` and `github.com/mdlayher/netlink`
write the firewall rules and read the netfilter queue on Linux.

The Go standard library is distributed under the BSD-3-Clause licence and is
covered by the Go project's own distribution terms. Its licence text is in
`THIRD-PARTY-LICENSES.txt` as well.

## Components shipped with the product

The Windows package carries the WinDivert packet diversion driver, because the
daemon reads the host's TLS handshakes through it. The files are the ones the
project publishes, unmodified, and are fetched at build time by
`packaging/windows/windivert/fetch.sh`.

| Component | Version | Licence |
| --- | --- | --- |
| WinDivert | 2.2.2 | LGPL-3.0-or-later or GPL-2.0-or-later, at the publisher's choice |

The WinDivert licence text is installed beside the driver, as
`WinDivert-LICENSE`, and is fetched with the driver itself. The daemon loads
the library at run time and does not modify it, so it can be replaced with
another build of the same version. The source of WinDivert is published at
<https://github.com/basil00/WinDivert>.

## The dashboard

The dashboard page is built with the JavaScript libraries below. The build
bundles them into `internal/dashboard/dist`, which is embedded in the binary
and in the tray application.

| Package | Version | Licence |
| --- | --- | --- |
| `react` | 18.3.1 | MIT |
| `react-dom` | 18.3.1 | MIT |
| `scheduler` | 0.23.2 | MIT |

## The Windows tray application

The tray application is a separate Go module in `desktop`. It builds against
the modules below, in addition to this project's own packages and
`golang.org/x/sys`.

| Module | Version | Licence |
| --- | --- | --- |
| `fyne.io/systray` | v1.12.2 | Apache-2.0 |
| `github.com/go-toast/toast` | v0.0.0-20190211030409-01e6764cf0a4 | MIT |
| `github.com/godbus/dbus/v5` | v5.2.4 | BSD-2-Clause |
| `github.com/jchv/go-webview2` | v0.0.0-20260205173254-56598839c808 | MIT |
| `github.com/jchv/go-winloader` | v0.0.0-20250406163304-c1995be93bd1 | ISC |
| `github.com/nu7hatch/gouuid` | v0.0.0-20131221200532-179d4d0c4d8d | MIT |

`github.com/jchv/go-webview2` embeds Microsoft's `WebView2Loader.dll`, which is
distributed under its own licence, a BSD-3-Clause licence from Microsoft
Corporation. The text is in `THIRD-PARTY-LICENSES.txt`. The window uses the
Microsoft Edge WebView2 runtime that Windows provides. The package does not
carry the runtime.

## Keeping this current

`THIRD-PARTY-LICENSES.txt` is generated from the modules each program is built
from, by `go run ./scripts/licenses`. The build and test script runs the same
program with `-check`, which fails when the licence file is out of date, when a
module is built in and is not listed in the tables above, or when a table lists
a module that no program uses.
