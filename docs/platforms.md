<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# Platforms

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Package | `.rpm`, `.deb` | `.msi` | `.pkg` |
| Sees handshakes | Yes | Yes | Yes, from a copy of the traffic |
| Blocks | Yes | Yes (x64), by holding the first segment of each hello | No, it reports only |
| Names the program behind a connection | Yes | Yes | Not yet |
| Needs | root, `nfnetlink_queue` | administrator, WinDivert (installed by the package) | root, to read `/dev/bpf` |
| Service | systemd | Windows service | launchd |
| `probe`, `policy check`, `doctor` | Yes | Yes | Yes |

On every platform the daemon fails open: if it cannot decide, the connection is
allowed. `pqc-netgate doctor` tells you which interceptor is active.

The package names carry the version, for example `pqc-netgate_1.0.0_amd64.deb`.

## Linux

Supported: RHEL, Rocky and AlmaLinux 9 and later; Debian 12 and later; Ubuntu
22.04 and 24.04. Packages are built for amd64, arm64, ppc64le and s390x.

```bash
sudo dnf install ./pqc-netgate-1.0.0-1.x86_64.rpm     # RHEL family
sudo apt install ./pqc-netgate_1.0.0_amd64.deb        # Debian, Ubuntu
sudo modprobe nfnetlink_queue
sudo systemctl enable --now pqc-netgate
sudo pqc-netgate doctor
```

The daemon installs one nftables table, `inet pqc_netgate`, and binds one
netfilter queue to it. It touches no other rule. The queue carries the
bypass flag, so if the daemon dies the kernel lets the traffic through. The
rules also depend on an entry in the table that expires after three seconds
and that the daemon renews every second, so if the daemon hangs, traffic flows
again within seconds and inspection resumes by itself when the daemon
recovers.
Ports 443 and 8443 are inspected, for TLS over TCP and for QUIC over UDP. A
refused TCP connection is closed with a TCP reset, so the program sees
"connection reset" at once instead of hanging. On a kernel without nftables
reject support, a refused outgoing hello is dropped silently.

A refused QUIC handshake is dropped, so the program sees a handshake timeout.
Browsers then retry over TCP, where the same policy applies. Only the handshake
packets of a QUIC connection pass through the daemon.

| What | Where |
| --- | --- |
| Binary | `/usr/bin/pqc-netgate` |
| Policy | `/etc/pqc-netgate/policy.toml` |
| State (pins, event log) | `/var/lib/pqc-netgate` |
| Control socket | `/run/pqc-netgate/control.sock` |
| Unit | `/etc/systemd/system/pqc-netgate.service` |

From source: `go build -o dist/pqc-netgate ./cmd/pqc-netgate`.

**Upgrade.** Install the newer package and `sudo systemctl restart pqc-netgate`.
The policy and the state stay. To roll back, install the older package.

**Uninstall.** `sudo dnf remove pqc-netgate` or `sudo apt remove pqc-netgate`.
The policy and the state stay behind, and the pins are worth keeping if you
reinstall. Remove them with `sudo rm -r /etc/pqc-netgate /var/lib/pqc-netgate`.
If the daemon was killed, remove its table with
`sudo nft delete table inet pqc_netgate`.

**Troubleshooting**

| Symptom | Fix |
| --- | --- |
| Exits at start with a message about nftables or the netfilter socket | Run as root, or grant `CAP_NET_ADMIN` and `CAP_NET_RAW`, plus `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` if programs owned by other users are to be named. If the kernel has no netfilter queue support, use a distribution kernel |
| `doctor`: `attribution: limited` | The daemon lacks `CAP_SYS_PTRACE` or `CAP_DAC_READ_SEARCH`, so a program owned by another user is reported as `unknown`. Add the capability to the unit, or run the daemon as root |
| `doctor`: netfilter queue not loaded | `sudo modprobe nfnetlink_queue` |
| Exits at start with a message about the policy | `sudo pqc-netgate policy check --config /etc/pqc-netgate/policy.toml` |
| Permission error on the state directory | A hand-written unit with `ProtectSystem=strict` needs `StateDirectory=pqc-netgate` and `RuntimeDirectory=pqc-netgate` |
| Report empty, but the host makes TLS connections | Check `doctor`. Only ports 443 and 8443 are inspected |
| The nftables table is gone | Another firewall tool flushed it. Restart the daemon and find out which tool did it |
| A blocked flow broke an application | Move the destination to an `audit` or `ratchet` zone and reload the policy |

## Windows

Windows 10 and 11, Server 2019, 2022 and 2025. The interception needs x64.
On ARM64 the binary runs but the driver is not published, so it reads nothing.

```bat
msiexec /i pqc-netgate.msi /qn /norestart
pqc-netgate doctor
```

The package carries the daemon, the policy, the service registration and the
WinDivert library and driver (`WinDivert.dll`, `WinDivert64.sys`), which must
stay beside the binary and unmodified. It installs no certificate. For a fleet,
deliver the `.msi` through Group Policy or Intune, installed at startup so the
service is running before the first logon. It is silent, so no input is needed.

The service is named `pqc-netgate`, starts automatically, and runs as an
account with administrator rights, because it opens the driver. Manage it with
`pqc-netgate service start|stop|restart|status|uninstall` or `sc.exe`.

Once the driver handles are open, the service takes the privileges it does not
use out of its own token, for good: debugging other processes, acting as part
of the operating system, creating and assigning tokens, impersonating, backing
up and restoring files, taking ownership, and the security, system environment
and memory locking privileges. It keeps the privilege to load a driver, so that
a handle can be opened again when the mode changes, and the ones every service
needs. The service logs the ones it gave up. To find out whether the removal is
the cause of a problem, set the machine environment variable
`PQC_KEEP_PRIVILEGES=1` and restart the service. The removal has not been tried
on every version of Windows, so a host that cannot do without a privilege is
worth reporting.

Windows applies the policy to every handshake and can refuse one. It opens two
WinDivert handles. One only reads, and copies every packet of a connection to
the daemon, which puts the handshake together and judges it. The other holds:
it diverts only the segment that opens a ClientHello going out or a
ServerHello coming in, and keeps it until the verdict is known. A verdict of
accept sends the segment on its way. A verdict of drop discards it and sends
the local program a TCP reset, so the connection fails at once. Retransmissions
of the segment are refused the same way.

Nothing else is held. Acknowledgements, application data and every later packet
of the connection go past the driver untouched. The daemon fails open: a
segment held for more than a second is sent on its way, stopping the daemon
sends on everything it holds, and a daemon that dies releases the driver. A
daemon that hangs is stopped within a few seconds by a small watchdog process
it starts beside itself, and the Windows service manager starts it again.

To read the handshakes and never hold one, start the daemon with
`--observe-only`. The daemon also falls back to that by itself if the driver
refuses to open the holding handle, and `doctor` says why.

| What | Where |
| --- | --- |
| Policy | `C:\ProgramData\pqc-netgate\policy.toml` |
| State | `C:\ProgramData\pqc-netgate\state` |
| Control socket | `C:\ProgramData\pqc-netgate\control.sock` |

**Upgrade.** Run the newer `.msi`, then `sc.exe stop pqc-netgate` and
`sc.exe start pqc-netgate`. The policy and the state are kept. To roll back,
install the older `.msi`.

**Uninstall.** `msiexec /x pqc-netgate.msi /qn`. The ProgramData folder stays;
remove it with `rmdir /s /q C:\ProgramData\pqc-netgate`.

**Troubleshooting**

| Symptom | Fix |
| --- | --- |
| `doctor` says the daemon is not running | `sc.exe start pqc-netgate` |
| `sc.exe query pqc-netgate` says the service does not exist | Reinstall the `.msi`, or run `pqc-netgate service install` |
| `doctor` says the interceptor is not available, or the report is empty | The service account is not an administrator, or the WinDivert files are missing from beside `pqc-netgate.exe` |
| The service stops soon after starting | `pqc-netgate policy check --config C:\ProgramData\pqc-netgate\policy.toml`, and check that the folder is writable |

## macOS

macOS 15 and later, Apple silicon and Intel. The daemon reads the handshakes
the host makes and reports them: which key exchange each one used, over TCP and
over QUIC, and SSH and STARTTLS when the policy turns them on. It reads copies
of the packets from the capture devices (`/dev/bpf`), so it is not in the path
of any connection. That means it cannot hold or refuse one. Whatever the mode
in the policy, a downgrade is recorded as one and nothing is blocked, and
`doctor` says so (`enforcement: none`). It does not yet name the program behind
a connection.

The daemon needs permission to read `/dev/bpf`, which the launch daemon has
because it runs as root. A daemon that cannot open the devices runs without
interception and says why. It reads every interface that is up, except the
loopback, and reads a network that comes up later. A VPN tunnel is read as
well, which is where the handshakes of a tunnelled connection are visible in
the clear.

Blocking on macOS needs an Apple system extension (a network content filter),
which has to be signed and approved by the user or by an MDM profile. It is
not part of this release.

```bash
sudo installer -pkg pqc-netgate.pkg -target /
sudo pqc-netgate doctor
```

The package installs the binary, the policy and a launch daemon that starts at
boot. No driver, system extension or certificate is installed.

| What | Where |
| --- | --- |
| Binary | `/usr/local/bin/pqc-netgate` |
| Policy | `/etc/pqc-netgate/policy.toml` |
| State | `/var/lib/pqc-netgate` |
| Control socket | `/var/run/pqc-netgate/control.sock` |
| launchd job | `/Library/LaunchDaemons/com.fractalsqlabs.pqc-netgate.plist` |

A fleet can deliver the package and the policy file through an MDM profile.

**Upgrade.** Run the installer again, then `sudo pqc-netgate service restart`.
**Uninstall.** `sudo pqc-netgate service uninstall` and
`sudo rm /usr/local/bin/pqc-netgate`. Remove `/etc/pqc-netgate` and
`/var/lib/pqc-netgate` by hand if you want them gone.

If the daemon is not running, load the job with
`sudo launchctl load -w /Library/LaunchDaemons/com.fractalsqlabs.pqc-netgate.plist`,
or run `sudo pqc-netgate service install`.

## Common problems on every platform

| Symptom | Cause |
| --- | --- |
| A command cannot reach the daemon | The control socket is missing or elsewhere. Pass `--control-socket` |
| `probe` reports `post-quantum: false` | The endpoint chose a classical group. Read the `offered groups` line |
| `probe` fails with a certificate error | Fix the trust store, or use `--insecure` for a one-off check |
| `probe` fails to connect | Check the address and port, and raise `--timeout` |
