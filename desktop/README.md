![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# pqc-netgate tray app (Windows)

A tray icon that opens the pqc-netgate dashboard in a WebView2 window and shows
a notification when a connection is refused.

It builds, and it has not yet been run on Windows. The MSI carries it as an
optional feature that is off by default:

```
msiexec /i pqc-netgate.msi ADDLOCAL=Main,Tray
```

```
GOOS=windows GOARCH=amd64 go build -ldflags "-H=windowsgui" -o pqc-netgate-tray.exe .
```

The daemon has to allow your account to read from it. In `policy.toml`:

```toml
[dashboard]
read_group = "Users"
```

then restart the pqc-netgate service.
