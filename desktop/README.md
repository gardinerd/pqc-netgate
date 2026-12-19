![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](../pqc-netgate.jpg)

# pqc-netgate tray app (Windows)

A tray icon that opens the pqc-netgate dashboard in a WebView2 window and shows
a notification when a connection is refused.

The `.msi` installs it, puts it in the Start menu and starts it when a user
signs in. Only one copy runs for each user. An install without it:

```
msiexec /i pqc-netgate-1.0.0-x64.msi ADDLOCAL=Main
```

To build it from the source:

```
GOOS=windows GOARCH=amd64 go build -ldflags "-H=windowsgui" -o pqc-netgate-tray.exe .
```

The daemon has to allow your account to read from it. The packaged policy
does, by naming the Users group in `read_group`. If you changed it, make sure
the account that runs the icon is a member of the group you named, then restart
the pqc-netgate service.
