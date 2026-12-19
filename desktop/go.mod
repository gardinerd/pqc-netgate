module github.com/gardinerd/pqc-netgate/desktop

go 1.24.0

require (
	fyne.io/systray v1.11.0
	github.com/go-toast/toast v0.0.0-20190211030409-01e6764cf0a4
	github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808
	github.com/gardinerd/pqc-netgate v0.0.0
)

require (
	github.com/godbus/dbus/v5 v5.1.0 // indirect
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
	github.com/nu7hatch/gouuid v0.0.0-20131221200532-179d4d0c4d8d // indirect
	golang.org/x/sys v0.31.0 // indirect
)

replace github.com/gardinerd/pqc-netgate => ../
