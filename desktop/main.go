// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

// Command pqc-netgate-tray puts a tray icon on the desktop that shows the
// pqc-netgate dashboard and says when a connection is refused.
//
// It is an ordinary program run by the logged-in user. It reads from the
// daemon's read-only socket and can change nothing. It does not start, stop
// or supervise the daemon.
package main

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"fyne.io/systray"
	"github.com/go-toast/toast"
	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/dashboard"
)

//go:embed icon.ico
var icon []byte

// windowIcon is the number of the icon among the resources of the executable,
// which is what the title bar and the taskbar show for the window.
const windowIcon = 1

func main() {
	// The window is a process of its own, because the tray icon and the
	// web view each need the main thread.
	if len(os.Args) == 3 && os.Args[1] == "--window" {
		showWindow(os.Args[2])
		return
	}
	if !firstCopy() {
		return
	}
	systray.Run(ready, func() {})
}

// firstCopy says whether this is the only copy of the icon. The icon starts at
// sign-in, from the Start menu and at the end of an install, and two icons
// would be one too many. The name is per session, so each user has their own.
func firstCopy() bool {
	name, err := windows.UTF16PtrFromString(`Local\pqc-netgate-tray`)
	if err != nil {
		return true
	}
	_, err = windows.CreateMutex(nil, false, name)
	return err != windows.ERROR_ALREADY_EXISTS
}

func showWindow(url string) {
	view := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus:     true,
		WindowOptions: webview2.WindowOptions{Title: "pqc-netgate", Width: 1100, Height: 760, Center: true, IconId: windowIcon},
	})
	if view == nil {
		os.Exit(1)
	}
	defer view.Destroy()
	view.Navigate(url)
	view.Run()
}

func ready() {
	systray.SetIcon(icon)
	systray.SetTooltip("pqc-netgate")
	open := systray.AddMenuItem("Open dashboard", "See what pqc-netgate has recorded")
	last := systray.AddMenuItem("Why was the last connection refused?", "Open the explanation")
	last.Disable()
	state := systray.AddMenuItem("Connecting to the daemon", "")
	state.Disable()
	systray.AddSeparator()
	quit := systray.AddMenuItem("Quit", "Close this icon. The firewall keeps running.")

	socket := control.ReadPath(control.DefaultPath())
	ask := func(req control.Request) (control.Response, error) { return control.Call(socket, req) }
	server, err := dashboard.Listen(ask)
	if err != nil {
		state.SetTitle("The dashboard could not start")
		return
	}
	go server.Serve()

	var mu sync.Mutex
	var refused string
	show := func(url string) {
		self, err := os.Executable()
		if err != nil {
			return
		}
		cmd := exec.Command(self, "--window", url)
		if cmd.Start() == nil {
			go cmd.Wait()
		}
	}
	go watch(ask, state, func(host string) {
		mu.Lock()
		refused = host
		mu.Unlock()
		last.Enable()
		notify(whyURL(server.URL(), host))
	})
	go func() {
		for {
			select {
			case <-open.ClickedCh:
				show(server.URL())
			case <-last.ClickedCh:
				mu.Lock()
				host := refused
				mu.Unlock()
				show(whyURL(server.URL(), host))
			case <-quit.ClickedCh:
				server.Close()
				systray.Quit()
				return
			}
		}
	}()
}

func watch(ask dashboard.Ask, state *systray.MenuItem, onRefused func(host string)) {
	var cursor uint64
	var lastNotice time.Time
	for ; ; time.Sleep(2 * time.Second) {
		resp, err := ask(control.Request{Command: "events", Since: "1m", Cursor: cursor, Filter: []byte(`{"blocked":true}`)})
		if err != nil || !resp.OK {
			state.SetTitle("The daemon cannot be reached")
			continue
		}
		state.SetTitle("Connected to the daemon")
		hosts, next, err := refusals(resp.Data)
		if err != nil {
			continue
		}
		first := cursor == 0
		cursor = next
		if first || len(hosts) == 0 || time.Since(lastNotice) < 30*time.Second {
			continue
		}
		lastNotice = time.Now()
		onRefused(hosts[len(hosts)-1])
	}
}

// notify shows a notification. Its text is fixed: the notification is raised
// through PowerShell, and nothing chosen by a remote server goes into it.
func notify(url string) {
	n := toast.Notification{
		AppID:               "pqc-netgate",
		Title:               "Connection refused",
		Message:             "pqc-netgate refused a connection from this computer. Open it to see why.",
		ActivationType:      "protocol",
		ActivationArguments: url,
	}
	if err := n.Push(); err != nil {
		fmt.Fprintln(os.Stderr, "notification:", err)
	}
}
