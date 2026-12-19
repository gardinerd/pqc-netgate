// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/dashboard"
	"github.com/urfave/cli/v2"
)

func dashboardCommand() *cli.Command {
	return &cli.Command{
		Name:  "dashboard",
		Usage: "open a read-only view of the daemon in the browser",
		Flags: []cli.Flag{
			socketFlag(),
			&cli.BoolFlag{Name: "no-open", Usage: "print the address and do not open a browser"},
		},
		Action: dashboardAction,
	}
}

// dashboardSocket picks the socket to read from: the read-only one when this
// user can reach it, and the control socket otherwise.
func dashboardSocket(controlPath string) string {
	read := control.ReadPath(controlPath)
	if _, err := control.Call(read, control.Request{Command: "status"}); err == nil {
		return read
	}
	return controlPath
}

func dashboardAction(c *cli.Context) error {
	socket := dashboardSocket(c.String("control-socket"))
	if _, err := control.Call(socket, control.Request{Command: "status"}); err != nil {
		return cli.Exit(fmt.Sprintf("%v\nto use the dashboard as an ordinary user, an administrator sets read_group under [dashboard] in the policy, adds you to that group and restarts the daemon", err), ExitUnavailable)
	}
	server, err := dashboard.Listen(func(req control.Request) (control.Response, error) {
		return control.Call(socket, req)
	})
	if err != nil {
		return err
	}
	fmt.Println(server.URL())
	fmt.Println("the dashboard is open until you press Ctrl+C")
	if os.Geteuid() == 0 && runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, "not opening a browser as root: open the address above as yourself")
	} else if !c.Bool("no-open") {
		openBrowser(server.URL())
	}
	go func() {
		<-c.Context.Done()
		server.Close()
	}()
	err = server.Serve()
	if c.Context.Err() != nil {
		return nil
	}
	return err
}

// browserDirs are the directories the launcher is looked for in on a desktop
// that is neither Windows nor macOS. They are fixed, and a test replaces them.
var browserDirs = []string{"/usr/bin", "/usr/local/bin", "/bin"}

// openBrowser asks the desktop to open the address. The program is named by
// its full path, so that nothing placed on the search path can stand in for it.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		cmd = exec.Command(filepath.Join(root, "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", url) // #nosec G204 G702 -- the program is fixed and the argument is the local dashboard address
	case "darwin":
		cmd = exec.Command("/usr/bin/open", url) // #nosec G204 G702 -- the program is fixed and the argument is the local dashboard address
	default:
		for _, dir := range browserDirs {
			path := filepath.Join(dir, "xdg-open")
			if _, err := os.Stat(path); err == nil {
				cmd = exec.Command(path, url) // #nosec G204 G702 -- the program is fixed and the argument is the local dashboard address
				break
			}
		}
	}
	if cmd == nil {
		return
	}
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}
