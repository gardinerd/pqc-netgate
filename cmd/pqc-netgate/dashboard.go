// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"os"
	"os/exec"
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

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
