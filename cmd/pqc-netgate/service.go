// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/urfave/cli/v2"
)

// serviceName is the name the service is registered under.
const serviceName = "pqc-netgate"

// unitDir is the directory the systemd unit file is written to.
var unitDir = "/etc/systemd/system"

// launchDaemonDir is the directory the macOS launch daemon is written to.
var launchDaemonDir = "/Library/LaunchDaemons"

// targetOS is the operating system the service is managed for.
var targetOS = runtime.GOOS

// serviceRunner runs the platform's service manager.
var serviceRunner = run

// serviceCommand manages the operating system's service.
func serviceCommand() *cli.Command {
	return &cli.Command{
		Name:  "service",
		Usage: "manage the service",
		Subcommands: []*cli.Command{
			{
				Name:  "install",
				Usage: "install the service",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "config", Value: defaultConfigPath()},
					&cli.StringFlag{Name: "state-dir", Value: defaultStateDir()},
				},
				Action: func(c *cli.Context) error { return installService(c.String("config"), c.String("state-dir")) },
			},
			{
				Name:   "uninstall",
				Usage:  "remove the service",
				Action: func(c *cli.Context) error { return uninstallService() },
			},
			{
				Name:   "start",
				Usage:  "start the service",
				Action: func(c *cli.Context) error { return serviceAction("start") },
			},
			{
				Name:   "stop",
				Usage:  "stop the service",
				Action: func(c *cli.Context) error { return serviceAction("stop") },
			},
			{
				Name:   "restart",
				Usage:  "restart the service",
				Action: func(c *cli.Context) error { return serviceAction("restart") },
			},
			{
				Name:   "status",
				Usage:  "show the state of the service",
				Action: func(c *cli.Context) error { return serviceAction("status") },
			},
		},
	}
}

// binaryPath returns the path of the running binary.
func binaryPath() string {
	path, err := os.Executable()
	if err != nil {
		return serviceName
	}
	return path
}

// unitArgument quotes a path for a systemd unit file, so that a path with a
// space or a quote in it is still one argument.
func unitArgument(path string) string {
	escaped := strings.ReplaceAll(path, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func installService(config, stateDir string) error {
	switch targetOS {
	case "linux":
		unit := fmt.Sprintf(`[Unit]
Description=Post-quantum cryptography firewall and downgrade enforcer
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=root
Group=root

# The netfilter queue is a kernel module. It is loaded on demand, and a
# kernel that has it built in simply has nothing to load.
ExecStartPre=-/sbin/modprobe nfnetlink_queue

ExecStart=%s daemon run --config %s --state-dir %s
Restart=always
RestartSec=2
KillSignal=SIGTERM
TimeoutStopSec=30

# The state and the control socket get their own directories, so that the
# read only file system below does not stop the daemon from writing them.
StateDirectory=pqc-netgate
StateDirectoryMode=0700
RuntimeDirectory=pqc-netgate
RuntimeDirectoryMode=0750

StandardOutput=journal
StandardError=journal
SyslogIdentifier=pqc-netgate

# The capabilities the daemon actually needs. It keeps the network stack, so
# the netfilter queue and the nftables table keep working. The two SET
# capabilities are used to start helper processes as an unprivileged user.
#
# CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH let the daemon read which program
# owns a connection when that program belongs to another user, such as a
# service that runs as its own account. Without them the connection is
# reported as unknown and does not match a zone that names the program.
# Removing them is safe for a host where every program runs as root, and
# "pqc-netgate doctor" says so when they are missing.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_SYS_PTRACE CAP_DAC_READ_SEARCH

# The sandbox. The netfilter queue and the nftables table need the host's
# network stack, so the daemon keeps the host's namespaces and interfaces.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectControlGroups=true
ProtectKernelTunables=true
ProtectKernelLogs=true
ProtectHostname=true
ProtectClock=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`, unitArgument(binaryPath()), unitArgument(config), unitArgument(stateDir))
		path := filepath.Join(unitDir, serviceName+".service")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- the service manager reads the unit directory
			return err
		}
		if err := os.WriteFile(path, []byte(unit), 0o644); err != nil { // #nosec G306 -- the service manager reads the unit file
			return err
		}
		_ = serviceRunner("systemctl", "daemon-reload")
		fmt.Printf("installed %s\n", path)
		return serviceRunner("systemctl", "enable", serviceName)
	case "windows":
		binPath := fmt.Sprintf("\"%s\" daemon run --config \"%s\" --state-dir \"%s\"", binaryPath(), config, stateDir)
		return serviceRunner("sc.exe", "create", serviceName, "binPath=", binPath, "DisplayName=", serviceName, "start=auto")
	case "darwin":
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.github.gardinerd.pqc-netgate</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>daemon</string>
    <string>run</string>
    <string>--config</string>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
`, binaryPath(), config)
		path := filepath.Join(launchDaemonDir, "io.github.gardinerd.pqc-netgate.plist")
		if err := os.WriteFile(path, []byte(plist), 0o644); err != nil { // #nosec G306 -- launchd reads the job file
			return err
		}
		fmt.Printf("installed %s\n", path)
		return serviceRunner("launchctl", "load", "-w", path)
	default:
		return fmt.Errorf("services are not managed on %s", targetOS)
	}
}

func uninstallService() error {
	switch targetOS {
	case "linux":
		_ = serviceRunner("systemctl", "disable", "--now", serviceName)
		path := filepath.Join(unitDir, serviceName+".service")
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		_ = serviceRunner("systemctl", "daemon-reload")
		fmt.Println("the service was removed")
		return nil
	case "windows":
		return serviceRunner("sc.exe", "delete", serviceName)
	case "darwin":
		path := filepath.Join(launchDaemonDir, "io.github.gardinerd.pqc-netgate.plist")
		_ = serviceRunner("launchctl", "unload", "-w", path)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		fmt.Println("the service was removed")
		return nil
	default:
		return fmt.Errorf("services are not managed on %s", targetOS)
	}
}

func serviceAction(action string) error {
	switch targetOS {
	case "linux":
		return serviceRunner("systemctl", action, serviceName)
	case "windows":
		switch action {
		case "start":
			return serviceRunner("sc.exe", "start", serviceName)
		case "stop":
			return serviceRunner("sc.exe", "stop", serviceName)
		case "restart":
			_ = serviceRunner("sc.exe", "stop", serviceName)
			return serviceRunner("sc.exe", "start", serviceName)
		default:
			return serviceRunner("sc.exe", "query", serviceName)
		}
	case "darwin":
		label := "io.github.gardinerd.pqc-netgate"
		switch action {
		case "start":
			return serviceRunner("launchctl", "start", label)
		case "stop":
			return serviceRunner("launchctl", "stop", label)
		case "restart":
			_ = serviceRunner("launchctl", "stop", label)
			return serviceRunner("launchctl", "start", label)
		default:
			return serviceRunner("launchctl", "list", label)
		}
	default:
		return fmt.Errorf("services are not managed on %s", targetOS)
	}
}

// run runs a command and passes its output through.
func run(name string, args ...string) error {
	cmd := exec.Command(name, args...) // #nosec G204 -- the arguments are fixed by the caller, never taken from input
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if text != "" {
		fmt.Println(text)
	}
	return err
}
