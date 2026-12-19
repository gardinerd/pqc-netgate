// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeManager stands in for the platform's service manager. It records what
// it was asked to do and can refuse a command the way a real manager does.
type fakeManager struct {
	calls [][]string
	// refuse decides whether a call fails. A nil refuse accepts everything.
	refuse func(args []string) error
}

func (m *fakeManager) run(name string, args ...string) error {
	m.calls = append(m.calls, append([]string{name}, args...))
	if m.refuse != nil {
		return m.refuse(args)
	}
	return nil
}

// useFakeManager puts the fake manager in place of the platform's service
// manager for the duration of the test.
func useFakeManager(t *testing.T, refuse func(args []string) error) *fakeManager {
	t.Helper()
	manager := &fakeManager{refuse: refuse}
	original := serviceRunner
	serviceRunner = manager.run
	t.Cleanup(func() { serviceRunner = original })
	return manager
}

// useTemporaryUnitDir points the unit file at a temporary directory for the
// duration of the test.
func useTemporaryUnitDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	original := unitDir
	unitDir = dir
	t.Cleanup(func() { unitDir = original })
	return dir
}

// requireLinux skips the test when it is not running on Linux.
//
// The unit file, the service manager commands and the paths in them are
// Linux things, so the tests that check them only mean something there.
func requireLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the service is managed differently on this platform")
	}
}

// TestServiceCommandTree checks the shape of the service command.
func TestServiceCommandTree(t *testing.T) {
	cmd := serviceCommand()
	if cmd.Name != "service" {
		t.Errorf("name: got %q, want %q", cmd.Name, "service")
	}
	if cmd.Usage != "manage the service" {
		t.Errorf("usage: got %q, want %q", cmd.Usage, "manage the service")
	}
	want := []string{"install", "uninstall", "start", "stop", "restart", "status"}
	if len(cmd.Subcommands) != len(want) {
		t.Fatalf("subcommands: got %d, want %d", len(cmd.Subcommands), len(want))
	}
	for i, name := range want {
		if cmd.Subcommands[i].Name != name {
			t.Errorf("subcommand %d: got %q, want %q", i, cmd.Subcommands[i].Name, name)
		}
		if cmd.Subcommands[i].Action == nil {
			t.Errorf("subcommand %q has no action", cmd.Subcommands[i].Name)
		}
	}
}

// TestInstallService checks that the unit file is written with the settings
// the daemon needs.
func TestInstallService(t *testing.T) {
	requireLinux(t)
	dir := useTemporaryUnitDir(t)
	manager := useFakeManager(t, nil)

	config := filepath.Join(t.TempDir(), "policy.toml")
	state := filepath.Join(t.TempDir(), "state")
	if err := installService(config, state); err != nil {
		t.Fatalf("the installation failed: %v", err)
	}

	path := filepath.Join(dir, serviceName+".service")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the unit file was not written: %v", err)
	}
	unit := string(data)
	want := []string{
		"[Unit]",
		"Description=Post-quantum cryptography firewall and downgrade enforcer",
		"After=network-online.target",
		"[Service]",
		"Type=simple",
		// The paths are quoted, so that a path with a space in it is still
		// one argument.
		"ExecStart=\"" + binaryPath() + "\" daemon run --config \"" + config + "\" --state-dir \"" + state + "\"",
		"Restart=always",
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"PrivateTmp=true",
		"[Install]",
		"WantedBy=multi-user.target",
	}
	for _, line := range want {
		if !strings.Contains(unit, line) {
			t.Errorf("the unit file has no %q:\n%s", line, unit)
		}
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("cannot read the unit file: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("the unit file has mode %v, want %v", info.Mode().Perm(), os.FileMode(0o644))
	}

	if len(manager.calls) != 2 {
		t.Fatalf("the service manager was asked %d times, want twice", len(manager.calls))
	}
	if manager.calls[0][0] != "systemctl" || manager.calls[0][1] != "daemon-reload" {
		t.Errorf("the service manager was not asked to reload: %v", manager.calls[0])
	}
	if manager.calls[1][0] != "systemctl" || manager.calls[1][1] != "enable" || manager.calls[1][2] != serviceName {
		t.Errorf("the service was not enabled: %v", manager.calls[1])
	}
}

// TestInstallServiceReportsAFailure checks that a service manager that
// refuses the installation is reported.
func TestInstallServiceReportsAFailure(t *testing.T) {
	requireLinux(t)
	useTemporaryUnitDir(t)
	useFakeManager(t, func(args []string) error {
		if len(args) > 0 && args[0] == "enable" {
			return errors.New("the service manager refused the unit")
		}
		return nil
	})
	err := installService("/etc/pqc-netgate/policy.toml", "/var/lib/pqc-netgate")
	if err == nil {
		t.Fatal("the installation should have failed")
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Errorf("error: got %q, want it to report the refusal", err.Error())
	}
}

// TestUninstallService checks that the unit file is removed and that the
// service is stopped.
func TestUninstallService(t *testing.T) {
	requireLinux(t)
	dir := useTemporaryUnitDir(t)
	manager := useFakeManager(t, nil)

	path := filepath.Join(dir, serviceName+".service")
	if err := os.WriteFile(path, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatalf("cannot write the unit file: %v", err)
	}
	if err := uninstallService(); err != nil {
		t.Fatalf("the removal failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the unit file is still there: %v", err)
	}
	if len(manager.calls) != 2 {
		t.Fatalf("the service manager was asked %d times, want twice", len(manager.calls))
	}
	if manager.calls[0][1] != "disable" || manager.calls[0][2] != "--now" || manager.calls[0][3] != serviceName {
		t.Errorf("the service was not stopped: %v", manager.calls[0])
	}
	if manager.calls[1][1] != "daemon-reload" {
		t.Errorf("the service manager was not asked to reload: %v", manager.calls[1])
	}
}

// TestUninstallServiceWithoutAUnitFile checks that removing a service that
// is not installed succeeds.
func TestUninstallServiceWithoutAUnitFile(t *testing.T) {
	requireLinux(t)
	useTemporaryUnitDir(t)
	useFakeManager(t, nil)
	if err := uninstallService(); err != nil {
		t.Fatalf("the removal failed: %v", err)
	}
}

// TestServiceAction checks that every action reaches the service manager.
func TestServiceAction(t *testing.T) {
	requireLinux(t)
	cases := []struct {
		action string
		want   []string
	}{
		{"start", []string{"systemctl", "start", serviceName}},
		{"stop", []string{"systemctl", "stop", serviceName}},
		{"restart", []string{"systemctl", "restart", serviceName}},
		{"status", []string{"systemctl", "status", serviceName}},
	}
	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			manager := useFakeManager(t, nil)
			if err := serviceAction(tc.action); err != nil {
				t.Fatalf("the action failed: %v", err)
			}
			if len(manager.calls) != 1 {
				t.Fatalf("the service manager was asked %d times, want once", len(manager.calls))
			}
			got := manager.calls[0]
			if len(got) != len(tc.want) {
				t.Fatalf("the service manager was asked for %v, want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("argument %d: got %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// TestServiceActionRejectsAnUnknownAction checks that an action the service
// manager does not know is reported rather than ignored.
func TestServiceActionRejectsAnUnknownAction(t *testing.T) {
	requireLinux(t)
	known := map[string]bool{
		"daemon-reload": true, "enable": true, "disable": true,
		"start": true, "stop": true, "restart": true, "status": true,
	}
	useFakeManager(t, func(args []string) error {
		if len(args) == 0 || !known[args[0]] {
			return errors.New("unknown action " + strings.Join(args, " "))
		}
		return nil
	})
	err := serviceAction("wobble")
	if err == nil {
		t.Fatal("the action should have failed")
	}
	if !strings.Contains(err.Error(), "wobble") {
		t.Errorf("error: got %q, want it to name the unknown action", err.Error())
	}
}

// TestServiceSubcommands checks that the service subcommands drive the same
// code as the functions above.
func TestServiceSubcommands(t *testing.T) {
	requireLinux(t)
	dir := useTemporaryUnitDir(t)
	manager := useFakeManager(t, nil)

	config := filepath.Join(t.TempDir(), "policy.toml")
	state := filepath.Join(t.TempDir(), "state")
	if _, err := runCLI(t, "service", "install", "--config", config, "--state-dir", state); err != nil {
		t.Fatalf("the installation failed: %v", err)
	}
	path := filepath.Join(dir, serviceName+".service")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the unit file was not written: %v", err)
	}

	if _, err := runCLI(t, "service", "status"); err != nil {
		t.Fatalf("the status failed: %v", err)
	}
	for _, action := range []string{"start", "stop", "restart"} {
		if _, err := runCLI(t, "service", action); err != nil {
			t.Fatalf("the %s failed: %v", action, err)
		}
	}
	if _, err := runCLI(t, "service", "uninstall"); err != nil {
		t.Fatalf("the removal failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the unit file is still there: %v", err)
	}
	for _, call := range manager.calls {
		if call[0] != "systemctl" {
			t.Errorf("the service manager was asked for %v", call)
		}
	}
}

// usePlatform picks the operating system the service is managed for during
// the test.
func usePlatform(t *testing.T, name string) {
	t.Helper()
	original := targetOS
	targetOS = name
	t.Cleanup(func() { targetOS = original })
}

// useTemporaryLaunchDaemonDir points the macOS launch daemon at a temporary
// directory for the duration of the test.
func useTemporaryLaunchDaemonDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	original := launchDaemonDir
	launchDaemonDir = dir
	t.Cleanup(func() { launchDaemonDir = original })
	return dir
}

// TestInstallServiceOnWindows checks that the service is registered with the
// Windows service manager.
func TestInstallServiceOnWindows(t *testing.T) {
	usePlatform(t, "windows")
	manager := useFakeManager(t, nil)

	if err := installService("policy.toml", "state"); err != nil {
		t.Fatalf("the installation failed: %v", err)
	}
	if len(manager.calls) != 1 {
		t.Fatalf("the service manager was asked %d times, want once", len(manager.calls))
	}
	call := manager.calls[0]
	if call[0] != "sc.exe" || call[1] != "create" || call[2] != serviceName {
		t.Errorf("the service was not created: %v", call)
	}
	if !strings.Contains(strings.Join(call, " "), "binPath=") {
		t.Errorf("the path of the program is missing: %v", call)
	}
	if call[len(call)-1] != "start=auto" {
		t.Errorf("the service does not start with the machine: %v", call)
	}
}

// TestInstallServiceOnMacOS checks that the launch daemon is written with
// the settings the daemon needs.
func TestInstallServiceOnMacOS(t *testing.T) {
	usePlatform(t, "darwin")
	dir := useTemporaryLaunchDaemonDir(t)
	manager := useFakeManager(t, nil)

	if err := installService("/etc/pqc-netgate/policy.toml", "/var/lib/pqc-netgate"); err != nil {
		t.Fatalf("the installation failed: %v", err)
	}
	path := filepath.Join(dir, "io.github.gardinerd.pqc-netgate.plist")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the launch daemon was not written: %v", err)
	}
	plist := string(data)
	for _, line := range []string{
		"<key>Label</key><string>io.github.gardinerd.pqc-netgate</string>",
		"<string>daemon</string>",
		"<string>run</string>",
		"<string>/etc/pqc-netgate/policy.toml</string>",
		"<key>RunAtLoad</key><true/>",
		"<key>KeepAlive</key><true/>",
	} {
		if !strings.Contains(plist, line) {
			t.Errorf("the launch daemon has no %q:\n%s", line, plist)
		}
	}
	if len(manager.calls) != 1 {
		t.Fatalf("the service manager was asked %d times, want once", len(manager.calls))
	}
	if manager.calls[0][0] != "launchctl" || manager.calls[0][1] != "load" {
		t.Errorf("the launch daemon was not loaded: %v", manager.calls[0])
	}
}

// TestUninstallServiceOnWindows checks that the service is removed from the
// Windows service manager.
func TestUninstallServiceOnWindows(t *testing.T) {
	usePlatform(t, "windows")
	manager := useFakeManager(t, nil)
	if err := uninstallService(); err != nil {
		t.Fatalf("the removal failed: %v", err)
	}
	if len(manager.calls) != 1 {
		t.Fatalf("the service manager was asked %d times, want once", len(manager.calls))
	}
	if manager.calls[0][0] != "sc.exe" || manager.calls[0][1] != "delete" || manager.calls[0][2] != serviceName {
		t.Errorf("the service was not deleted: %v", manager.calls[0])
	}
}

// TestUninstallServiceOnMacOS checks that the launch daemon is unloaded and
// removed.
func TestUninstallServiceOnMacOS(t *testing.T) {
	usePlatform(t, "darwin")
	dir := useTemporaryLaunchDaemonDir(t)
	manager := useFakeManager(t, nil)

	path := filepath.Join(dir, "io.github.gardinerd.pqc-netgate.plist")
	if err := os.WriteFile(path, []byte("plist"), 0o644); err != nil {
		t.Fatalf("cannot write the launch daemon: %v", err)
	}
	if err := uninstallService(); err != nil {
		t.Fatalf("the removal failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the launch daemon is still there: %v", err)
	}
	if len(manager.calls) != 1 {
		t.Fatalf("the service manager was asked %d times, want once", len(manager.calls))
	}
	if manager.calls[0][0] != "launchctl" || manager.calls[0][1] != "unload" {
		t.Errorf("the launch daemon was not unloaded: %v", manager.calls[0])
	}
}

// TestServiceActionOnWindows checks that the actions reach the Windows
// service manager.
func TestServiceActionOnWindows(t *testing.T) {
	cases := []struct {
		action string
		want   []string
	}{
		{"start", []string{"sc.exe", "start", serviceName}},
		{"stop", []string{"sc.exe", "stop", serviceName}},
		{"restart", []string{"sc.exe", "stop", serviceName}},
		{"status", []string{"sc.exe", "query", serviceName}},
	}
	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			usePlatform(t, "windows")
			manager := useFakeManager(t, nil)
			if err := serviceAction(tc.action); err != nil {
				t.Fatalf("the action failed: %v", err)
			}
			if len(manager.calls) == 0 {
				t.Fatal("the service manager was not asked")
			}
			if manager.calls[0][0] != "sc.exe" {
				t.Errorf("the service manager was asked for %v", manager.calls[0])
			}
			for i := 0; i < len(tc.want) && i < len(manager.calls[0]); i++ {
				if manager.calls[0][i] != tc.want[i] {
					t.Errorf("argument %d: got %q, want %q", i, manager.calls[0][i], tc.want[i])
				}
			}
		})
	}
}

// TestServiceActionOnMacOS checks that the actions reach the launch daemon
// manager.
func TestServiceActionOnMacOS(t *testing.T) {
	cases := []struct {
		action string
		want   []string
	}{
		{"start", []string{"launchctl", "start", "io.github.gardinerd.pqc-netgate"}},
		{"stop", []string{"launchctl", "stop", "io.github.gardinerd.pqc-netgate"}},
		{"restart", []string{"launchctl", "stop", "io.github.gardinerd.pqc-netgate"}},
		{"status", []string{"launchctl", "list", "io.github.gardinerd.pqc-netgate"}},
	}
	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			usePlatform(t, "darwin")
			manager := useFakeManager(t, nil)
			if err := serviceAction(tc.action); err != nil {
				t.Fatalf("the action failed: %v", err)
			}
			if len(manager.calls) == 0 {
				t.Fatal("the service manager was not asked")
			}
			if manager.calls[0][0] != "launchctl" {
				t.Errorf("the service manager was asked for %v", manager.calls[0])
			}
			for i := 0; i < len(tc.want) && i < len(manager.calls[0]); i++ {
				if manager.calls[0][i] != tc.want[i] {
					t.Errorf("argument %d: got %q, want %q", i, manager.calls[0][i], tc.want[i])
				}
			}
		})
	}
}

// TestServiceOnAnUnknownPlatform checks that a platform without a service
// manager says so.
func TestServiceOnAnUnknownPlatform(t *testing.T) {
	usePlatform(t, "plan9")
	useFakeManager(t, nil)

	if err := installService("policy.toml", "state"); err == nil {
		t.Error("the installation should have failed")
	} else if !strings.Contains(err.Error(), "plan9") {
		t.Errorf("error: got %q, want it to name the platform", err.Error())
	}
	if err := uninstallService(); err == nil {
		t.Error("the removal should have failed")
	} else if !strings.Contains(err.Error(), "plan9") {
		t.Errorf("error: got %q, want it to name the platform", err.Error())
	}
	if err := serviceAction("start"); err == nil {
		t.Error("the action should have failed")
	} else if !strings.Contains(err.Error(), "plan9") {
		t.Errorf("error: got %q, want it to name the platform", err.Error())
	}
}

// TestInstallServiceReportsAUnitItCannotWrite checks that a unit file that
// cannot be written is reported.
func TestInstallServiceReportsAUnitItCannotWrite(t *testing.T) {
	requireLinux(t)
	useFakeManager(t, nil)

	t.Run("the directory cannot be made", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "blocker")
		if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
			t.Fatalf("cannot write the blocker: %v", err)
		}
		original := unitDir
		unitDir = filepath.Join(blocker, "systemd")
		t.Cleanup(func() { unitDir = original })
		if err := installService("policy.toml", "state"); err == nil {
			t.Fatal("the installation should have failed")
		}
	})

	t.Run("the unit file cannot be written", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, serviceName+".service"), 0o755); err != nil {
			t.Fatalf("cannot make the blocker: %v", err)
		}
		original := unitDir
		unitDir = dir
		t.Cleanup(func() { unitDir = original })
		if err := installService("policy.toml", "state"); err == nil {
			t.Fatal("the installation should have failed")
		}
	})
}

// TestUninstallServiceReportsAUnitItCannotRemove checks that a unit file
// that cannot be removed is reported.
func TestUninstallServiceReportsAUnitItCannotRemove(t *testing.T) {
	useFakeManager(t, nil)

	t.Run("on linux", func(t *testing.T) {
		usePlatform(t, "linux")
		dir := t.TempDir()
		blocker := filepath.Join(dir, serviceName+".service")
		if err := os.MkdirAll(blocker, 0o755); err != nil {
			t.Fatalf("cannot make the blocker: %v", err)
		}
		if err := os.WriteFile(filepath.Join(blocker, "child"), []byte("in the way"), 0o600); err != nil {
			t.Fatalf("cannot write the blocker: %v", err)
		}
		original := unitDir
		unitDir = dir
		t.Cleanup(func() { unitDir = original })
		if err := uninstallService(); err == nil {
			t.Fatal("the removal should have failed")
		}
	})

	t.Run("on macOS", func(t *testing.T) {
		usePlatform(t, "darwin")
		dir := t.TempDir()
		blocker := filepath.Join(dir, "io.github.gardinerd.pqc-netgate.plist")
		if err := os.MkdirAll(blocker, 0o755); err != nil {
			t.Fatalf("cannot make the blocker: %v", err)
		}
		if err := os.WriteFile(filepath.Join(blocker, "child"), []byte("in the way"), 0o600); err != nil {
			t.Fatalf("cannot write the blocker: %v", err)
		}
		original := launchDaemonDir
		launchDaemonDir = dir
		t.Cleanup(func() { launchDaemonDir = original })
		if err := uninstallService(); err == nil {
			t.Fatal("the removal should have failed")
		}
	})
}

// TestInstallServiceOnMacOSReportsAFileItCannotWrite checks that a launch
// daemon that cannot be written is reported.
func TestInstallServiceOnMacOSReportsAFileItCannotWrite(t *testing.T) {
	usePlatform(t, "darwin")
	useFakeManager(t, nil)

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "io.github.gardinerd.pqc-netgate.plist"), 0o755); err != nil {
		t.Fatalf("cannot make the blocker: %v", err)
	}
	original := launchDaemonDir
	launchDaemonDir = dir
	t.Cleanup(func() { launchDaemonDir = original })
	if err := installService("policy.toml", "state"); err == nil {
		t.Fatal("the installation should have failed")
	}
}

// TestBinaryPath checks that the path of the running binary is found.
func TestBinaryPath(t *testing.T) {
	path := binaryPath()
	if path == "" {
		t.Fatal("the path of the binary is empty")
	}
	if path == serviceName {
		return
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the path of the binary does not exist: %v", err)
	}
}

// TestRun checks that a command is run and that its output is passed on.
func TestRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the small commands this test uses are not programs on windows")
	}
	t.Run("a command that succeeds", func(t *testing.T) {
		out := captureOutput(t, func() {
			if err := run("echo", "hello"); err != nil {
				t.Errorf("the command failed: %v", err)
			}
		})
		if strings.TrimSpace(out) != "hello" {
			t.Errorf("output: got %q, want %q", out, "hello")
		}
	})

	t.Run("a command that says nothing", func(t *testing.T) {
		out := captureOutput(t, func() {
			if err := run("true"); err != nil {
				t.Errorf("the command failed: %v", err)
			}
		})
		if out != "" {
			t.Errorf("output: got %q, want nothing", out)
		}
	})

	t.Run("a command that fails", func(t *testing.T) {
		captureOutput(t, func() {
			if err := run("false"); err == nil {
				t.Error("the command should have failed")
			}
		})
	})

	t.Run("a command that does not exist", func(t *testing.T) {
		captureOutput(t, func() {
			if err := run("pqc-netgate-no-such-command"); err == nil {
				t.Error("the command should have failed")
			}
		})
	})
}

// TestThePackagedUnitMatchesTheInstalledOne checks that the unit the package
// installs and the unit the install command writes grant the same
// capabilities. A program owned by another user is only identified when the
// daemon holds the ptrace and read capabilities, so the two must not drift.
func TestThePackagedUnitMatchesTheInstalledOne(t *testing.T) {
	requireLinux(t)
	dir := useTemporaryUnitDir(t)
	useFakeManager(t, nil)
	if err := installService(filepath.Join(t.TempDir(), "policy.toml"), filepath.Join(t.TempDir(), "state")); err != nil {
		t.Fatalf("the installation failed: %v", err)
	}
	written, err := os.ReadFile(filepath.Join(dir, serviceName+".service"))
	if err != nil {
		t.Fatal(err)
	}
	packaged, err := os.ReadFile(filepath.Join("..", "..", "packaging", "linux", "pqc-netgate.service"))
	if err != nil {
		t.Fatal(err)
	}
	line := func(unit []byte) string {
		for _, l := range strings.Split(string(unit), "\n") {
			if strings.HasPrefix(l, "CapabilityBoundingSet=") {
				return l
			}
		}
		return ""
	}
	if line(written) == "" || line(written) != line(packaged) {
		t.Errorf("the capabilities differ:\n  installed: %q\n  packaged:  %q", line(written), line(packaged))
	}
	for _, need := range []string{"CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"} {
		if !strings.Contains(line(packaged), need) {
			t.Errorf("the packaged unit does not grant %s, so programs owned by other users are reported as unknown", need)
		}
	}
}
