// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/policy"
)

// The daemon runs without rules when its rules directory does not exist, so a
// package that puts the files anywhere else fails silently.
func TestEveryPackageInstallsTheRulesWhereTheDaemonLooks(t *testing.T) {
	files, err := filepath.Glob("../../rules/*.toml")
	if err != nil || len(files) == 0 {
		t.Fatalf("the shipped rule files were not found: %v", err)
	}
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	linux := read("../../packaging/linux/nfpm.yaml")
	macos := read("../../packaging/macos/com.fractalsqlabs.pqc-netgate.pkgbuild")

	msi := read("../../packaging/windows/wix/Package.wxs")
	decoder := xml.NewDecoder(strings.NewReader(msi))
	windows := map[string]string{}
	directory := ""
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		for _, attr := range element.Attr {
			switch {
			case element.Name.Local == "Component" && attr.Name.Local == "Directory":
				directory = attr.Value
			case element.Name.Local == "File" && attr.Name.Local == "Source":
				parts := strings.Split(attr.Value, `\`)
				windows[parts[len(parts)-1]] = directory
			}
		}
	}
	if !strings.Contains(msi, `<Directory Id="RULESFOLDER" Name="rules"`) {
		t.Error("the MSI has no rules directory under its data folder")
	}

	for _, path := range files {
		name := filepath.Base(path)
		if !strings.Contains(linux, "dst: /usr/share/pqc-netgate/rules/"+name) {
			t.Errorf("the Linux packages do not install %s in the rules directory", name)
		}
		if !strings.Contains(macos, "/usr/local/share/pqc-netgate/rules/"+name) {
			t.Errorf("the macOS package does not install %s in the rules directory", name)
		}
		if windows[name] != "RULESFOLDER" {
			t.Errorf("the MSI installs %s in %q, want the rules directory", name, windows[name])
		}
	}
}

// The MCP service runs as an account the package has to create, and it can
// only reach the daemon through the read-only socket when the daemon was told
// to open one for that account's group. Each of those is a line in a
// different file, and a package that gets one of them wrong installs a
// service that cannot start or cannot connect, with no message at install
// time.
func TestThePackagedMCPServiceCanReachTheDaemon(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	value := func(text, key string) string {
		for _, line := range strings.Split(text, "\n") {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(line), key); ok {
				return strings.Trim(strings.TrimSpace(rest), `"`)
			}
		}
		return ""
	}
	unit := read("../../packaging/linux/pqc-netgate-mcp.service")
	account := value(unit, "User=")
	if account == "" || value(unit, "Group=") != account {
		t.Fatalf("the MCP unit names user %q and group %q", account, value(unit, "Group="))
	}

	if !strings.Contains(unit, "PQC_MCP_CONTROL_SOCKET=/run/pqc-netgate/read.sock") {
		t.Error("the MCP unit does not point at the read-only socket, which is the only one an unprivileged account can open")
	}

	sysusers := read("../../packaging/linux/pqc-netgate.sysusers")
	if !strings.Contains(sysusers, "\nu "+account+" ") {
		t.Errorf("the sysusers file does not create %q", account)
	}

	nfpm := read("../../packaging/linux/nfpm.yaml")
	if !strings.Contains(nfpm, "dst: /usr/lib/sysusers.d/pqc-netgate.conf") ||
		!strings.Contains(nfpm, "src: ./packaging/linux/pqc-netgate.sysusers") {
		t.Error("the package does not install the sysusers file")
	}

	policyText := read("../../packaging/policy.toml")
	if got := value(policyText, "read_group = "); got != account {
		t.Errorf("the packaged policy opens the read-only socket for group %q, and the MCP unit runs as %q", got, account)
	}
	compiled, err := policy.Compile("../../packaging/policy.toml")
	if err != nil {
		t.Fatalf("the packaged policy does not compile: %v", err)
	}
	if compiled.ReadGroup != account {
		t.Errorf("the compiled policy opens the read-only socket for %q, want %q", compiled.ReadGroup, account)
	}

	script := read("../../packaging/linux/postinstall.sh")
	created, started := strings.Index(script, "sysusers"), strings.Index(script, "systemctl start pqc-netgate.service")
	if created < 0 || started < 0 || created > started {
		t.Errorf("the account must exist before the daemon starts, because the daemon reads the group then (account at %d, start at %d)", created, started)
	}
	if !strings.Contains(script, "groupadd --system "+account) {
		t.Error("a host without systemd-sysusers has no fallback that creates the group")
	}
}

// The release and install workflows cannot be run here, so the mistakes that
// only show when they run on a runner are checked in the text.
func TestTheWorkflowsBuildAndPackageTheWayTheToolsExpect(t *testing.T) {
	for _, name := range []string{"releases.yml", "install-test.yml"} {
		data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		for number, line := range strings.Split(string(data), "\n") {
			text := strings.TrimSpace(line)
			// A flag written ahead of "go build" is run as a command.
			if strings.HasPrefix(text, "CGO_ENABLED=") && strings.Contains(text, " -tags ") && !strings.Contains(text, "go build") {
				t.Errorf("%s:%d puts a go flag before go build: %s", name, number+1, text)
			}
			// nfpm takes its architecture from the file and has no flag for it.
			if strings.HasPrefix(text, "nfpm package") && strings.Contains(text, "--arch") {
				t.Errorf("%s:%d gives nfpm an --arch flag it does not have", name, number+1)
			}
			if strings.HasPrefix(text, "nfpm package") && !strings.Contains(text, "--config") {
				t.Errorf("%s:%d does not say which file nfpm reads", name, number+1)
			}
		}
	}
}

func TestTheInstallTestChecksWhatThePackagesPromise(t *testing.T) {
	workflow, err := os.ReadFile("../../.github/workflows/install-test.yml")
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile("../../tests/install-check.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ubuntu:", "debian:", "rockylinux:", "windows-latest", "macos-", "msiexec", "installer -pkg", "pqc-netgate-mcp.service", "tests/install-check.sh", "/var/run/pqc-netgate/control.sock", "enforcement:    none"} {
		if !strings.Contains(string(workflow), want) {
			t.Errorf("the install test never mentions %s", want)
		}
	}
	for _, want := range []string{"pqc-netgate-mcp.service", "sysusers.d/pqc-netgate.conf", "read_group", "policy check", "doctor", "edr-linux.toml", ".mcp-schema-lock"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("the install check never looks for %s", want)
		}
	}
}
