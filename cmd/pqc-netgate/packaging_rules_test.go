// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/binary"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/daemon"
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
	macos := read("../../packaging/macos/io.github.gardinerd.pqc-netgate.pkgbuild")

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

// The package definitions each carry the version, and the release workflow
// replaces it with the one from the tag. A definition that holds a version no
// pattern in the workflow matches would be built with the wrong one.
func TestEveryPackageDefinitionCarriesTheVersionOfTheDaemon(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, c := range []struct{ file, pattern string }{
		{"../../packaging/linux/nfpm.yaml", "version: " + daemon.Version + "\n"},
		{"../../packaging/windows/wix/Package.wxs", "    Version=\"" + daemon.Version + "\"\n"},
		{"../../packaging/macos/Distribution.xml", "version=\"" + daemon.Version + "\" onConclusion"},
	} {
		if !strings.Contains(read(c.file), c.pattern) {
			t.Errorf("%s does not carry the daemon's version %s in the form the release workflow replaces", c.file, daemon.Version)
		}
	}
	releases := read("../../.github/workflows/releases.yml")
	for _, want := range []string{`version=\"[0-9][0-9.]*\" onConclusion`, `Version=\"[0-9][0-9.]*\"`} {
		if !strings.Contains(releases, want) {
			t.Errorf("the release workflow does not replace %s", want)
		}
	}
}

// The macOS installer needs a list of choices to build its plan from, and
// crashes without one.
func TestTheMacOSDistributionListsItsChoices(t *testing.T) {
	data, err := os.ReadFile("../../packaging/macos/Distribution.xml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Lines []struct {
			Choice string `xml:"choice,attr"`
		} `xml:"choices-outline>line"`
		Choices []struct {
			ID   string `xml:"id,attr"`
			Refs []struct {
				ID string `xml:"id,attr"`
			} `xml:"pkg-ref"`
		} `xml:"choice"`
		Refs []struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
			Path    string `xml:",chardata"`
		} `xml:"pkg-ref"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Lines) == 0 || len(doc.Choices) == 0 || len(doc.Refs) == 0 {
		t.Fatalf("the distribution has no choices outline, choice or package reference: %+v", doc)
	}
	line := doc.Lines[0].Choice
	var ref string
	for _, c := range doc.Choices {
		if c.ID == line && len(c.Refs) > 0 {
			ref = c.Refs[0].ID
		}
	}
	if ref == "" {
		t.Fatalf("the choice %q the outline lists does not refer to a package", line)
	}
	found := false
	for _, r := range doc.Refs {
		if r.ID == ref && strings.TrimSpace(r.Path) == "component.pkg" && r.Version != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("no package reference gives the version and the file of %s", ref)
	}
}

// The installer definition uses the util extension for the service's restart
// actions, and a build without the extension fails on the elements that come
// from it.
func TestTheInstallerBuildsLoadTheExtensionTheDefinitionUses(t *testing.T) {
	definition, err := os.ReadFile("../../packaging/windows/wix/Package.wxs")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(definition), "<util:") {
		t.Skip("the definition uses no extension")
	}
	for _, file := range []string{"../../.github/workflows/releases.yml", "../../.github/workflows/install-test.yml"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !strings.Contains(text, "wix extension add --global WixToolset.Util.wixext") {
			t.Errorf("%s does not install the util extension", file)
		}
		if strings.Count(text, "wix build") != strings.Count(text, "-ext WixToolset.Util.wixext") {
			t.Errorf("%s has a wix build that does not load the util extension", file)
		}
	}
}

// Every file the Windows installer carries has to be found from the directory
// the installer is built in. The binaries and the WinDivert files are staged
// by the build, and every other file has to be in the repository.
func TestTheWindowsInstallerFindsItsFiles(t *testing.T) {
	data, err := os.ReadFile("../../packaging/windows/wix/Package.wxs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`<\?define (\w+) = "([^"]*)" \?>`).FindAllStringSubmatch(text, -1) {
		vars[m[1]] = m[2]
	}
	staged := map[string]bool{
		"pqc-netgate.exe": true, "pqc-netgate-tray.exe": true,
		"WinDivert.dll": true, "WinDivert64.sys": true, "WinDivert-LICENSE": true,
	}
	sources := regexp.MustCompile(`Source="([^"]+)"`).FindAllStringSubmatch(text, -1)
	if len(sources) == 0 {
		t.Fatal("the installer definition names no files")
	}
	for _, m := range sources {
		path := m[1]
		for name, value := range vars {
			path = strings.ReplaceAll(path, "$(var."+name+")", value)
		}
		path = filepath.FromSlash(strings.ReplaceAll(path, `\`, "/"))
		if staged[filepath.Base(path)] {
			continue
		}
		if _, err := os.Stat(filepath.Join("../../packaging/windows/wix", path)); err != nil {
			t.Errorf("the installer carries %s, which is not in the repository", m[1])
		}
	}
}

// A component whose identifier is generated by the installer tool can hold
// only one file, and the tool refuses the build otherwise.
func TestEveryAutomaticallyIdentifiedInstallerComponentHoldsOneFile(t *testing.T) {
	data, err := os.ReadFile("../../packaging/windows/wix/Package.wxs")
	if err != nil {
		t.Fatal(err)
	}
	components := regexp.MustCompile(`(?s)<Component\b[^>]*Guid="\*"[^>]*>(.*?)</Component>`).FindAllStringSubmatch(string(data), -1)
	if len(components) == 0 {
		t.Fatal("no component was found")
	}
	for _, c := range components {
		if n := strings.Count(c[1], "<File"); n > 1 {
			t.Errorf("a component holds %d files: %.80s", n, strings.Join(strings.Fields(c[0]), " "))
		}
	}
}

// The Windows package puts its folder on the PATH, installs the tray icon
// unless it is asked not to, starts the icon when a user signs in, and ships a
// policy whose read group exists on Windows.
func TestTheWindowsInstallerPutsItsFolderOnThePathAndInstallsTheTray(t *testing.T) {
	data, err := os.ReadFile("../../packaging/windows/wix/Package.wxs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for what, pattern := range map[string]string{
		"puts the install folder on the system PATH":       `(?s)<Environment[^>]*Name="PATH"[^>]*Value="\[INSTALLFOLDER\]"[^>]*System="yes"`,
		"installs the tray icon by default":                `<Feature Id="Tray"[^>]*Level="1"`,
		"starts the tray icon when a user signs in":        `(?s)<RegistryValue[^>]*CurrentVersion\\Run"[^>]*pqc-netgate-tray\.exe`,
		"closes a running tray icon before it replaces it": `<util:CloseApplication[^>]*Target="pqc-netgate-tray\.exe"`,
		"repairs the read group of an earlier policy":      `(?s)<CustomAction[^>]*Id="RepairPolicy"[^>]*ExeCommand="policy migrate`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Errorf("the Windows installer does not do this: it %s", what)
		}
	}

	compiled, err := policy.Compile("../../packaging/windows/policy.toml")
	if err != nil {
		t.Fatalf("the Windows policy does not compile: %v", err)
	}
	// The identifier of the Users group, the same on every language of
	// Windows. A name such as the one the other packages use would not exist.
	if compiled.ReadGroup != "S-1-5-32-545" {
		t.Errorf("the Windows policy opens the read-only socket for %q, want the Users group by its identifier", compiled.ReadGroup)
	}
	if !strings.Contains(text, `$(var.ConfigDir)\policy.toml`) || !regexp.MustCompile(`<\?define ConfigDir = "\.\." \?>`).MatchString(text) {
		t.Error("the Windows installer does not carry packaging/windows/policy.toml")
	}
}

// A document shows a diagram as an image, because not every viewer draws a
// Mermaid block or a footnote, and lists the image and its source at the
// bottom. The image has to exist beside its source.
func TestEveryDiagramInTheDocumentsIsAnImageWithItsSource(t *testing.T) {
	files, err := filepath.Glob("../../docs/*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("the documents were not found: %v", err)
	}
	image := regexp.MustCompile(`!\[[^\]]*\]\(\.\./diagrams/([\w-]+)\.png\)`)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if strings.Contains(text, "```mermaid") {
			t.Errorf("%s embeds a Mermaid block, which not every viewer draws: show the image instead", file)
		}
		if regexp.MustCompile(`(?m)\[\^[\w-]+\]`).MatchString(text) {
			t.Errorf("%s uses a footnote, which not every viewer draws: list the references under a Diagrams heading", file)
		}
		for _, m := range image.FindAllStringSubmatch(text, -1) {
			for _, ext := range []string{".png", ".mmd"} {
				if _, err := os.Stat("../../diagrams/" + m[1] + ext); err != nil {
					t.Errorf("%s shows diagram %s, and diagrams/%s%s is missing", file, m[1], m[1], ext)
				}
			}
			if !strings.Contains(text, "(../diagrams/"+m[1]+".mmd)") {
				t.Errorf("%s shows diagram %s and does not list its source", file, m[1])
			}
		}
	}
}

// A job that hangs holds a runner until GitHub stops it, which is hours
// later, so every job says how long it may run. The release does not depend on
// the macOS package for good, because the macOS runners are sometimes all busy
// and GitHub gives up on a job that waits for one.
func TestEveryWorkflowJobHasATimeoutAndTheReleaseDoesNotWaitOnMacOS(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("the workflows were not found: %v", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		jobs := regexp.MustCompile(`(?m)^    runs-on:`).FindAllStringIndex(text, -1)
		timeouts := regexp.MustCompile(`(?m)^    timeout-minutes: \d+$`).FindAllStringIndex(text, -1)
		if len(jobs) != len(timeouts) {
			t.Errorf("%s has %d jobs and %d job timeouts", file, len(jobs), len(timeouts))
		}
	}

	data, err := os.ReadFile("../../.github/workflows/releases.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, job := range []string{"sbom", "publish"} {
		start := strings.Index(text, "\n  "+job+":\n")
		if start < 0 {
			t.Fatalf("the release workflow has no %s job", job)
		}
		rest := text[start+1:]
		if end := regexp.MustCompile(`\n  [a-z-]+:\n`).FindStringIndex(rest[1:]); end != nil {
			rest = rest[:end[0]+1]
		}
		if !strings.Contains(rest, "if: ${{ !cancelled()") {
			t.Errorf("the %s job of the release stops when an earlier job does not succeed, so a busy macOS runner would stop the release", job)
		}
		if strings.Contains(rest, "needs.macos.result == 'success'") && !strings.Contains(rest, "needs.macos.result != 'success'") {
			t.Errorf("the %s job of the release requires the macOS package", job)
		}
	}
}

// TestTheTrayIconHasEverySizeWindowsAsksFor checks that the icon of the tray
// holds the sizes the taskbar and the Start menu pick from, so that Windows
// shows it as drawn instead of stretching one size to fit.
func TestTheTrayIconHasEverySizeWindowsAsksFor(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "desktop", "icon.ico"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 6 || binary.LittleEndian.Uint16(data[0:2]) != 0 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		t.Fatal("desktop/icon.ico is not an icon file")
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	have := map[int]bool{}
	for i := 0; i < count; i++ {
		entry := data[6+16*i : 22+16*i]
		size := int(entry[0])
		if size == 0 {
			size = 256
		}
		have[size] = true
		offset := int(binary.LittleEndian.Uint32(entry[12:16]))
		length := int(binary.LittleEndian.Uint32(entry[8:12]))
		if offset+length > len(data) {
			t.Errorf("the %dx%d image runs past the end of the file", size, size)
		}
	}
	for _, size := range []int{16, 20, 24, 32, 48, 256} {
		if !have[size] {
			t.Errorf("desktop/icon.ico has no %dx%d image", size, size)
		}
	}
}
