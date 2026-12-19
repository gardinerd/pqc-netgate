// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The installer definition is read as a document, so a mistake in it shows up
// here and not on the first computer it is installed on.
type installerAction struct {
	ID          string `xml:"Id,attr"`
	FileRef     string `xml:"FileRef,attr"`
	ExeCommand  string `xml:"ExeCommand,attr"`
	Execute     string `xml:"Execute,attr"`
	Impersonate string `xml:"Impersonate,attr"`
	Return      string `xml:"Return,attr"`
}

type installerStep struct {
	Action    string `xml:"Action,attr"`
	Before    string `xml:"Before,attr"`
	After     string `xml:"After,attr"`
	Condition string `xml:"Condition,attr"`
}

type installerDocument struct {
	Actions  []installerAction `xml:"Package>CustomAction"`
	Sequence []installerStep   `xml:"Package>InstallExecuteSequence>Custom"`
}

func readInstaller(t *testing.T) installerDocument {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../..", "packaging/windows/wix/Package.wxs"))
	if err != nil {
		t.Fatal(err)
	}
	var doc installerDocument
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("the installer definition is not a well-formed document: %v", err)
	}
	return doc
}

func (d installerDocument) action(t *testing.T, id string) installerAction {
	t.Helper()
	for _, a := range d.Actions {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("the installer has no action %s", id)
	return installerAction{}
}

func (d installerDocument) step(t *testing.T, id string) installerStep {
	t.Helper()
	for _, s := range d.Sequence {
		if s.Action == id {
			return s
		}
	}
	t.Fatalf("the installer does not run %s", id)
	return installerStep{}
}

// A daemon that was killed leaves its filters behind, and removing the program
// has to take them out.
func TestTheWindowsInstallerRemovesTheFiltersWhenTheProgramIsRemoved(t *testing.T) {
	doc := readInstaller(t)
	a := doc.action(t, "ReleaseFilters")
	if a.FileRef != "PqcNetgateExe" || !strings.HasPrefix(a.ExeCommand, "release") {
		t.Errorf("the action runs %q from %q, want the release command of the program", a.ExeCommand, a.FileRef)
	}
	if a.Execute != "deferred" || a.Impersonate != "no" {
		t.Errorf("the action runs %q and impersonates %q: it must be deferred and run as the system, or it cannot change the filters", a.Execute, a.Impersonate)
	}
	if a.Return != "ignore" {
		t.Errorf("a failure of the action returns %q: it must not stop the removal", a.Return)
	}
	s := doc.step(t, "ReleaseFilters")
	if s.After != "StopServices" {
		t.Errorf("the filters are released %q: it must be after the service has stopped, or the daemon puts them back", s.After)
	}
	if !strings.Contains(s.Condition, `REMOVE="ALL"`) || !strings.Contains(s.Condition, "NOT UPGRADINGPRODUCTCODE") {
		t.Errorf("the condition is %q: it must run on a removal and never on an upgrade, which keeps a zone closed", s.Condition)
	}
}

// The choice of who may read the dashboard is made by the program, so the
// installer has to ask for the commands it has.
func TestTheWindowsInstallerChoosesWhoMayReadTheDashboard(t *testing.T) {
	doc := readInstaller(t)
	for id, want := range map[string]string{
		"ChooseReaders":         `policy readers --config "`,
		"CloseReadersOnServers": "--group none --only-if S-1-5-32-545",
	} {
		a := doc.action(t, id)
		if !strings.Contains(a.ExeCommand, want) {
			t.Errorf("%s runs %q, want it to contain %q", id, a.ExeCommand, want)
		}
		if a.Execute != "deferred" || a.Impersonate != "no" || a.Return != "ignore" {
			t.Errorf("%s is %q, %q, %q: it must be deferred, run as the system and not stop the install", id, a.Execute, a.Impersonate, a.Return)
		}
		// The server default runs before the repair, which itself runs before the
		// service starts, so that the repair sees what the default left.
		if s := doc.step(t, id); (s.Before != "StartServices" && s.Before != "RepairPolicy") || !strings.Contains(s.Condition, "NOT REMOVE") && !strings.Contains(s.Condition, "NOT Installed") {
			t.Errorf("%s is sequenced %+v: it must run before the service starts and never on a removal", id, s)
		}
	}
	if c := doc.step(t, "CloseReadersOnServers").Condition; !strings.Contains(c, "NOT Installed") || !strings.Contains(c, "MsiNTProductType") {
		t.Errorf("the server default is %q: it must apply to a first install on a server only", c)
	}
	if before := doc.step(t, "CloseReadersOnServers").Before; before != "RepairPolicy" {
		t.Errorf("the server default runs before %q: it must run before the repair, or it overwrites the group the repair has just moved", before)
	}
	if c := doc.step(t, "ChooseReaders").Condition; !strings.Contains(c, "READERS") {
		t.Errorf("an explicit choice is %q: it must depend on READERS", c)
	}
}

// The Linux packages release the rules a killed daemon left behind before the
// program is removed, and the script is shipped and ready to run.
func TestTheLinuxPackagesReleaseTheRulesWhenTheProgramIsRemoved(t *testing.T) {
	nfpm, err := os.ReadFile(filepath.Join("../..", "packaging/linux/nfpm.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nfpm), "preremove: ./packaging/linux/preremove.sh") {
		t.Error("the Linux packages do not run a script before the program is removed")
	}
	// The package tool gives a maintainer script its own mode, so the file's
	// mode in the repository does not matter and is not checked.
	script, err := os.ReadFile(filepath.Join("../..", "packaging/linux/preremove.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	for _, want := range []string{"systemctl stop pqc-netgate.service", "pqc-netgate release --force", "0|remove|purge"} {
		if !strings.Contains(text, want) {
			t.Errorf("the script does not contain %q", want)
		}
	}
	if strings.Index(text, "systemctl stop") > strings.Index(text, "pqc-netgate release") {
		t.Error("the script releases the rules before it stops the daemon, which would put them back")
	}
}

// The licence of the product and the licences of what it is built from have to
// travel with every copy: in the Linux packages, the Windows installer, the
// macOS package and the archives.
func TestEveryPackageCarriesTheLicences(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(filepath.Join("../..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	files := []string{"LICENSE", "THIRD-PARTY-NOTICES.md", "THIRD-PARTY-LICENSES.txt"}
	nfpm := read("packaging/linux/nfpm.yaml")
	wix := read("packaging/windows/wix/Package.wxs")
	for _, f := range files {
		if _, err := os.Stat(filepath.Join("../..", f)); err != nil {
			t.Errorf("%s is not in the repository", f)
		}
		if !strings.Contains(nfpm, "src: ./"+f) || !strings.Contains(nfpm, "dst: /usr/share/doc/pqc-netgate/"+f) {
			t.Errorf("the Linux packages do not install %s", f)
		}
		if !strings.Contains(wix, `\`+f+`"`) {
			t.Errorf("the Windows installer does not install %s", f)
		}
	}
	for _, workflow := range []string{".github/workflows/releases.yml", ".github/workflows/install-test.yml"} {
		text := read(workflow)
		if strings.Contains(text, "dist/stage") && !strings.Contains(text, "usr/local/share/doc/pqc-netgate") {
			t.Errorf("%s stages a macOS package without the licences", workflow)
		}
	}
	releases := read(".github/workflows/releases.yml")
	for _, archive := range []string{"dist/tarball/", "dist/archive/"} {
		for _, line := range strings.Split(releases, "\n") {
			if strings.Contains(line, "cp ") && strings.HasSuffix(strings.TrimSpace(line), archive) && strings.Contains(line, "README.md") {
				for _, f := range files {
					if !strings.Contains(line, f) {
						t.Errorf("an archive is built without %s: %s", f, strings.TrimSpace(line))
					}
				}
			}
		}
	}
}
