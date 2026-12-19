// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Command licenses writes THIRD-PARTY-LICENSES.txt, the full text of the
// licence of every module that is built into a binary the project ships, and
// checks that THIRD-PARTY-NOTICES.md agrees with it.
//
// Usage, from the root of the repository:
//
//	go run ./scripts/licenses          write THIRD-PARTY-LICENSES.txt
//	go run ./scripts/licenses -check   fail if either file is out of date
//
// The modules are the ones the Go tool says each shipped binary is built from:
// the daemon on every platform it ships for, and the tray application. The
// licence texts are read from the module cache, so what is written is what the
// build used.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const ownModule = "github.com/gardinerd/pqc-netgate"

const (
	licensesFile = "THIRD-PARTY-LICENSES.txt"
	noticesFile  = "THIRD-PARTY-NOTICES.md"
)

// A target is one binary that the project ships, on one platform.
type target struct {
	product string // the name the licence file gives it
	dir     string
	goos    string
	goarch  string
	tags    string
	pkg     string
}

var targets = []target{
	{"the daemon on Linux", ".", "linux", "amd64", "mcp", "./cmd/pqc-netgate"},
	{"the daemon on Linux", ".", "linux", "arm64", "mcp", "./cmd/pqc-netgate"},
	{"the daemon on Windows", ".", "windows", "amd64", "mcp", "./cmd/pqc-netgate"},
	{"the daemon on macOS", ".", "darwin", "amd64", "mcp", "./cmd/pqc-netgate"},
	{"the daemon on macOS", ".", "darwin", "arm64", "mcp", "./cmd/pqc-netgate"},
	{"the tray application on Windows", "desktop", "windows", "amd64", "", "."},
}

// module is one third-party module and where it is used.
type module struct {
	Path    string
	Version string
	Dir     string
	SPDX    string
	Text    string
	UsedBy  map[string]bool
}

// The dashboard is built from three packages that carry the same licence text.
// They are bundled into the page that the daemon and the tray embed, and a
// build of the page needs the network, so their text is kept here and their
// versions are checked against the lock file.
const reactLicence = `MIT License

Copyright (c) Facebook, Inc. and its affiliates.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`

var dashboardPackages = []string{"react", "react-dom", "scheduler"}

func main() {
	check := flag.Bool("check", false, "fail if the licence file or the notices are out of date")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "licenses:", err)
		os.Exit(1)
	}
}

func run(check bool) error {
	modules, err := collect()
	if err != nil {
		return err
	}
	dashboard, err := dashboardVersions()
	if err != nil {
		return err
	}
	goLicence, err := goStandardLicence()
	if err != nil {
		return err
	}
	loader, err := loaderLicence(modules)
	if err != nil {
		return err
	}
	text := render(modules, dashboard, goLicence, loader)

	if !check {
		return os.WriteFile(licensesFile, []byte(text), 0o644) // #nosec G306 -- a licence file is meant to be read by everyone
	}
	var problems []string
	have, err := os.ReadFile(licensesFile)
	switch {
	case err != nil:
		problems = append(problems, licensesFile+" cannot be read: "+err.Error())
	case string(have) != text:
		problems = append(problems, licensesFile+" is out of date: run `go run ./scripts/licenses`")
	}
	problems = append(problems, checkNotices(modules, dashboard)...)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	fmt.Println("the licence file and the notices agree with the modules the binaries are built from")
	return nil
}

// collect asks the Go tool which modules each shipped binary is built from.
func collect() ([]*module, error) {
	found := map[string]*module{}
	for _, t := range targets {
		args := []string{"list", "-deps", "-json=Standard,Module"}
		if t.tags != "" {
			args = append(args, "-tags", t.tags)
		}
		args = append(args, t.pkg)
		cmd := exec.Command("go", args...) // #nosec G204 -- the program is fixed and the arguments come from the table above
		cmd.Dir = t.dir
		cmd.Env = append(os.Environ(), "GOOS="+t.goos, "GOARCH="+t.goarch)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list for %s on %s/%s: %v: %s", t.product, t.goos, t.goarch, err, stderr.String())
		}
		dec := json.NewDecoder(bytes.NewReader(out))
		for dec.More() {
			var p struct {
				Standard bool
				Module   *struct {
					Path, Version, Dir string
					Main               bool
				}
			}
			if err := dec.Decode(&p); err != nil {
				return nil, err
			}
			if p.Standard || p.Module == nil || p.Module.Main || p.Module.Path == ownModule {
				continue
			}
			m := found[p.Module.Path]
			if m == nil {
				m = &module{Path: p.Module.Path, Version: p.Module.Version, Dir: p.Module.Dir, UsedBy: map[string]bool{}}
				found[m.Path] = m
			}
			m.UsedBy[t.product] = true
		}
	}
	var out []*module
	for _, m := range found {
		text, err := licenceFile(m.Dir)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %v", m.Path, m.Version, err)
		}
		m.Text = text
		if m.SPDX, err = identify(text); err != nil {
			return nil, fmt.Errorf("%s %s: %v: review the licence by hand and teach identify about it", m.Path, m.Version, err)
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

var licenceName = regexp.MustCompile(`(?i)^(licen[cs]e|copying)(\.(md|txt))?$`)

func licenceFile(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if !e.IsDir() && licenceName.MatchString(e.Name()) {
			data, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- inside the module cache
			if err != nil {
				return "", err
			}
			return strings.ReplaceAll(strings.TrimRight(string(data), "\r\n\t ")+"\n", "\r\n", "\n"), nil
		}
	}
	return "", errors.New("the module carries no licence file")
}

// identify names the licence by its wording. A licence it does not know is an
// error, so that a new kind of licence is looked at by a person before it is
// shipped.
func identify(text string) (string, error) {
	switch {
	case strings.Contains(text, "Apache License") && strings.Contains(text, "Version 2.0"):
		return "Apache-2.0", nil
	case strings.Contains(text, "Permission is hereby granted, free of charge"):
		return "MIT", nil
	case strings.Contains(text, "Permission to use, copy, modify, and/or distribute"):
		return "ISC", nil
	case strings.Contains(text, "Redistribution and use in source and binary forms"):
		if strings.Contains(text, "Neither the name") || strings.Contains(text, "nor the names of its") || strings.Contains(text, "may not be used to endorse") {
			return "BSD-3-Clause", nil
		}
		return "BSD-2-Clause", nil
	}
	return "", errors.New("the licence is not one that is known")
}

// dashboardVersions reads the versions of the bundled packages from the lock
// file, with the licence the lock file records for each.
func dashboardVersions() (map[string][2]string, error) {
	data, err := os.ReadFile("internal/dashboard/ui/package-lock.json")
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages map[string]struct{ Version, License string }
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	out := map[string][2]string{}
	for _, name := range dashboardPackages {
		p, ok := lock.Packages["node_modules/"+name]
		if !ok || p.License != "MIT" {
			return nil, fmt.Errorf("the lock file does not carry %s under the MIT licence", name)
		}
		out[name] = [2]string{p.Version, p.License}
	}
	return out, nil
}

func goStandardLicence() (string, error) {
	out, err := exec.Command("go", "env", "GOROOT").Output() // #nosec G204 -- fixed command
	if err != nil {
		return "", err
	}
	text, err := licenceFile(strings.TrimSpace(string(out)))
	if err != nil {
		return "", fmt.Errorf("the Go standard library: %v", err)
	}
	return text, nil
}

// loaderLicence returns the licence of the WebView2 loader that the tray
// application embeds through go-webview2, which is Microsoft's and is not the
// licence of the module that carries it.
func loaderLicence(modules []*module) (string, error) {
	for _, m := range modules {
		if m.Path != "github.com/jchv/go-webview2" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.Dir, "webviewloader", "sdk", "LICENSE.txt")) // #nosec G304 -- inside the module cache
		if err != nil {
			return "", fmt.Errorf("the WebView2 loader carries no licence: %v", err)
		}
		text := strings.ReplaceAll(strings.TrimRight(string(data), "\r\n\t ")+"\n", "\r\n", "\n")
		// The wording carries trailing blanks in places.
		lines := strings.Split(text, "\n")
		for i := range lines {
			lines[i] = strings.TrimRight(lines[i], " \t")
		}
		return strings.Join(lines, "\n"), nil
	}
	return "", errors.New("the tray application no longer uses go-webview2: remove the WebView2 loader from the notices")
}

const rule = "================================================================================\n"

func render(modules []*module, dashboard map[string][2]string, goLicence, loader string) string {
	var b strings.Builder
	b.WriteString("SPDX-FileCopyrightText: 2026 Daniel Gardiner\nSPDX-License-Identifier: Apache-2.0\n\n")
	b.WriteString("Third-party licences\n\n")
	b.WriteString("pqc-netgate is distributed under the Apache License 2.0, in the file LICENSE.\n")
	b.WriteString("The programs it ships are built from the software below, each under its own\n")
	b.WriteString("licence. The text of each licence follows, as the module carries it. The\n")
	b.WriteString("modules, their versions and where they are used are summarised in\n")
	b.WriteString("THIRD-PARTY-NOTICES.md. This file is generated by `go run ./scripts/licenses`.\n\n")

	entry := func(name, version, spdx, usedBy, text string) {
		b.WriteString(rule)
		fmt.Fprintf(&b, "%s", name)
		if version != "" {
			fmt.Fprintf(&b, " %s", version)
		}
		fmt.Fprintf(&b, "\nLicence: %s\nUsed by: %s\n", spdx, usedBy)
		b.WriteString(rule + "\n")
		b.WriteString(strings.TrimRight(text, "\n") + "\n\n")
	}

	entry("The Go standard library", "", "BSD-3-Clause", "every program", goLicence)
	for _, m := range modules {
		var by []string
		for p := range m.UsedBy {
			by = append(by, p)
		}
		sort.Strings(by)
		entry(m.Path, m.Version, m.SPDX, strings.Join(by, ", "), m.Text)
		if m.Path == "github.com/jchv/go-webview2" {
			entry("Microsoft WebView2 loader, embedded by go-webview2", "", "BSD-3-Clause", "the tray application on Windows", loader)
		}
	}
	for _, name := range dashboardPackages {
		entry(name+" (JavaScript)", dashboard[name][0], "MIT", "the dashboard page, in the daemon and the tray application", reactLicence)
	}
	return b.String()
}

// checkNotices holds the human summary to the same facts as the generated file.
func checkNotices(modules []*module, dashboard map[string][2]string) []string {
	data, err := os.ReadFile(noticesFile)
	if err != nil {
		return []string{noticesFile + " cannot be read: " + err.Error()}
	}
	rows := map[string][2]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	row := regexp.MustCompile("^\\| `([^`]+)` \\| ([^|]+) \\| ([^|]+) \\|( [^|]+ \\|)?$")
	for sc.Scan() {
		if m := row.FindStringSubmatch(strings.TrimSpace(sc.Text())); m != nil {
			rows[m[1]] = [2]string{strings.TrimSpace(m[2]), strings.TrimSpace(m[3])}
		}
	}
	var problems []string
	built := map[string]bool{}
	for _, m := range modules {
		built[m.Path] = true
		got, ok := rows[m.Path]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("%s: %s %s (%s) is built in and is not listed", noticesFile, m.Path, m.Version, m.SPDX))
		case got[0] != m.Version || got[1] != m.SPDX:
			problems = append(problems, fmt.Sprintf("%s: %s is listed as %s, %s and is built as %s, %s", noticesFile, m.Path, got[0], got[1], m.Version, m.SPDX))
		}
	}
	goModule := regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+/`)
	for name := range rows {
		if goModule.MatchString(name) && !built[name] {
			problems = append(problems, fmt.Sprintf("%s: %s is listed and no shipped binary is built from it", noticesFile, name))
		}
	}
	for _, name := range dashboardPackages {
		got, ok := rows[name]
		if !ok || got[0] != dashboard[name][0] || got[1] != "MIT" {
			problems = append(problems, fmt.Sprintf("%s: %s should be listed as %s, MIT", noticesFile, name, dashboard[name][0]))
		}
	}
	// WinDivert is fetched at build time, so its version lives in the script.
	if script, err := os.ReadFile("packaging/windows/windivert/fetch.sh"); err == nil {
		if m := regexp.MustCompile(`(?m)^version="([^"]+)"`).FindSubmatch(script); m == nil {
			problems = append(problems, "packaging/windows/windivert/fetch.sh carries no version")
		} else if !strings.Contains(string(data), "| WinDivert | "+string(m[1])+" |") {
			problems = append(problems, fmt.Sprintf("%s: WinDivert is fetched as %s and is listed as another version", noticesFile, m[1]))
		}
	}
	if !strings.Contains(string(data), "WebView2Loader.dll") {
		problems = append(problems, noticesFile+": the WebView2 loader that the tray application embeds is not named")
	}
	sort.Strings(problems)
	return problems
}
