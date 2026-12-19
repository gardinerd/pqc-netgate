// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentifyKnowsTheLicencesTheProductUses(t *testing.T) {
	cases := map[string]string{
		"Apache-2.0":   "Apache License\nVersion 2.0, January 2004",
		"MIT":          "Permission is hereby granted, free of charge, to any person",
		"ISC":          "Permission to use, copy, modify, and/or distribute this software",
		"BSD-3-Clause": "Redistribution and use in source and binary forms\nNeither the name of the copyright holder",
		"BSD-2-Clause": "Redistribution and use in source and binary forms, with or without",
	}
	for want, text := range cases {
		if got, err := identify(text); err != nil || got != want {
			t.Errorf("identify(%s) = %q, %v", want, got, err)
		}
	}
	// Microsoft's wording differs from the usual one and is still the same licence.
	if got, err := identify("Redistribution and use in source and binary forms\nThe name of Microsoft Corporation, or the names of its contributors \nmay not be used to endorse or promote products"); err != nil || got != "BSD-3-Clause" {
		t.Errorf("the Microsoft loader licence is %q, %v", got, err)
	}
	if _, err := identify("GNU GENERAL PUBLIC LICENSE Version 3"); err == nil {
		t.Error("a licence that is not known was accepted, and it should be looked at by a person")
	}
}

func TestLicenceFileIsFoundByEveryUsualName(t *testing.T) {
	for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "license"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("the text\r\n\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := licenceFile(dir)
		if err != nil || got != "the text\n" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if _, err := licenceFile(t.TempDir()); err == nil {
		t.Error("a module with no licence file was accepted")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "LICENSE-notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := licenceFile(dir); err == nil {
		t.Error("a file that only starts like a licence file was taken for one")
	}
}

func TestTheDashboardVersionsComeFromTheLockFile(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("internal/dashboard/ui", 0o755); err != nil {
		t.Fatal(err)
	}
	lock := `{"packages":{"node_modules/react":{"version":"1.0.0","license":"MIT"},` +
		`"node_modules/react-dom":{"version":"1.0.1","license":"MIT"},` +
		`"node_modules/scheduler":{"version":"0.1.0","license":"MIT"}}}`
	if err := os.WriteFile("internal/dashboard/ui/package-lock.json", []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := dashboardVersions()
	if err != nil || got["react-dom"][0] != "1.0.1" || got["scheduler"][1] != "MIT" {
		t.Fatalf("dashboardVersions() = %v, %v", got, err)
	}
	lock = strings.Replace(lock, `"license":"MIT"},"node_modules/react-dom"`, `"license":"GPL-3.0"},"node_modules/react-dom"`, 1)
	if err := os.WriteFile("internal/dashboard/ui/package-lock.json", []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dashboardVersions(); err == nil {
		t.Error("a package under another licence was accepted")
	}
}

func TestTheLicenceFileCarriesEveryModuleAndItsText(t *testing.T) {
	modules := []*module{
		{Path: "example.com/a", Version: "v1.0.0", SPDX: "MIT", Text: "text of a\n", UsedBy: map[string]bool{"the daemon on Linux": true, "the tray application on Windows": true}},
		{Path: "github.com/jchv/go-webview2", Version: "v2.0.0", SPDX: "MIT", Text: "text of webview\n", UsedBy: map[string]bool{"the tray application on Windows": true}},
	}
	dashboard := map[string][2]string{"react": {"18.3.1", "MIT"}, "react-dom": {"18.3.1", "MIT"}, "scheduler": {"0.23.2", "MIT"}}
	out := render(modules, dashboard, "go text\n", "loader text\n")
	for _, want := range []string{
		"SPDX-License-Identifier: Apache-2.0", "The Go standard library", "go text",
		"example.com/a v1.0.0", "Licence: MIT", "the daemon on Linux, the tray application on Windows", "text of a",
		"Microsoft WebView2 loader", "loader text", "react-dom (JavaScript) 18.3.1", "scheduler (JavaScript) 0.23.2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the licence file lacks %q", want)
		}
	}
	if render(modules, dashboard, "go text\n", "loader text\n") != out {
		t.Error("the licence file is not the same twice: the check would never pass")
	}
}

func TestTheNoticesAreHeldToTheModules(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("packaging/windows/windivert", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("packaging/windows/windivert/fetch.sh", []byte("version=\"2.2.2\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	modules := []*module{{Path: "example.com/a", Version: "v1.0.0", SPDX: "MIT"}}
	dashboard := map[string][2]string{"react": {"18.3.1", "MIT"}, "react-dom": {"18.3.1", "MIT"}, "scheduler": {"0.23.2", "MIT"}}
	good := "| `example.com/a` | v1.0.0 | MIT | Linux |\n| `react` | 18.3.1 | MIT |\n| `react-dom` | 18.3.1 | MIT |\n| `scheduler` | 0.23.2 | MIT |\n| WinDivert | 2.2.2 | LGPL |\nWebView2Loader.dll\n"
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(noticesFile, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(good)
	if problems := checkNotices(modules, dashboard); len(problems) != 0 {
		t.Fatalf("a correct summary was refused: %v", problems)
	}
	cases := map[string]string{
		"a module that is not listed":             strings.Replace(good, "| `example.com/a` | v1.0.0 | MIT | Linux |\n", "", 1),
		"a version that is out of date":           strings.Replace(good, "v1.0.0", "v0.9.0", 1),
		"a licence that is not the one":           strings.Replace(good, "| MIT | Linux", "| BSD-3-Clause | Linux", 1),
		"a module that nothing is built from":     good + "| `example.org/gone` | v1.0.0 | MIT |\n",
		"a dashboard package of another version":  strings.Replace(good, "0.23.2", "0.1.0", 1),
		"a WinDivert version that is not fetched": strings.Replace(good, "| WinDivert | 2.2.2 |", "| WinDivert | 2.1.0 |", 1),
		"no mention of the WebView2 loader":       strings.Replace(good, "WebView2Loader.dll\n", "", 1),
	}
	for name, text := range cases {
		write(text)
		if problems := checkNotices(modules, dashboard); len(problems) == 0 {
			t.Errorf("%s was not found", name)
		}
	}
	if err := os.Remove(noticesFile); err != nil {
		t.Fatal(err)
	}
	if problems := checkNotices(modules, dashboard); len(problems) == 0 {
		t.Error("a missing summary was not found")
	}
}

func TestTheLoaderLicenceIsReadFromTheModuleThatEmbedsIt(t *testing.T) {
	dir := t.TempDir()
	sdk := filepath.Join(dir, "webviewloader", "sdk")
	if err := os.MkdirAll(sdk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdk, "LICENSE.txt"), []byte("Copyright Microsoft  \r\nterms \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loaderLicence([]*module{{Path: "github.com/jchv/go-webview2", Dir: dir}})
	if err != nil || got != "Copyright Microsoft\nterms\n" {
		t.Errorf("loaderLicence() = %q, %v", got, err)
	}
	if _, err := loaderLicence(nil); err == nil {
		t.Error("a tray application that no longer embeds the loader still lists it")
	}
	if _, err := loaderLicence([]*module{{Path: "github.com/jchv/go-webview2", Dir: t.TempDir()}}); err == nil {
		t.Error("a loader with no licence was accepted")
	}
}
