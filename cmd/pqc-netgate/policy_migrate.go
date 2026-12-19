// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/urfave/cli/v2"
)

// The first Windows packages installed the policy the other packages use, which
// names the group pqc-netgate for the read-only socket. That group does not
// exist on Windows, so the daemon could not open the socket and the tray icon
// and the dashboard had nothing to read from. The policy of a computer that was
// installed then is kept when the package is upgraded, so it keeps the name.
const (
	legacyReadGroup     = "pqc-netgate"
	windowsUsersGroupID = "S-1-5-32-545"
)

var (
	policySection       = regexp.MustCompile(`^\s*\[([^\]]+)\]\s*(#.*)?$`)
	legacyReadGroupLine = regexp.MustCompile(`^(\s*read_group\s*=\s*)"` + legacyReadGroup + `"(\s*(#.*)?)$`)
)

// migrateWindowsReadGroup replaces the group of the dashboard that was never
// there on Windows with the Users group. It changes that one value, in the
// dashboard table, and nothing else, and it says whether it changed anything.
func migrateWindowsReadGroup(text string) (string, bool) {
	lines := strings.Split(text, "\n")
	inDashboard, changed := false, false
	for i, line := range lines {
		body, cr := strings.TrimSuffix(line, "\r"), strings.HasSuffix(line, "\r")
		if m := policySection.FindStringSubmatch(body); m != nil {
			inDashboard = strings.TrimSpace(m[1]) == "dashboard"
			continue
		}
		if !inDashboard {
			continue
		}
		if m := legacyReadGroupLine.FindStringSubmatch(body); m != nil {
			lines[i] = m[1] + `"` + windowsUsersGroupID + `"` + m[2]
			if cr {
				lines[i] += "\r"
			}
			changed = true
		}
	}
	return strings.Join(lines, "\n"), changed
}

// policyMigrateAction repairs a policy that an earlier package installed. It
// only has work to do on Windows, and it is safe to run again.
func policyMigrateAction(c *cli.Context) error {
	if runtime.GOOS != "windows" {
		_, err := fmt.Fprintln(c.App.Writer, "nothing to change: this only applies to a policy installed on Windows")
		return err
	}
	path := c.String("config")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text, changed := migrateWindowsReadGroup(string(data))
	if !changed {
		_, err := fmt.Fprintln(c.App.Writer, "nothing to change in", path)
		return err
	}
	// The file is written where it is, so it keeps the permissions it has.
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil { // #nosec G306 G703 -- the file exists, so its permissions stay as they are, and the path is the operator's own --config value
		return err
	}
	_, err = fmt.Fprintf(c.App.Writer, "the read group in %s is now the Users group (%s)\n", path, windowsUsersGroupID)
	return err
}
