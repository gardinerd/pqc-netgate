// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/urfave/cli/v2"
)

var readGroupLine = regexp.MustCompile(`^(\s*read_group\s*=\s*)("(?:[^"\\]|\\.)*"|'[^']*')(\s*(#.*)?)$`)

// setReadGroup writes the group that may use the read-only socket into the
// dashboard table of a policy, and changes nothing else. A value of "none"
// closes the socket. It says whether the text changed.
func setReadGroup(text, group string) (string, bool) {
	value := group
	if strings.EqualFold(group, "none") {
		value = ""
	}
	lines := strings.Split(text, "\n")
	newline := "\n"
	if strings.Contains(text, "\r\n") {
		newline = "\r\n"
	}
	header := -1
	inDashboard := false
	for i, line := range lines {
		body := strings.TrimSuffix(line, "\r")
		if m := policySection.FindStringSubmatch(body); m != nil {
			inDashboard = strings.TrimSpace(m[1]) == "dashboard"
			if inDashboard {
				header = i
			}
			continue
		}
		if !inDashboard {
			continue
		}
		if m := readGroupLine.FindStringSubmatch(body); m != nil {
			replaced := m[1] + strconv.Quote(value) + m[3]
			if replaced == body {
				return text, false
			}
			lines[i] = replaced
			if strings.HasSuffix(line, "\r") {
				lines[i] += "\r"
			}
			return strings.Join(lines, "\n"), true
		}
	}
	entry := "read_group = " + strconv.Quote(value)
	if header >= 0 {
		out := append([]string{}, lines[:header+1]...)
		out = append(out, entry+strings.TrimSuffix(newline, "\n"))
		out = append(out, lines[header+1:]...)
		return strings.Join(out, "\n"), true
	}
	if !strings.HasSuffix(text, "\n") && text != "" {
		text += newline
	}
	return text + newline + "[dashboard]" + newline + entry + newline, true
}

// currentReadGroup is the group the dashboard table of a policy names, and
// whether it names one.
func currentReadGroup(text string) (string, bool) {
	inDashboard := false
	for _, line := range strings.Split(text, "\n") {
		body := strings.TrimSuffix(line, "\r")
		if m := policySection.FindStringSubmatch(body); m != nil {
			inDashboard = strings.TrimSpace(m[1]) == "dashboard"
			continue
		}
		if !inDashboard {
			continue
		}
		if m := readGroupLine.FindStringSubmatch(body); m != nil {
			value, err := strconv.Unquote(m[2])
			if err != nil {
				value = strings.Trim(m[2], "'")
			}
			return value, true
		}
	}
	return "", false
}

// policyReadersAction sets who may read what the daemon has seen, which is a
// choice an installer makes for a computer that several people use.
func policyReadersAction(c *cli.Context) error {
	group := strings.TrimSpace(c.String("group"))
	if group == "" {
		return fmt.Errorf("--group is required: a group name, a security identifier, or none")
	}
	path := c.String("config")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// An installer that applies a default asks for it only where the policy still
	// holds the value the package put there, so that a choice the operator made
	// is kept.
	if only := strings.TrimSpace(c.String("only-if")); only != "" {
		if current, ok := currentReadGroup(string(data)); !ok || !strings.EqualFold(current, only) {
			_, err := fmt.Fprintln(c.App.Writer, "nothing to change in", path+": the readers were chosen already")
			return err
		}
	}
	text, changed := setReadGroup(string(data), group)
	if !changed {
		_, err := fmt.Fprintln(c.App.Writer, "nothing to change in", path)
		return err
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil { // #nosec G306 G703 -- the file exists, so its permissions stay as they are, and the path is the operator's own --config value
		return err
	}
	what := fmt.Sprintf("the group %s", group)
	if strings.EqualFold(group, "none") {
		what = "nobody: the read-only socket is closed"
	}
	_, err = fmt.Fprintf(c.App.Writer, "the read-only socket in %s is open to %s; the daemon reads the setting when it starts\n", path, what)
	return err
}
