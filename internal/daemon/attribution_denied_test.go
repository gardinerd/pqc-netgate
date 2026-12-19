// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/procinfo"
)

// refusedAttributor is an attributor that has been refused a number of
// lookups.
type refusedAttributor struct{ denied uint64 }

func (a *refusedAttributor) Lookup(netip.Addr, uint16) (procinfo.Info, bool) {
	return procinfo.Info{}, false
}
func (a *refusedAttributor) Denied() uint64 { return a.denied }

func daemonWith(t *testing.T, attributor Attributor) *Daemon {
	t.Helper()
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, "mode = \"audit\"\n"),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: synthetic.New(),
		Attributor:  attributor,
	})
	if err != nil {
		t.Fatalf("the daemon could not be built: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// TestAttributionSaysHowManyLookupsWereRefused checks that a daemon that was
// refused a look at another user's process says so, with the count, in the
// coverage and in the answer to status. The answer to status is what
// doctor prints.
func TestAttributionSaysHowManyLookupsWereRefused(t *testing.T) {
	if !procinfo.Available {
		t.Skip("this platform cannot attribute a connection")
	}
	d := daemonWith(t, &refusedAttributor{denied: 3})

	complete, reason := d.attributionStatus()
	if complete {
		t.Fatal("the attribution was called complete after three refusals")
	}
	if !strings.Contains(reason, "3 lookups") {
		t.Errorf("the reason %q does not give the count", reason)
	}

	resp := d.Handle(control.Request{Command: "status"})
	data, ok := resp.Data.(map[string]any)
	if !ok {
		t.Fatalf("status answered %T", resp.Data)
	}
	if got, _ := data["attribution"].(string); !strings.Contains(got, "3 lookups") {
		t.Errorf("status carries %q, want the count", got)
	}

	if block := d.coverage(Window{}, 0, 0, 0, 0); block.AttributionComplete ||
		!strings.Contains(block.AttributionReason, "3 lookups") {
		t.Errorf("the coverage says complete=%v reason=%q", block.AttributionComplete, block.AttributionReason)
	}
}

// TestAttributionIsCompleteWhenNothingWasRefused checks the other side: a
// daemon with every right and no refusals does not raise a warning.
func TestAttributionIsCompleteWhenNothingWasRefused(t *testing.T) {
	if !procinfo.Available || procinfo.PermissionIssue() != "" {
		t.Skip("this test process lacks the rights the daemon would have")
	}
	d := daemonWith(t, &refusedAttributor{})
	if complete, reason := d.attributionStatus(); !complete || reason != "" {
		t.Errorf("complete=%v reason=%q, want complete and no reason", complete, reason)
	}
	resp := d.Handle(control.Request{Command: "status"})
	if data, ok := resp.Data.(map[string]any); ok {
		if _, present := data["attribution"]; present {
			t.Error("status carries an attribution warning on a host that has nothing to warn about")
		}
	}
}
