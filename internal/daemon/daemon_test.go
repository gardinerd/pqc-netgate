// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/cbom"
	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// The configuration used by most of the tests: one enforced zone and an
// audit default.
const testPolicy = `
mode = "audit"

[[zones]]
name = "enforced"
action = "enforce"
sni = ["blocked.example"]
`

// writeConfig writes a configuration file and returns its path.
func writeConfig(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newDaemon builds a daemon with a temporary state directory and a
// temporary control socket.
func newDaemon(t *testing.T, content string) *Daemon {
	t.Helper()
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, content),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: synthetic.New(),
	})
	if err != nil {
		t.Fatalf("the daemon could not be built: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// waitFor waits until a condition holds, and fails the test when it does
// not hold in time.
func waitFor(t *testing.T, limit time.Duration, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s", message)
}

// clientHello builds a ClientHello handshake message that the inspector can
// read. The groups are the key exchange groups the client offers.
func clientHello(sni string, groups []uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303))
	body.Write(make([]byte, 32)) // random
	body.WriteByte(0)            // no session identifier

	suites := []uint16{0x1301, 0x1302}
	_ = binary.Write(&body, binary.BigEndian, uint16(2*len(suites)))
	for _, s := range suites {
		_ = binary.Write(&body, binary.BigEndian, s)
	}
	body.WriteByte(1) // one compression method
	body.WriteByte(0) // null compression

	var ext bytes.Buffer
	if sni != "" {
		var entry bytes.Buffer
		entry.WriteByte(0) // host name
		_ = binary.Write(&entry, binary.BigEndian, uint16(len(sni)))
		entry.WriteString(sni)
		var names bytes.Buffer
		_ = binary.Write(&names, binary.BigEndian, uint16(entry.Len()))
		names.Write(entry.Bytes())
		writeExtension(&ext, 0x0000, names.Bytes())
	}
	if len(groups) > 0 {
		var list bytes.Buffer
		_ = binary.Write(&list, binary.BigEndian, uint16(2*len(groups)))
		for _, g := range groups {
			_ = binary.Write(&list, binary.BigEndian, g)
		}
		writeExtension(&ext, 0x000A, list.Bytes())
	}
	var versions bytes.Buffer
	versions.WriteByte(2)
	_ = binary.Write(&versions, binary.BigEndian, uint16(0x0304))
	writeExtension(&ext, 0x002B, versions.Bytes())

	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	message := body.Bytes()
	out := []byte{1, byte(len(message) >> 16), byte(len(message) >> 8), byte(len(message))}
	return append(out, message...)
}

// writeExtension appends one extension to an extension block.
func writeExtension(buf *bytes.Buffer, typ uint16, body []byte) {
	_ = binary.Write(buf, binary.BigEndian, typ)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(body)))
	buf.Write(body)
}

// stubInterceptor is an interceptor whose behaviour the test controls.
type stubInterceptor struct {
	packets   chan interceptor.Packet
	attachErr error
	verdicts  []interceptor.Verdict
	detached  bool
}

func newStubInterceptor() *stubInterceptor {
	return &stubInterceptor{packets: make(chan interceptor.Packet)}
}

func (s *stubInterceptor) Attach(context.Context) error { return s.attachErr }

func (s *stubInterceptor) Packets(context.Context) <-chan interceptor.Packet { return s.packets }

func (s *stubInterceptor) Verdict(_ context.Context, _ interceptor.Packet, v interceptor.Verdict) error {
	s.verdicts = append(s.verdicts, v)
	return nil
}

func (s *stubInterceptor) Detach(context.Context) error {
	s.detached = true
	return nil
}

func (s *stubInterceptor) Describe() []string { return []string{"stub"} }

func TestNewAcceptsAValidConfiguration(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: synthetic.New(),
	})
	if err != nil {
		t.Fatalf("a valid configuration was rejected: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	if d == nil {
		t.Fatal("no daemon was returned")
	}
	if got := d.policies.Load().Mode; got != policy.ActionAudit {
		t.Errorf("mode = %q, want %q", got, policy.ActionAudit)
	}
	if got := len(d.policies.Load().Zones); got != 1 {
		t.Errorf("zones = %d, want 1", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); err != nil {
		t.Errorf("the state directory was not created: %v", err)
	}
}

func TestNewRejectsABrokenConfiguration(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"not a configuration", "this is not a configuration"},
		{"unknown mode", `mode = "sideways"`},
		{"zone without a name", "[[zones]]\naction = \"audit\"\nsni = [\"a.example\"]\n"},
		{"zone that matches nothing", "[[zones]]\nname = \"empty\"\naction = \"audit\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			d, err := New(Options{
				ConfigPath:  writeConfig(t, dir, tc.content),
				StateDir:    filepath.Join(dir, "state"),
				ControlPath: filepath.Join(dir, "control.sock"),
			})
			if err == nil {
				t.Fatal("a broken configuration was accepted")
			}
			if d != nil {
				t.Error("a daemon was returned alongside the error")
			}
		})
	}
}

func TestNewRejectsAMissingConfigurationFile(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath:  filepath.Join(dir, "missing.toml"),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
	})
	if err == nil {
		t.Fatal("a missing configuration file was accepted")
	}
	if d != nil {
		t.Error("a daemon was returned alongside the error")
	}
}

func TestNewAppliesTheModeOverride(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Mode:        policy.ActionEnforce,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if got := d.policies.Load().Mode; got != policy.ActionEnforce {
		t.Errorf("mode = %q, want %q", got, policy.ActionEnforce)
	}
}

func TestNewUsesTheDefaultControlPath(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath: writeConfig(t, dir, testPolicy),
		StateDir:   filepath.Join(dir, "state"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if d.opts.ControlPath != control.DefaultPath() {
		t.Errorf("control path = %q, want %q", d.opts.ControlPath, control.DefaultPath())
	}
}

func TestNewFailsWhenTheStateDirectoryCannotBeMade(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(blocker, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
	})
	if err == nil {
		t.Fatal("a state directory that cannot be created was accepted")
	}
	if d != nil {
		t.Error("a daemon was returned alongside the error")
	}
}

func TestNewFailsWhenTheRatchetStoreCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "ratchet.json"), []byte("this is not a store"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    state,
		ControlPath: filepath.Join(dir, "control.sock"),
	})
	if err == nil {
		t.Fatal("a ratchet store that cannot be read was accepted")
	}
	if d != nil {
		t.Error("a daemon was returned alongside the error")
	}
}

func TestNewFailsWhenTheEventLogCannotBeOpened(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(filepath.Join(state, "events.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    state,
		ControlPath: filepath.Join(dir, "control.sock"),
	})
	if err == nil {
		t.Fatal("an event log that cannot be opened was accepted")
	}
	if d != nil {
		t.Error("a daemon was returned alongside the error")
	}
}

func TestRunDecidesOnHandshakePacketsAndStopsWhenTheContextIsCancelled(t *testing.T) {
	dir := t.TempDir()
	syn := synthetic.New()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: syn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	push := func(sni string, groups []uint16, port uint16) {
		syn.Push(interceptor.Packet{
			Direction: interceptor.Outbound,
			DstPort:   port,
			Payload:   clientHello(sni, groups),
			Process:   "curl",
		})
	}
	push("allowed.example", []uint16{tlsinspect.GroupX25519}, 443)
	push("blocked.example", []uint16{tlsinspect.GroupX25519}, 444)
	push("allowed.example", []uint16{tlsinspect.GroupX25519, tlsinspect.GroupX25519MLKEM768}, 445)

	waitFor(t, 5*time.Second, func() bool {
		return len(syn.Verdicts()) == 3
	}, "the daemon did not answer every packet")

	verdicts := syn.Verdicts()
	// A client that offers a post-quantum group is let through, not marked:
	// the mark would take the server's answer past the daemon as well, and
	// the endpoint would never be pinned.
	want := []interceptor.Verdict{interceptor.VerdictAccept, interceptor.VerdictDrop, interceptor.VerdictAccept}
	for i, v := range want {
		if verdicts[i].Verdict != v {
			t.Errorf("packet %d: verdict = %v, want %v", i, verdicts[i].Verdict, v)
		}
	}

	waitFor(t, 5*time.Second, func() bool {
		return len(handshakeEvents(d)) == 3
	}, "the daemon did not record the handshakes")

	stats, ok := d.Handle(control.Request{Command: "stats"}).Data.(telemetry.Snapshot)
	if !ok {
		t.Fatalf("the stats are not readable: %T", d.Handle(control.Request{Command: "stats"}).Data)
	}
	if stats.FlowsSeen != 3 {
		t.Errorf("flows seen = %d, want 3", stats.FlowsSeen)
	}
	if stats.FlowsBlocked != 1 {
		t.Errorf("flows blocked = %d, want 1", stats.FlowsBlocked)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the daemon returned an error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon did not stop when its context was cancelled")
	}

	if _, err := os.Stat(filepath.Join(dir, "state", "ratchet.json")); err != nil {
		t.Errorf("the pins were not written: %v", err)
	}
}

func TestRunStopsWhenThePacketChannelIsClosed(t *testing.T) {
	dir := t.TempDir()
	stub := newStubInterceptor()
	close(stub.packets)
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: stub,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	done := make(chan error, 1)
	go func() { done <- d.Run(context.Background()) }()
	select {
	case err := <-done:
		// A daemon that stops because the interceptor stopped has to say so.
		// An operator who cannot tell the difference between a clean stop and
		// a broken interceptor cannot trust either.
		if err == nil {
			t.Error("the daemon stopped without saying why")
		} else if !strings.Contains(err.Error(), "interceptor") {
			t.Errorf("the daemon returned %v, want it to name the interceptor", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon did not stop when the packet channel closed")
	}
}

func TestRunFailsWhenTheControlSocketCannotBeListened(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(blocker, "control.sock"),
		Interceptor: synthetic.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.Run(context.Background()); err == nil {
		t.Fatal("the daemon started without a usable control socket")
	}
}

func TestRunFailsWhenTheInterceptorCannotBeAttached(t *testing.T) {
	dir := t.TempDir()
	stub := newStubInterceptor()
	stub.attachErr = errors.New("the operating system said no")
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: stub,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	err = d.Run(context.Background())
	if err == nil {
		t.Fatal("the daemon started without an interceptor")
	}
	if !strings.Contains(err.Error(), "cannot attach the interceptor") {
		t.Errorf("error = %q, want it to mention the interceptor", err)
	}
}

func TestHandleAnswersTheKnownCommands(t *testing.T) {
	d := newDaemon(t, testPolicy)
	d.ratchet.Pin("pinned.example", "203.0.113.9", tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768))
	// The server's answer, which is what the inventory is built from.
	d.events.Emit(telemetry.Event{
		Time:        time.Now(),
		Direction:   telemetry.DirectionInbound,
		Process:     "curl",
		SNI:         "pinned.example",
		Posture:     tlsinspect.PosturePQCNegotiated.String(),
		Verdict:     "accept",
		Group:       tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768),
		Version:     tlsinspect.VersionName(tlsinspect.VersionTLS13),
		CipherSuite: tlsinspect.CipherSuiteName(0x1301),
	})

	t.Run("status", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "status"})
		if !resp.OK {
			t.Fatalf("the status was refused: %s", resp.Error)
		}
		data, ok := resp.Data.(map[string]any)
		if !ok {
			t.Fatalf("the status is not readable: %T", resp.Data)
		}
		if data["version"] != Version {
			t.Errorf("version = %v, want %v", data["version"], Version)
		}
		if want := hostName(); want != "" && data["host"] != want {
			t.Errorf("host = %v, want %q", data["host"], want)
		}
		if data["mode"] != policy.ActionAudit {
			t.Errorf("mode = %v, want %v", data["mode"], policy.ActionAudit)
		}
		if data["zones"] != 1 {
			t.Errorf("zones = %v, want 1", data["zones"])
		}
		if uptime, ok := data["uptime"].(string); !ok {
			t.Errorf("uptime is not a string: %v", data["uptime"])
		} else if _, err := time.ParseDuration(uptime); err != nil {
			t.Errorf("uptime = %q, want a duration: %v", uptime, err)
		}
	})

	t.Run("stats", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "stats"})
		if !resp.OK {
			t.Fatalf("the stats were refused: %s", resp.Error)
		}
		if _, ok := resp.Data.(telemetry.Snapshot); !ok {
			t.Fatalf("the stats are not readable: %T", resp.Data)
		}
	})

	t.Run("mode.get", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "mode.get"})
		if !resp.OK {
			t.Fatalf("the mode was refused: %s", resp.Error)
		}
		data, ok := resp.Data.(map[string]any)
		if !ok {
			t.Fatalf("the mode is not readable: %T", resp.Data)
		}
		if data["mode"] != policy.ActionAudit {
			t.Errorf("mode = %v, want %v", data["mode"], policy.ActionAudit)
		}
	})

	t.Run("ratchet.list", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "ratchet.list"})
		if !resp.OK {
			t.Fatalf("the pins were refused: %s", resp.Error)
		}
		entries, ok := resp.Data.([]ratchet.Entry)
		if !ok {
			t.Fatalf("the pins are not readable: %T", resp.Data)
		}
		if len(entries) != 1 || entries[0].SNI != "pinned.example" {
			t.Errorf("pins = %v, want the pinned endpoint", entries)
		}
	})

	t.Run("ratchet.export", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "ratchet.export"})
		if !resp.OK {
			t.Fatalf("the pins were refused: %s", resp.Error)
		}
		if entries, ok := resp.Data.([]ratchet.Entry); !ok || len(entries) != 1 {
			t.Errorf("pins = %v, want one pinned endpoint", resp.Data)
		}
	})

	t.Run("report", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "report", GroupBy: "process"})
		if !resp.OK {
			t.Fatalf("the report was refused: %s", resp.Error)
		}
		groups, ok := resp.Data.([]ReportGroup)
		if !ok {
			t.Fatalf("the report is not readable: %T", resp.Data)
		}
		if len(groups) != 1 || groups[0].Key != "curl" {
			t.Errorf("report = %v, want one group for curl", groups)
		}
	})

	t.Run("cbom.export", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "cbom.export"})
		if !resp.OK {
			t.Fatalf("the bill of materials was refused: %s", resp.Error)
		}
		doc, ok := resp.Data.(*cbom.Document)
		if !ok {
			t.Fatalf("the bill of materials is not readable: %T", resp.Data)
		}
		if doc.BOMFormat != "CycloneDX" {
			t.Errorf("bom format = %q, want CycloneDX", doc.BOMFormat)
		}
		if len(doc.Components) == 0 {
			t.Error("the bill of materials describes nothing")
		}
	})
}

func TestHandleRefusesAnUnknownCommand(t *testing.T) {
	d := newDaemon(t, testPolicy)
	resp := d.Handle(control.Request{Command: "fly"})
	if resp.OK {
		t.Fatal("an unknown command was accepted")
	}
	if !strings.Contains(resp.Error, "unknown command") {
		t.Errorf("error = %q, want it to mention the unknown command", resp.Error)
	}
	if resp.Data != nil {
		t.Errorf("an unknown command returned data: %v", resp.Data)
	}
}

func TestHandleSetsTheMode(t *testing.T) {
	d := newDaemon(t, testPolicy)

	resp := d.Handle(control.Request{Command: "mode.set", Mode: "enforce"})
	if !resp.OK {
		t.Fatalf("the mode was refused: %s", resp.Error)
	}
	if got := d.policies.Load().Mode; got != policy.ActionEnforce {
		t.Errorf("mode = %q, want %q", got, policy.ActionEnforce)
	}
	if got := len(d.policies.Load().Zones); got != 1 {
		t.Errorf("zones = %d, want the zones to be kept", got)
	}

	bad := d.Handle(control.Request{Command: "mode.set", Mode: "sideways"})
	if bad.OK {
		t.Fatal("an unknown mode was accepted")
	}
	if bad.Error == "" {
		t.Error("an unknown mode was accepted without an explanation")
	}
	if got := d.policies.Load().Mode; got != policy.ActionEnforce {
		t.Errorf("mode = %q, want it to be left alone", got)
	}
}

func TestHandleReloadsThePolicy(t *testing.T) {
	dir := t.TempDir()
	configPath := writeConfig(t, dir, testPolicy)
	d, err := New(Options{
		ConfigPath:  configPath,
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	t.Run("the configured file", func(t *testing.T) {
		resp := d.Handle(control.Request{Command: "policy.reload"})
		if !resp.OK {
			t.Fatalf("the reload was refused: %s", resp.Error)
		}
		data, ok := resp.Data.(map[string]any)
		if !ok {
			t.Fatalf("the reload is not readable: %T", resp.Data)
		}
		if data["mode"] != policy.ActionAudit {
			t.Errorf("mode = %v, want %v", data["mode"], policy.ActionAudit)
		}
		if data["zones"] != 1 {
			t.Errorf("zones = %v, want 1", data["zones"])
		}
	})

	t.Run("another file", func(t *testing.T) {
		other := writeConfig(t, dir, `mode = "ratchet"`+"\n"+`
[[zones]]
name = "second"
action = "ratchet"
sni = ["other.example"]
`)
		resp := d.Handle(control.Request{Command: "policy.reload", Path: other})
		if !resp.OK {
			t.Fatalf("the reload was refused: %s", resp.Error)
		}
		data := resp.Data.(map[string]any)
		if data["mode"] != policy.ActionRatchet {
			t.Errorf("mode = %v, want %v", data["mode"], policy.ActionRatchet)
		}
		if got := d.policies.Load().Mode; got != policy.ActionRatchet {
			t.Errorf("mode = %q, want %q", got, policy.ActionRatchet)
		}
	})

	t.Run("a broken file", func(t *testing.T) {
		broken := writeConfig(t, dir, `mode = "sideways"`)
		resp := d.Handle(control.Request{Command: "policy.reload", Path: broken})
		if resp.OK {
			t.Fatal("a broken configuration was accepted")
		}
		if got := d.policies.Load().Mode; got != policy.ActionRatchet {
			t.Errorf("mode = %q, want the running policy to be left alone", got)
		}
	})

	snapshot := d.Handle(control.Request{Command: "stats"}).Data.(telemetry.Snapshot)
	if snapshot.PolicyReloads != 2 {
		t.Errorf("policy reloads = %d, want 2", snapshot.PolicyReloads)
	}
}

func TestHandleClearsThePins(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, testPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	d.ratchet.Pin("pinned.example", "203.0.113.9", tlsinspect.GroupX25519MLKEM768, tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768))

	resp := d.Handle(control.Request{Command: "ratchet.clear"})
	if !resp.OK {
		t.Fatalf("the pins were not cleared: %s", resp.Error)
	}
	entries, ok := d.Handle(control.Request{Command: "ratchet.list"}).Data.([]ratchet.Entry)
	if !ok {
		t.Fatalf("the pins are not readable: %T", resp.Data)
	}
	if len(entries) != 0 {
		t.Errorf("pins = %v, want none", entries)
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "ratchet.json")); err != nil {
		t.Errorf("the pins were not written: %v", err)
	}
}

func TestReportGroupsTheEvents(t *testing.T) {
	d := newDaemon(t, testPolicy)
	now := time.Now()
	emit := func(e telemetry.Event) {
		if e.Time.IsZero() {
			e.Time = now
		}
		d.events.Emit(e)
	}
	emit(telemetry.Event{Process: "curl", SNI: "a.example", Posture: tlsinspect.PosturePQCNegotiated.String(), Verdict: "accept"})
	emit(telemetry.Event{Process: "curl", SNI: "b.example", Posture: tlsinspect.PostureClientClassicalOnly.String(), Verdict: "drop"})
	emit(telemetry.Event{Process: "wget", SNI: "c.example", Posture: tlsinspect.PosturePQCNegotiated.String(), Verdict: "accept"})
	emit(telemetry.Event{Process: "", SNI: "", Posture: tlsinspect.PostureUnknown.String(), Verdict: "accept"})

	t.Run("by process", func(t *testing.T) {
		groups := byKey(d.report("", "process"))
		curl, ok := groups["curl"]
		if !ok {
			t.Fatalf("the report has no group for curl: %v", groups)
		}
		if curl.Flows != 2 {
			t.Errorf("curl flows = %d, want 2", curl.Flows)
		}
		if curl.Blocked != 1 {
			t.Errorf("curl blocked = %d, want 1", curl.Blocked)
		}
		if curl.PQC != 1 {
			t.Errorf("curl pqc = %d, want 1", curl.PQC)
		}
		if curl.SNIs != "a.example, b.example" {
			t.Errorf("curl snis = %q, want the two names", curl.SNIs)
		}
		if _, ok := groups["unknown"]; !ok {
			t.Errorf("the report has no group for a flow without a process: %v", groups)
		}
	})

	t.Run("by name", func(t *testing.T) {
		groups := byKey(d.report("", "sni"))
		first, ok := groups["a.example"]
		if !ok {
			t.Fatalf("the report has no group for a.example: %v", groups)
		}
		if first.Flows != 1 {
			t.Errorf("a.example flows = %d, want 1", first.Flows)
		}
		if first.Processes != "curl" {
			t.Errorf("a.example processes = %q, want curl", first.Processes)
		}
	})

	t.Run("by posture", func(t *testing.T) {
		groups := byKey(d.report("", "posture"))
		pqc, ok := groups[tlsinspect.PosturePQCNegotiated.String()]
		if !ok {
			t.Fatalf("the report has no group for a post-quantum handshake: %v", groups)
		}
		if pqc.Flows != 2 {
			t.Errorf("post-quantum flows = %d, want 2", pqc.Flows)
		}
	})

	t.Run("the busiest group comes first", func(t *testing.T) {
		groups := d.report("", "process")
		if len(groups) == 0 {
			t.Fatal("the report is empty")
		}
		if groups[0].Key != "curl" {
			t.Errorf("the first group is %q, want curl", groups[0].Key)
		}
	})

	t.Run("without a grouping the process is used", func(t *testing.T) {
		groups := byKey(d.report("", ""))
		curl, ok := groups["curl"]
		if !ok {
			t.Fatalf("the report has no group for curl: %v", groups)
		}
		if curl.Flows != 2 {
			t.Errorf("curl flows = %d, want 2", curl.Flows)
		}
	})

	t.Run("a short window keeps what was just seen", func(t *testing.T) {
		groups := d.report("1m", "process")
		if len(groups) != 3 {
			t.Errorf("the report has %d groups, want 3", len(groups))
		}
	})

	t.Run("an unreadable window falls back to a day", func(t *testing.T) {
		groups := d.report("last tuesday", "process")
		if len(groups) != 3 {
			t.Errorf("the report has %d groups, want 3", len(groups))
		}
	})

	t.Run("an empty window falls back to a day", func(t *testing.T) {
		groups := d.report("", "process")
		if len(groups) != 3 {
			t.Errorf("the report has %d groups, want 3", len(groups))
		}
	})
}

func TestReportWindowsExcludeOlderEvents(t *testing.T) {
	d := newDaemon(t, testPolicy)
	d.events.Emit(telemetry.Event{
		Time:    time.Now().Add(-2 * time.Hour),
		Process: "old",
		SNI:     "old.example",
		Posture: tlsinspect.PosturePQCNegotiated.String(),
		Verdict: "accept",
	})
	d.events.Emit(telemetry.Event{
		Time:    time.Now(),
		Process: "new",
		SNI:     "new.example",
		Posture: tlsinspect.PosturePQCNegotiated.String(),
		Verdict: "accept",
	})

	short := byKey(d.report("1m", "process"))
	if _, ok := short["old"]; ok {
		t.Errorf("the report kept an event from two hours ago: %v", short)
	}
	if _, ok := short["new"]; !ok {
		t.Errorf("the report dropped the event that was just seen: %v", short)
	}

	long := byKey(d.report("24h", "process"))
	if _, ok := long["old"]; !ok {
		t.Errorf("the report dropped an event from within the day: %v", long)
	}
}

func TestReportWindowCanExcludeEverything(t *testing.T) {
	d := newDaemon(t, testPolicy)
	d.events.Emit(telemetry.Event{
		Time:    time.Now().Add(-2 * time.Hour),
		Process: "old",
		SNI:     "old.example",
		Posture: tlsinspect.PosturePQCNegotiated.String(),
		Verdict: "accept",
	})
	groups := d.report("1m", "process")
	if len(groups) != 0 {
		t.Errorf("the report = %v, want it to be empty", groups)
	}
}

func TestReportShortensALongListOfNames(t *testing.T) {
	d := newDaemon(t, testPolicy)
	for i := 0; i < 7; i++ {
		d.events.Emit(telemetry.Event{
			Process: "curl",
			SNI:     string(rune('a'+i)) + ".example",
			Posture: tlsinspect.PosturePQCNegotiated.String(),
			Verdict: "accept",
		})
	}
	groups := byKey(d.report("", "process"))
	curl, ok := groups["curl"]
	if !ok {
		t.Fatalf("the report has no group for curl: %v", groups)
	}
	if curl.Flows != 7 {
		t.Errorf("curl flows = %d, want 7", curl.Flows)
	}
	if !strings.HasSuffix(curl.SNIs, "...") {
		t.Errorf("the names = %q, want them to be shortened", curl.SNIs)
	}
	if strings.Count(curl.SNIs, ",") != 5 {
		t.Errorf("the names = %q, want five names and an ellipsis", curl.SNIs)
	}
	if curl.Names != 7 {
		t.Errorf("names = %d, want the 7 the list was drawn from", curl.Names)
	}
}

func TestEventsAreKeptInOrder(t *testing.T) {
	d := newDaemon(t, testPolicy)
	for i := 0; i < 3; i++ {
		d.events.Emit(telemetry.Event{Process: "curl", SNI: "a.example", Verdict: "accept"})
	}
	events := d.Events()
	if len(events) != 3 {
		t.Fatalf("the daemon kept %d events, want 3", len(events))
	}
	for i, e := range events {
		if e.SNI != "a.example" {
			t.Errorf("event %d has the name %q, want a.example", i, e.SNI)
		}
	}
	if events[0].Time.After(events[1].Time) {
		t.Error("the events are not in the order they were seen")
	}
}

func TestEventRingKeepsTheMostRecentEvents(t *testing.T) {
	ring := newEventRing(2, nil)
	now := time.Now()
	ring.add(telemetry.Event{Time: now, SNI: "first.example"})
	ring.add(telemetry.Event{Time: now, SNI: "second.example"})
	ring.add(telemetry.Event{Time: now, SNI: "third.example"})
	events := ring.since(time.Time{})
	if len(events) != 2 {
		t.Fatalf("the ring kept %d events, want 2", len(events))
	}
	if events[0].SNI != "second.example" || events[1].SNI != "third.example" {
		t.Errorf("the ring kept %v, want the two most recent events", events)
	}
	if got := ring.since(time.Now().Add(time.Hour)); len(got) != 0 {
		t.Errorf("the ring returned %d events for a future window, want none", len(got))
	}
}

// byKey indexes a report by its group key.
func byKey(groups []ReportGroup) map[string]ReportGroup {
	out := make(map[string]ReportGroup, len(groups))
	for _, g := range groups {
		out[g.Key] = g
	}
	return out
}

// TestReloadRefusesAnotherPolicyFile checks that the daemon will not adopt a
// policy file it was not started with.
//
// A caller who could point the daemon at another file could switch the
// enforcement off without leaving a trace in the policy.
func TestReloadRefusesAnotherPolicyFile(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(config, []byte("mode = \"audit\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.toml")
	if err := os.WriteFile(other, []byte("mode = \"audit\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := New(Options{ConfigPath: config, StateDir: filepath.Join(dir, "state")})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(func() { d.Close() })

	resp := d.Handle(control.Request{Command: "policy.reload", Path: other})
	if resp.OK {
		t.Fatal("the daemon accepted a policy file it was not started with")
	}
	if !strings.Contains(resp.Error, config) {
		t.Errorf("error = %q, want it to name the configured file", resp.Error)
	}

	// The daemon's own file still reloads.
	resp = d.Handle(control.Request{Command: "policy.reload", Path: config})
	if !resp.OK {
		t.Fatalf("the daemon refused its own policy file: %v", resp.Error)
	}
}

// TestTheInventoryDescribesWhatWasNegotiated checks that the bill of
// materials names the cipher suite, the key exchange group and the protocol
// version, and that two different negotiations do not collapse into one
// asset.
func TestTheInventoryDescribesWhatWasNegotiated(t *testing.T) {
	d := newDaemon(t, testPolicy)
	d.events.Emit(telemetry.Event{
		Time:        time.Now(),
		Direction:   telemetry.DirectionInbound,
		Process:     "curl",
		SNI:         "one.example",
		Posture:     tlsinspect.PosturePQCNegotiated.String(),
		Verdict:     "accept",
		Group:       tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768),
		Version:     tlsinspect.VersionName(tlsinspect.VersionTLS13),
		CipherSuite: tlsinspect.CipherSuiteName(0x1301),
	})
	d.events.Emit(telemetry.Event{
		Time:        time.Now(),
		Direction:   telemetry.DirectionInbound,
		Process:     "curl",
		SNI:         "two.example",
		Posture:     tlsinspect.PostureClientClassicalOnly.String(),
		Verdict:     "accept",
		Group:       tlsinspect.GroupName(tlsinspect.GroupX25519),
		Version:     tlsinspect.VersionName(tlsinspect.VersionTLS12),
		CipherSuite: tlsinspect.CipherSuiteName(0xC02F),
	})

	doc, ok := d.Handle(control.Request{Command: "cbom.export"}).Data.(*cbom.Document)
	if !ok {
		t.Fatal("the bill of materials is not readable")
	}
	if len(doc.Components) != 2 {
		t.Fatalf("the bill of materials has %d components, want one for each negotiation", len(doc.Components))
	}
	for _, c := range doc.Components {
		if c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
			t.Fatalf("the component %q has no algorithm properties", c.Name)
		}
		if c.CryptoProperties.ProtocolProperties == nil {
			t.Fatalf("the component %q has no protocol properties", c.Name)
		}
		if len(c.CryptoProperties.ProtocolProperties.CipherSuites) != 1 {
			t.Errorf("the component %q does not carry its cipher suite", c.Name)
		}
	}
}

// TestAfterAttachRunsOnceTheInterceptorIsOpen checks that the hook the
// service uses to give up its privileges runs after the interceptor is
// attached, and that a failure in it does not stop the daemon.
func TestAfterAttachRunsOnceTheInterceptorIsOpen(t *testing.T) {
	dir := t.TempDir()
	synth := synthetic.New()
	ran := make(chan bool, 1)
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, "mode = \"audit\"\n"),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: synth,
		AfterAttach: func() error {
			ran <- true
			return errors.New("the privileges could not be removed")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the hook did not run")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("a failed hook stopped the daemon: %v", err)
	}
}
