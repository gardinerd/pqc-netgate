// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

func outputEvent(verdict, posture, reason string) telemetry.Event {
	return telemetry.Event{Direction: "outbound", SrcIP: "192.0.2.1", DstIP: "203.0.113.7", SNI: "bank.example", Verdict: verdict, Posture: posture, Reason: reason}
}

func TestSelector(t *testing.T) {
	admin := telemetry.Event{Verdict: "mode-set"}
	good := outputEvent("mark", "PQC_NEGOTIATED", "")
	weak := outputEvent("accept", "CLIENT_CLASSICAL_ONLY", "")
	refused := outputEvent("drop", "CLIENT_CLASSICAL_ONLY", "PQC_NOT_OFFERED")
	for level, want := range map[string][4]bool{
		"all":      {true, true, true, true},
		"findings": {true, false, true, true},
		"blocked":  {true, false, false, true},
		"off":      {true, false, false, false},
	} {
		keep, err := selector(policy.Logging{Events: level, Hostnames: "full"}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		for n, e := range []telemetry.Event{admin, good, weak, refused} {
			if _, ok := keep(e); ok != want[n] {
				t.Errorf("events = %s: event %d kept = %v, want %v", level, n, ok, want[n])
			}
		}
	}
}

func TestHostnames(t *testing.T) {
	dir := t.TempDir()
	name := func(mode, dir string) string {
		keep, err := selector(policy.Logging{Events: "all", Hostnames: mode}, dir)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := keep(outputEvent("accept", "PQC_OFFERED", ""))
		return e.SNI
	}
	if got := name("omit", dir); got != "" {
		t.Fatalf("omit wrote %q", got)
	}
	first := name("hashed", dir)
	if !strings.HasPrefix(first, "h:") || strings.Contains(first, "bank") {
		t.Fatalf("hashed wrote %q", first)
	}
	if again := name("hashed", dir); again != first {
		t.Fatal("the same name hashed differently on the same host")
	}
	if other := name("hashed", t.TempDir()); other == first {
		t.Fatal("two hosts hashed a name to the same value")
	}
}

func TestRotationKeepsTheNumberAskedFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	w, err := telemetry.NewWriter(telemetry.Options{Path: path, Capacity: 4096})
	if err != nil {
		t.Fatal(err)
	}
	w.SetOutput(telemetry.Output{MaxBytes: 2048, Keep: 3})
	for n := 0; n < 1000; n++ {
		w.Emit(outputEvent("accept", "PQC_OFFERED", fmt.Sprint(n)))
	}
	w.Close()
	for n, want := range []bool{true, true, true, false} {
		_, err := os.Stat(fmt.Sprintf("%s.%d", path, n+1))
		if (err == nil) != want {
			t.Errorf("rotated file %d exists = %v, want %v", n+1, err == nil, want)
		}
	}
}

func TestAlertKinds(t *testing.T) {
	all := []string{"refused", "downgrade", "first-seen", "degraded"}
	first := outputEvent("accept", "PQC_OFFERED", "")
	first.FirstSeen = true
	for _, c := range []struct {
		e    telemetry.Event
		on   []string
		want string
	}{
		{outputEvent("drop", "", "PQC_DOWNGRADE_BLOCKED"), all, "downgrade"},
		{outputEvent("drop", "", "PQC_DOWNGRADE_BLOCKED"), []string{"refused"}, "refused"},
		{outputEvent("drop", "", "PQC_NOT_OFFERED"), all, "refused"},
		{outputEvent("shed", "", ""), all, "degraded"},
		{first, all, "first-seen"},
		{first, []string{"refused"}, ""},
		{outputEvent("accept", "PQC_OFFERED", ""), all, ""},
	} {
		if got := alertKind(c.e, c.on); got != c.want {
			t.Errorf("%+v on %v: %q, want %q", c.e, c.on, got, c.want)
		}
	}
}

func TestAlertLimiter(t *testing.T) {
	now := time.Now()
	l := alertLimiter{now: func() time.Time { return now }}
	if !l.allow("a") || l.allow("a") {
		t.Fatal("a repeat was not held back")
	}
	for n := 1; n < alertsPerMinute; n++ {
		if !l.allow(fmt.Sprint(n)) {
			t.Fatalf("alert %d was held back", n)
		}
	}
	if l.allow("one too many") {
		t.Fatal("the total was not limited")
	}
	now = now.Add(alertEvery)
	if !l.allow("a") {
		t.Fatal("a subject stayed silenced")
	}
}

func TestForwarders(t *testing.T) {
	for name, path := range map[string]*string{"journald": &journaldSocket, "syslog": &syslogSocket} {
		t.Run(name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "s")
			listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
			if err != nil {
				t.Skip(err)
			}
			defer listener.Close()
			old := *path
			*path = socket
			defer func() { *path = old }()
			f, err := openForwarder(name)
			if err != nil {
				t.Fatal(err)
			}
			defer f.close()
			e := outputEvent("drop", "CLIENT_CLASSICAL_ONLY", "PQC_NOT_OFFERED")
			e.SNI = "evil.example\nPQC_VERDICT=accept"
			if err := f.send(e, "refused"); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			listener.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := listener.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			got := string(buf[:n])
			if !strings.Contains(got, "PQC_NOT_OFFERED") || !strings.Contains(got, "refused") {
				t.Fatalf("got %q", got)
			}
			if strings.Contains(got, "\nPQC_VERDICT=accept") {
				t.Fatalf("a server name injected a field: %q", got)
			}
		})
	}
}

func TestWebhookSender(t *testing.T) {
	bodies := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- string(body)
	}))
	defer server.Close()
	in := strings.NewReader(server.URL + "\n{\"alert\":\"refused\"}\n")
	if err := RunWebhookSender(in, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := <-bodies; got != `{"alert":"refused"}` {
		t.Fatalf("posted %q", got)
	}
	var said strings.Builder
	if err := RunWebhookSender(strings.NewReader("http://127.0.0.1:1/secret-token\n{}\n"), &said); err != nil {
		t.Fatal(err)
	}
	if said.Len() == 0 || strings.Contains(said.String(), "secret-token") {
		t.Fatalf("a failure was reported as %q", said.String())
	}
}

func TestWebhookProcess(t *testing.T) {
	out := filepath.Join(t.TempDir(), "received")
	old := senderCommand
	defer func() { senderCommand = old }()
	senderCommand = func() (*exec.Cmd, error) {
		return exec.Command("sh", "-c", `cat > "$1"`, "sh", out), nil
	}
	w, err := startWebhook("https://hooks.example/x")
	if err != nil {
		t.Skip(err)
	}
	if err := w.send(alert{kind: "refused", event: outputEvent("drop", "", "PQC_NOT_OFFERED")}); err != nil {
		t.Fatal(err)
	}
	w.close()
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Scan()
	if scanner.Text() != "https://hooks.example/x" {
		t.Fatalf("the first line was %q", scanner.Text())
	}
	scanner.Scan()
	var body webhookBody
	if err := json.Unmarshal(scanner.Bytes(), &body); err != nil || body.Alert != "refused" {
		t.Fatalf("the alert line was %q", scanner.Text())
	}
}
