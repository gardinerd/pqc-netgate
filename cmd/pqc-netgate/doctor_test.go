// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
)

// shortTempDir is a directory with a short path, because the path of a unix
// socket has a low length limit.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pqc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// staleSocket leaves behind what a daemon that was killed leaves behind: the
// socket file, with nobody listening on it.
func staleSocket(t *testing.T) string {
	t.Helper()
	path := filepath.Join(shortTempDir(t), "control.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	return path
}

// hungSocket is a daemon that is still there and answers nothing.
func hungSocket(t *testing.T) string {
	t.Helper()
	path := filepath.Join(shortTempDir(t), "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		var held []net.Conn
		defer func() {
			for _, conn := range held {
				conn.Close()
			}
			close(done)
		}()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held = append(held, conn)
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	return path
}

func TestDoctorStates(t *testing.T) {
	answering := func(t *testing.T) string {
		return startControlServer(t, func(control.Request) control.Response {
			return control.Response{OK: true}
		})
	}
	refusing := func(t *testing.T) string {
		return startControlServer(t, func(control.Request) control.Response {
			return control.Response{OK: false, Error: "not now"}
		})
	}
	absent := func(t *testing.T) string { return filepath.Join(t.TempDir(), "control.sock") }

	for _, c := range []struct {
		name    string
		socket  func(*testing.T) string
		says    string
		running bool
	}{
		{"absent", absent, "not running", false},
		{"killed", staleSocket, "not running", false},
		{"hung", hungSocket, "not responding", false},
		{"up", answering, "running", true},
		{"error", refusing, "running", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			socket := c.socket(t)

			started := time.Now()
			out, err := runCLI(t, "doctor", "--control-socket", socket)
			if err != nil {
				t.Fatalf("the command failed: %v", err)
			}
			if took := time.Since(started); took > 10*time.Second {
				t.Errorf("doctor took %v to answer", took)
			}
			state := ""
			for _, line := range strings.Split(out, "\n") {
				if rest, ok := strings.CutPrefix(line, "daemon:"); ok {
					state = strings.TrimSpace(rest)
				}
			}
			if state != c.says {
				t.Errorf("doctor says the daemon is %q, want %q", state, c.says)
			}

			out, err = runCLI(t, "doctor", "--format", "json", "--control-socket", socket)
			if err != nil {
				t.Fatalf("the command failed: %v", err)
			}
			var answer struct {
				Data struct {
					Running bool `json:"daemon_running"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(out), &answer); err != nil {
				t.Fatalf("the answer is not JSON: %v\n%s", err, out)
			}
			if answer.Data.Running != c.running {
				t.Errorf("daemon_running is %v, want %v", answer.Data.Running, c.running)
			}
		})
	}
}

func TestDoctorDoesNotWaitForDetails(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	socket := startControlServer(t, func(req control.Request) control.Response {
		if req.Command == "status" {
			<-release
		}
		return control.Response{OK: true}
	})

	started := time.Now()
	out, err := runCLI(t, "doctor", "--control-socket", socket)
	if err != nil {
		t.Fatalf("the command failed: %v", err)
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("doctor took %v to answer", took)
	}
	if !strings.Contains(out, "running") {
		t.Errorf("doctor does not say the daemon is running:\n%s", out)
	}
}

// A daemon whose interceptor reads copies says so, and so does doctor.
func TestDoctorSaysWhenNothingCanBeRefused(t *testing.T) {
	socket := startControlServer(t, func(req control.Request) control.Response {
		if req.Command != "status" {
			return control.Response{OK: true}
		}
		return control.Response{OK: true, Data: map[string]any{
			"mode":        "enforce",
			"inspecting":  []string{"TLS and QUIC on ports 443"},
			"enforcement": "this platform's interceptor reads copies of the traffic, so no connection is refused",
		}}
	})
	out, err := runCLI(t, "doctor", "--control-socket", socket)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "enforcement:    none: this platform's interceptor reads copies") {
		t.Errorf("doctor does not say that nothing is refused:\n%s", out)
	}
}

// A daemon says whether the zones that fail closed are held, and doctor repeats it.
func TestDoctorSaysWhetherTheZonesThatFailClosedAreHeld(t *testing.T) {
	for _, held := range []string{
		`held for "vault": a connection to them stays closed if the daemon stops working`,
		`not held for "vault": the filters could not be installed: access denied`,
	} {
		socket := startControlServer(t, func(req control.Request) control.Response {
			if req.Command != "status" {
				return control.Response{OK: true}
			}
			return control.Response{OK: true, Data: map[string]any{"mode": "enforce", "fail_closed": held}}
		})
		out, err := runCLI(t, "doctor", "--control-socket", socket)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "fail closed:    "+held) {
			t.Errorf("doctor does not repeat %q:\n%s", held, out)
		}
	}
}
