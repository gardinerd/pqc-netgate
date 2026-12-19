// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
)

// handler answers a small set of commands, in the shape the daemon uses.
type handler struct {
	mu    sync.Mutex
	calls []Request
}

func (h *handler) Handle(req Request) Response {
	h.mu.Lock()
	h.calls = append(h.calls, req)
	h.mu.Unlock()

	switch req.Command {
	case "mode.get":
		return Response{OK: true, Data: map[string]any{"mode": "audit"}}
	case "mode.set":
		if req.Mode == "" {
			return Response{OK: false, Error: "mode is required"}
		}
		return Response{OK: true, Data: map[string]any{"mode": req.Mode}}
	case "report":
		return Response{OK: true, Data: []map[string]any{{"group": req.GroupBy, "since": req.Since}}}
	default:
		return Response{OK: false, Error: fmt.Sprintf("unknown command %q", req.Command)}
	}
}

// startedServer starts a server on a socket inside a temporary directory.
//
// It returns the path the server is actually listening on, which is not
// always the path it was given, because the platform limits how long a
// socket path may be.
func startedServer(t *testing.T) (*Server, string, *handler) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.sock")
	h := &handler{}
	s := NewServer(path, h)
	if err := s.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, s.Path(), h
}

func TestCallRoundTrip(t *testing.T) {
	_, path, h := startedServer(t)

	resp, err := Call(path, Request{Command: "mode.set", Mode: "enforce"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !resp.OK {
		t.Fatalf("the daemon refused the command: %s", resp.Error)
	}
	data, ok := resp.Data.(map[string]any)
	if !ok {
		t.Fatalf("the answer holds %T, want a map", resp.Data)
	}
	if data["mode"] != "enforce" {
		t.Errorf("mode = %v, want enforce", data["mode"])
	}

	h.mu.Lock()
	calls := append([]Request(nil), h.calls...)
	h.mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("the daemon handled %d commands, want one", len(calls))
	}
	if calls[0].Command != "mode.set" || calls[0].Mode != "enforce" {
		t.Errorf("the daemon received %+v, want the request that was sent", calls[0])
	}
}

func TestCallCarriesTheOptionalFields(t *testing.T) {
	_, path, _ := startedServer(t)

	resp, err := Call(path, Request{Command: "report", Since: "1h", GroupBy: "zone"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !resp.OK {
		t.Fatalf("the daemon refused the command: %s", resp.Error)
	}
	rows, ok := resp.Data.([]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("the answer holds %T, want one report row", resp.Data)
	}
	row, ok := rows[0].(map[string]any)
	if !ok {
		t.Fatalf("the report row holds %T, want a map", rows[0])
	}
	if row["group"] != "zone" || row["since"] != "1h" {
		t.Errorf("the report row is %+v, want the since and group that were sent", row)
	}
}

func TestCallReportsAnUnknownCommand(t *testing.T) {
	_, path, _ := startedServer(t)

	resp, err := Call(path, Request{Command: "does.not.exist"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if resp.OK {
		t.Error("the daemon accepted a command it does not know")
	}
	if !strings.Contains(resp.Error, "does.not.exist") {
		t.Errorf("the error is %q, want it to name the command", resp.Error)
	}
}

func TestCallReportsARejectedCommand(t *testing.T) {
	_, path, _ := startedServer(t)

	resp, err := Call(path, Request{Command: "mode.set"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if resp.OK {
		t.Error("the daemon accepted a command with a missing argument")
	}
	if resp.Error == "" {
		t.Error("the rejection carries no explanation")
	}
}

func TestCallFailsWithoutADaemon(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.sock")

	resp, err := Call(path, Request{Command: "mode.get"})
	if err == nil {
		t.Fatal("Call succeeded although no daemon is listening")
	}
	if resp.OK {
		t.Error("the failed call reports success")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("the error is %q, want it to name the socket %q", err, path)
	}
}

func TestCallFailsWhenTheDaemonSaysNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silent.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		conn.Close()
	}()

	if _, err := Call(path, Request{Command: "mode.get"}); err == nil {
		t.Error("Call succeeded although the daemon closed the connection")
	}
}

func TestCallFailsWhenTheDaemonAnswersGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "garbage.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("this is not json\n"))
		time.Sleep(50 * time.Millisecond)
	}()

	if _, err := Call(path, Request{Command: "mode.get"}); err == nil {
		t.Error("Call succeeded although the daemon answered with something else")
	}
}

func TestCallFailsWhenTheDaemonHangsUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hanging.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// The daemon hangs up on every connection.
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	for i := 0; i < 50; i++ {
		_, err := Call(path, Request{Command: "mode.get"})
		if err == nil {
			t.Error("Call succeeded although the daemon hangs up on every connection")
			return
		}
		// The connection may break while the command is written or while the
		// answer is read; both are failures of the call.
		if strings.HasPrefix(err.Error(), "write") {
			return
		}
	}
}

// malformedRequest sends a broken request to the socket and returns the
// answer the daemon gave.
func malformedRequest(t *testing.T, path, body string) Response {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	// Closing the writing side tells the daemon that the request is over.
	closer, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("the connection cannot be closed for writing")
	}
	if err := closer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("the daemon did not answer: %v", err)
	}
	return resp
}

func TestTheDaemonAnswersAMalformedRequest(t *testing.T) {
	_, path, _ := startedServer(t)

	tests := []struct {
		name string
		body string
	}{
		{name: "not json", body: "this is not json\n"},
		{name: "truncated", body: `{"command":`},
		{name: "not an object", body: "123\n"},
		{name: "empty", body: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := malformedRequest(t, path, tc.body)
			if resp.OK {
				t.Error("the daemon accepted a malformed request")
			}
			if resp.Error == "" {
				t.Error("the rejection carries no explanation")
			}
		})
	}
}

func TestTheServerKeepsServingAfterAMalformedRequest(t *testing.T) {
	_, path, _ := startedServer(t)

	malformedRequest(t, path, "this is not json\n")

	resp, err := Call(path, Request{Command: "mode.get"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !resp.OK {
		t.Errorf("the daemon refused a good command: %s", resp.Error)
	}
}

func TestListenReplacesAStaleSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	// A file left behind by an earlier run must not stop the server.
	if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewServer(path, &handler{})
	if err := s.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer s.Close()

	// The socket carries the control plane of the daemon, so it must be
	// private to the account that owns it. On Linux that is the mode of
	// the file, and on Windows it is the access control list.
	private, err := filepriv.IsPrivate(s.Path())
	if err != nil {
		t.Fatalf("the permissions of the socket could not be read: %v", err)
	}
	if !private {
		t.Errorf("the socket at %s is readable by others", s.Path())
	}
}

func TestListenFailsWhenTheDirectoryCannotBeCreated(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewServer(filepath.Join(blocker, "sub", "control.sock"), &handler{})
	if err := s.Listen(); err == nil {
		s.Close()
		t.Fatal("Listen succeeded although the socket directory cannot be created")
	}
}

func TestListenFailsWhenTheOldSocketCannotBeRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	// A directory that is not empty cannot be removed.
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewServer(path, &handler{})
	if err := s.Listen(); err == nil {
		s.Close()
		t.Fatal("Listen succeeded although the old socket could not be removed")
	}
}

// TestListenRefusesAPathThePlatformCannotHold checks what happens when the
// path of the socket is longer than the platform can hold.
//
// A platform that can shorten the path does so, and the socket is opened at
// the shortened path. A platform that cannot shorten it refuses, and says
// why, because a socket that cannot be opened is a fault an operator has to
// know about.
func TestListenRefusesAPathThePlatformCannotHold(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "control.sock")

	s := NewServer(path, &handler{})
	err := s.Listen()
	if err == nil {
		defer s.Close()
		if got := len(s.Path()); got > maxSocketPathLength {
			t.Fatalf("the socket is at a path of %d characters, want at most %d", got, maxSocketPathLength)
		}
		return
	}
	// The refusal says why, so that an operator knows the path is the
	// problem rather than the daemon.
	if !strings.Contains(err.Error(), "characters long") {
		t.Errorf("the error is %q, want it to say the path is too long", err)
	}
}

// TestTheSocketPathIsShortenedWhenItIsTooLong checks that a path the
// platform cannot hold is dealt with the way that platform can, and that the
// daemon and the command line arrive at the same socket.
//
// A platform that keeps a short name for a long path shortens it and the
// daemon listens there. A platform that does not keeps the path and the
// daemon refuses it, because moving the socket somewhere the operator did not
// ask for is worse than saying the path is too long.
func TestTheSocketPathIsShortenedWhenItIsTooLong(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "control.sock")

	effective := EffectivePath(path)
	// The command line applies the same shortening, so both sides of the
	// control plane agree on where the socket is.
	if again := EffectivePath(path); again != effective {
		t.Errorf("the shortening is not stable: %q and then %q", effective, again)
	}

	server := NewServer(path, &handler{})
	if len(effective) > maxSocketPathLength {
		err := server.Listen()
		if err == nil {
			server.Close()
			t.Fatal("the daemon accepted a socket path the platform cannot hold")
		}
		if !strings.Contains(err.Error(), "characters long") {
			t.Errorf("the error is %q, want it to say why the path was refused", err)
		}
		return
	}

	if err := server.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { server.Close() })
}

func TestCloseRemovesTheSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	s := NewServer(path, &handler{})
	if err := s.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there: %v", err)
	}
}

func TestCloseWithoutListen(t *testing.T) {
	s := NewServer(filepath.Join(t.TempDir(), "control.sock"), &handler{})
	if err := s.Close(); err != nil {
		t.Errorf("Close on a server that never listened: %v", err)
	}
}

func TestDefaultPath(t *testing.T) {
	path := DefaultPath()
	if runtime.GOOS == "windows" {
		if filepath.Base(path) != "control.sock" {
			t.Errorf("the default path is %q, want it to end in control.sock", path)
		}
		return
	}
	want := "/run/pqc-netgate/control.sock"
	if runtime.GOOS == "darwin" {
		want = "/var/run/pqc-netgate/control.sock"
	}
	if path != want {
		t.Errorf("the default path is %q, want %s", path, want)
	}
}

func TestErrNoDaemon(t *testing.T) {
	if ErrNoDaemon == nil {
		t.Fatal("ErrNoDaemon is nil")
	}
	if ErrNoDaemon.Error() == "" {
		t.Error("ErrNoDaemon carries no explanation")
	}
}

// TestACallerThatIsNotTheOwnerIsRefused checks that the control plane asks
// the kernel who connected and refuses anybody but the owner of the socket.
//
// The check is what stops a caller who reached the socket by another route
// from changing what the daemon enforces.
//
// The kernel reports the credentials of a connecting process on Linux. On
// the other platforms the socket's own permissions are what keep other
// accounts away, and the check this test makes is made there instead.
func TestACallerThatIsNotTheOwnerIsRefused(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the kernel reports the credentials of a connecting process on Linux only")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	server := NewServer(path, &handler{})
	if err := server.Listen(); err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { server.Close() })

	// The socket is owned by the user running the test, so a connection from
	// that user is answered.
	resp, err := Call(path, Request{Command: "mode.get"})
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if !resp.OK {
		t.Fatalf("the owner was refused: %v", resp)
	}

	// A socket that belongs to somebody else is refused.
	server.mu.Lock()
	server.owner = server.owner + 1
	server.mu.Unlock()

	resp, err = Call(path, Request{Command: "mode.get"})
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if resp.OK {
		t.Fatal("a caller that is not the owner was answered")
	}
	if !strings.Contains(resp.Error, "owner") {
		t.Fatalf("error = %q, want it to name the owner", resp.Error)
	}
}

// TestTheSocketKeepsOtherAccountsOut checks that the socket is private to
// the account that owns it.
//
// This is what protects the control plane on the platforms where the kernel
// does not report who connected.
func TestTheSocketKeepsOtherAccountsOut(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.sock")
	server := NewServer(path, &handler{})
	if err := server.Listen(); err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { server.Close() })

	private, err := filepriv.IsPrivate(server.Path())
	if err != nil {
		t.Fatalf("the permissions of the socket could not be read: %v", err)
	}
	if !private {
		t.Errorf("the socket at %s is readable by other accounts", server.Path())
	}
}
