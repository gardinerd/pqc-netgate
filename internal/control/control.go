// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package control is the daemon's control plane: the commands that the
// command line sends to a running daemon.
package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/filepriv"
)

// Request is one command.
type Request struct {
	Command string `json:"command"`
	// Mode is used by mode.set.
	Mode string `json:"mode,omitempty"`
	// Filter and Cursor are used by events.
	Filter json.RawMessage `json:"filter,omitempty"`
	Cursor uint64          `json:"cursor,omitempty"`
	// Policy is the text of a candidate policy, used by simulate.
	Policy string `json:"policy,omitempty"`
	// Host is used by ratchet.forget and why.
	Host string `json:"host,omitempty"`
	// Path is used by policy.reload.
	Path string `json:"path,omitempty"`
	// Since and GroupBy are used by report.
	Since   string `json:"since,omitempty"`
	GroupBy string `json:"group_by,omitempty"`
}

// Response is the answer to a command.
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Data holds whatever the command returned.
	Data any `json:"data,omitempty"`
}

// Handler answers commands.
type Handler interface {
	Handle(req Request) Response
}

// DefaultPath is where the control socket lives.
func DefaultPath() string {
	return defaultPathFor(runtime.GOOS)
}

// defaultPathFor is the default path on one operating system.
//
// macOS has no /run, and its system volume cannot be written to, so the
// socket lives under /var/run there.
func defaultPathFor(goos string) string {
	switch goos {
	case "windows":
		return filepath.Join(os.Getenv("PROGRAMDATA"), "pqc-netgate", "control.sock")
	case "darwin":
		return "/var/run/pqc-netgate/control.sock"
	}
	return "/run/pqc-netgate/control.sock"
}

// ErrNoDaemon says that no daemon is listening on the socket.
//
// The command line tells this apart from a daemon that answered and
// refused, because the two mean different things to an operator.
var ErrNoDaemon = errors.New("no daemon is listening on the control socket")

// Server listens for commands.
type Server struct {
	path     string
	handler  Handler
	listener net.Listener
	mu       sync.Mutex
	// owner is the user id of the socket's owner. Only that user may send
	// commands, so a caller who reaches the socket by another route cannot
	// use it.
	owner uint32
	// ownerKnown says whether the owner was read from the file system.
	ownerKnown bool
}

// NewServer returns a server that will listen on the given path.
func NewServer(path string, handler Handler) *Server {
	return &Server{path: path, handler: handler}
}

// Listen starts listening.
//
// The socket ends up at the path the platform can hold. A Unix domain socket
// path is a fixed length field in the address the kernel builds, and the
// path an operator names is often longer than that. The command line applies
// the same shortening, so both arrive at the same socket.
func (s *Server) Listen() error {
	path := EffectivePath(s.path)
	if len(path) > maxSocketPathLength {
		return fmt.Errorf("the socket path %s is %d characters long, and the platform holds at most %d",
			path, len(path), maxSocketPathLength)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	var listener net.Listener
	err := createPrivate(func() error {
		var listenErr error
		listener, listenErr = net.Listen("unix", path)
		return listenErr
	})
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", path, err)
	}
	// The socket carries the control plane of the daemon, so it is private
	// to the account that runs it. On Linux this is the mode of the file,
	// and on Windows it is the access control list of the file.
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return err
	}
	if err := filepriv.Restrict(path); err != nil {
		listener.Close()
		return err
	}
	// The socket's owner is the only user allowed to send commands.
	if owner, ok := socketOwner(path); ok {
		s.mu.Lock()
		s.owner = owner
		s.ownerKnown = true
		s.mu.Unlock()
	}
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
	s.listener = listener
	go s.serve()
	return nil
}

// Path returns the path the socket is at.
//
// The path the server was given is the path it was asked for. The path it
// listens on may be shorter, because the platform limits how long a socket
// path may be. A caller that needs to find the socket asks for it here.
func (s *Server) Path() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path
}

func (s *Server) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Only the owner of the socket may send commands. The kernel reports who
	// connected, so a client cannot claim to be somebody else.
	s.mu.Lock()
	owner, ownerKnown := s.owner, s.ownerKnown
	s.mu.Unlock()
	if ownerKnown {
		if uid, ok := peerUID(conn); ok && uid != owner {
			_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: "the caller is not the owner of the control socket"})
			return
		}
	}

	var req Request
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: err.Error()})
		return
	}
	resp := s.handler.Handle(req)
	_ = json.NewEncoder(conn).Encode(resp)
}

// Close stops the server.
func (s *Server) Close() error {
	if s.listener == nil {
		return nil
	}
	err := s.listener.Close()
	s.mu.Lock()
	path := s.path
	s.mu.Unlock()
	_ = os.Remove(path)
	return err
}

// Call sends a command to a running daemon and returns its answer.
func Call(path string, req Request) (Response, error) {
	// The daemon shortens the path in the same way, so both arrive at the
	// same socket.
	path = EffectivePath(path)
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return Response{}, fmt.Errorf("cannot reach the daemon on %s: %w", path, ErrNoDaemon)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	// A daemon that turns a caller away answers without reading the request,
	// and may have closed the connection before the request is written. The
	// answer is still there to read, and says more than the write error.
	writeErr := json.NewEncoder(conn).Encode(req)
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		if writeErr != nil {
			return Response{}, writeErr
		}
		return Response{}, err
	}
	// A daemon that answered and said no is not a failure of the call. The
	// refusal is in the answer, and the caller reads it there.
	return resp, nil
}
