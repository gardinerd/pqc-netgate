// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

// ReadSocketName is the file name of the read-only socket. It sits beside the
// control socket.
const ReadSocketName = "read.sock"

// ReadPath is where the read-only socket is for a given control socket.
func ReadPath(controlPath string) string {
	return filepath.Join(filepath.Dir(controlPath), ReadSocketName)
}

// readCommands are the only commands the read-only socket answers.
var readCommands = map[string]bool{
	"status": true, "stats": true, "mode.get": true,
	"events": true, "why": true,
	"report": true, "report.new": true, "report.summary": true,
	"ratchet.list": true, "cbom.export": true, "rules.list": true,
}

// readOnly reduces a request to what a reader may ask. The fields that name
// files, set values or carry a policy are never passed on.
func readOnly(req Request) (Request, bool) {
	if !readCommands[req.Command] {
		return Request{}, false
	}
	return Request{
		Command: req.Command,
		Filter:  req.Filter, Cursor: req.Cursor,
		Host:  req.Host,
		Since: req.Since, GroupBy: req.GroupBy,
	}, true
}

// ReadServer answers questions from members of one group, and nothing else.
type ReadServer struct {
	path     string
	handler  Handler
	listener net.Listener
	slots    chan struct{}
}

// ListenReadOnly opens a socket that members of the named group can connect
// to. Access is decided by the permissions of the socket file; the control
// socket beside it stays private to its owner.
func ListenReadOnly(path, group string, handler Handler) (*ReadServer, error) {
	path = EffectivePath(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var listener net.Listener
	if err := createPrivate(func() (err error) {
		listener, err = net.Listen("unix", path)
		return err
	}); err != nil {
		return nil, err
	}
	if err := grantGroup(path, group); err != nil {
		listener.Close()
		return nil, err
	}
	s := &ReadServer{path: path, handler: handler, listener: listener, slots: make(chan struct{}, 8)}
	go s.serve()
	return s, nil
}

func (s *ReadServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handle(conn)
			}()
		default:
			conn.Close()
		}
	}
}

func (s *ReadServer) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	var req Request
	if err := json.NewDecoder(io.LimitReader(conn, 64*1024)).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: "the request could not be read"})
		return
	}
	allowed, ok := readOnly(req)
	if !ok {
		_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: "this socket is read-only: the command needs the control socket"})
		return
	}
	_ = json.NewEncoder(conn).Encode(s.handler.Handle(allowed))
}

// Close stops the server.
func (s *ReadServer) Close() error {
	err := s.listener.Close()
	_ = os.Remove(s.path)
	return err
}
