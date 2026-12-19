// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package control

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type recordingHandler struct{ got []Request }

func (h *recordingHandler) Handle(req Request) Response {
	h.got = append(h.got, req)
	return Response{OK: true}
}

func TestReadSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, ReadSocketName)
	h := &recordingHandler{}
	group, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skip(err)
	}
	s, err := ListenReadOnly(path, group.Name, h)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("the socket is %v (%v), want 0660", info.Mode(), err)
	}
	for _, command := range []string{"mode.set", "policy.reload", "ratchet.clear", "ratchet.forget", "simulate", "anything"} {
		resp, err := Call(path, Request{Command: command, Mode: "audit"})
		if err != nil || resp.OK {
			t.Errorf("%s was answered on the read-only socket: %+v %v", command, resp, err)
		}
	}
	if len(h.got) != 0 {
		t.Fatalf("refused commands reached the daemon: %+v", h.got)
	}
	resp, err := Call(path, Request{Command: "cbom.export", Path: "/etc/passwd", Policy: "x", Mode: "audit"})
	if err != nil || !resp.OK {
		t.Fatalf("%+v %v", resp, err)
	}
	if got := h.got[0]; got.Path != "" || got.Policy != "" || got.Mode != "" {
		t.Fatalf("fields a reader must not set were passed on: %+v", got)
	}
}

func TestTheDefaultSocketIsSomewhereTheSystemAllowsWriting(t *testing.T) {
	for goos, want := range map[string]string{
		"linux":   "/run/pqc-netgate/control.sock",
		"darwin":  "/var/run/pqc-netgate/control.sock",
		"freebsd": "/run/pqc-netgate/control.sock",
	} {
		if got := defaultPathFor(goos); got != want {
			t.Errorf("on %s the socket is %s, want %s", goos, got, want)
		}
	}
	t.Setenv("PROGRAMDATA", `C:\ProgramData`)
	if got := defaultPathFor("windows"); !strings.HasSuffix(got, "control.sock") || !strings.Contains(got, "pqc-netgate") {
		t.Errorf("on windows the socket is %s", got)
	}
}
