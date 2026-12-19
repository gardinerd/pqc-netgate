// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A daemon that turns a caller away answers without reading the request. The
// caller's write then fails, and it must still report what the daemon said.
func TestARefusalIsReadEvenWhenTheRequestCannotBeWritten(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("relies on a Unix socket delivering what was written before it was closed")
	}
	path := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", EffectivePath(path))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte(`{"ok":false,"error":"not for this account"}` + "\n"))
		conn.Close()
	}()
	// Far more than a socket buffer holds, so the write cannot finish before
	// the other end has gone.
	resp, err := Call(path, Request{Command: "policy.reload", Policy: strings.Repeat("x", 8<<20)})
	if err != nil {
		t.Fatalf("the daemon's answer was lost: %v", err)
	}
	if resp.OK || resp.Error != "not for this account" {
		t.Fatalf("got %+v", resp)
	}
}
