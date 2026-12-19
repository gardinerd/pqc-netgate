// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package procinfo

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestLookupUDPFindsThisProcess(t *testing.T) {
	for _, bind := range []string{"127.0.0.1:0", ":0"} {
		addr, err := net.ResolveUDPAddr("udp", bind)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
		info, ok := New().LookupUDP(netip.MustParseAddr("127.0.0.1"), port)
		conn.Close()
		if !ok || int(info.PID) != os.Getpid() {
			t.Errorf("bound to %q: got %+v, %v, want this process", bind, info, ok)
		}
	}
}
