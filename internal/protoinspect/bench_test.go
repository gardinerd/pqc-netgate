// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package protoinspect

import (
	"net/netip"
	"testing"
	"time"
)

func BenchmarkSSHBanner(b *testing.B) {
	tr := New()
	now := time.Now()
	s := Segment{FromClient: true, Server: netip.MustParseAddrPort("203.0.113.7:22"), Seq: 1, Payload: []byte("SSH-2.0-OpenSSH_10.0\r\n")}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		// A port of its own each time, within what the table holds.
		s.Client = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), uint16(1024+i%2048))
		tr.Segment(SSH, s, now)
	}
}
