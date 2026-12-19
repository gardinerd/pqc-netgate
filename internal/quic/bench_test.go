// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package quic

import "testing"

func BenchmarkDecodeInitial(b *testing.B) {
	datagram := unhex(b, v1Client)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if chunks, _ := Decode(datagram, nil, true); len(chunks) == 0 {
			b.Fatal("nothing was decoded")
		}
	}
}
