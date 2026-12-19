// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package tlsinspect

import "testing"

func TestVersionName(t *testing.T) {
	for v, want := range map[uint16]string{0x0304: "TLS1.3", 0x0303: "TLS1.2", 0x0302: "TLS1.1", 0x0301: "TLS1.0", 0x0300: "0x0300"} {
		if got := VersionName(v); got != want {
			t.Errorf("VersionName(%#04x) = %q, want %q", v, got, want)
		}
	}
}

func TestCipherSuiteName(t *testing.T) {
	if got := CipherSuiteName(0x1301); got != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("got %q", got)
	}
	if got := CipherSuiteName(0xfafa); got == "" {
		t.Error("an unknown suite has no name at all")
	}
}
