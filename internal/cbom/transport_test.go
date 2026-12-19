// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"testing"
	"time"
)

func TestTCPAndQUICAreSeparateComponents(t *testing.T) {
	c := NewCollector()
	c.Observe("TLS_AES_128_GCM_SHA256", "X25519MLKEM768", "TLSv1.3", "app", "example.com", "PQC_NEGOTIATED")
	c.ObserveTransport("quic", "TLS_AES_128_GCM_SHA256", "X25519MLKEM768", "TLSv1.3", "app", "example.com", "PQC_NEGOTIATED")

	modes, refs := map[string]bool{}, map[string]bool{}
	for _, component := range c.Build("test", time.Unix(0, 0)).Components {
		for _, p := range component.Properties {
			if p.Name == "pqc-netgate:transport" {
				modes[p.Value] = true
			}
		}
		refs[component.BOMRef] = true
	}
	if !modes["tcp"] || !modes["quic"] || len(refs) != 2 {
		t.Fatalf("modes = %v, refs = %v, want one component for each transport", modes, refs)
	}
}
