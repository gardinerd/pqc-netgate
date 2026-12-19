// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package rules

import "testing"

func BenchmarkEvaluate(b *testing.B) {
	set, err := CompileFile("../../rules/200-KEY-EXCHANGE.toml", ScopeProduct)
	if err != nil {
		b.Fatal(err)
	}
	flow := Flow{SNI: "vault.example.gov", SNISuffix: "gov", RemoteAddress: "203.0.113.7", RemotePort: 443, ClientGroups: []string{"X25519"}, ClientKeyShare: []string{"X25519"}, ClientVersion: "TLS1.3", LegacyVersion: "TLS1.2"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		set.EvaluateAll(flow)
	}
}
