// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package cbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

func TestCollectorObserve(t *testing.T) {
	c := NewCollector()
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")

	assets := c.Assets()
	if len(assets) != 1 {
		t.Fatalf("collector holds %d assets, want 1", len(assets))
	}
	a := assets[0]
	if a.Algorithm != "X25519MLKEM768" || a.Group != "X25519MLKEM768" {
		t.Fatalf("asset = %+v, want the X25519MLKEM768 handshake", a)
	}
	if a.TLSVersion != "TLSv1.3" {
		t.Fatalf("TLS version = %q, want TLSv1.3", a.TLSVersion)
	}
	if a.Local != "192.0.2.10" || a.Remote != "198.51.100.5" {
		t.Fatalf("asset endpoints = %+v, want 192.0.2.10/198.51.100.5", a)
	}
	if a.Posture != "kem" {
		t.Fatalf("posture = %q, want kem", a.Posture)
	}
	if a.Flows != 1 {
		t.Fatalf("flows = %d, want 1", a.Flows)
	}
}

func TestCollectorObserveSameKeyTwice(t *testing.T) {
	c := NewCollector()
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")

	assets := c.Assets()
	if len(assets) != 1 {
		t.Fatalf("collector holds %d assets, want 1", len(assets))
	}
	if assets[0].Flows != 2 {
		t.Fatalf("flows = %d, want 2", assets[0].Flows)
	}
}

func TestCollectorObserveDistinctKeys(t *testing.T) {
	c := NewCollector()
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")
	c.Observe("X25519", "X25519", "TLSv1.3", "192.0.2.11", "198.51.100.6", "ecc")

	assets := c.Assets()
	if len(assets) != 2 {
		t.Fatalf("collector holds %d assets, want 2", len(assets))
	}
}

func TestAssetsOrdering(t *testing.T) {
	c := NewCollector()
	// The observations are made in an order that does not match the sort
	// order, so the returned slice has to be sorted for the caller.
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.20", "198.51.100.5", "kem")
	c.Observe("X25519", "X25519", "TLSv1.3", "192.0.2.10", "198.51.100.5", "ecc")
	c.Observe("AES", "AES", "TLSv1.3", "192.0.2.10", "198.51.100.5", "ecc")

	assets := c.Assets()
	if len(assets) != 3 {
		t.Fatalf("collector holds %d assets, want 3", len(assets))
	}
	want := []struct{ local, algorithm string }{
		{"192.0.2.10", "AES"},
		{"192.0.2.10", "X25519"},
		{"192.0.2.20", "X25519MLKEM768"},
	}
	for i, w := range want {
		if assets[i].Local != w.local || assets[i].Algorithm != w.algorithm {
			t.Fatalf("asset %d = %s/%s, want %s/%s", i, assets[i].Local, assets[i].Algorithm, w.local, w.algorithm)
		}
	}
}

func TestBuildProducesACycloneDXDocument(t *testing.T) {
	c := NewCollector()
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")

	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	doc := c.Build("1.2.3", now)

	if doc.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", doc.BOMFormat)
	}
	if doc.SpecVersion != "1.6" {
		t.Fatalf("specVersion = %q, want 1.6", doc.SpecVersion)
	}
	if doc.Version != 1 {
		t.Fatalf("version = %d, want 1", doc.Version)
	}
	if !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") {
		t.Fatalf("serial number = %q, want a urn:uuid identifier", doc.SerialNumber)
	}
	if doc.Metadata.Timestamp != "2026-03-04T05:06:07Z" {
		t.Fatalf("timestamp = %q, want 2026-03-04T05:06:07Z", doc.Metadata.Timestamp)
	}
	if len(doc.Metadata.Tools) != 1 {
		t.Fatalf("metadata lists %d tools, want 1", len(doc.Metadata.Tools))
	}
	tool := doc.Metadata.Tools[0]
	if tool.Name != "pqc-netgate" || tool.Vendor != "pqc-netgate" || tool.Version != "1.2.3" {
		t.Fatalf("tool = %+v, want the pqc-netgate producer at version 1.2.3", tool)
	}
	mc := doc.Metadata.Component
	if mc.Type != "application" || mc.Name != "pqc-netgate" || mc.BOMRef != "pqc-netgate" {
		t.Fatalf("metadata component = %+v, want the pqc-netgate application", mc)
	}

	if len(doc.Components) != 1 {
		t.Fatalf("document holds %d components, want 1", len(doc.Components))
	}
	comp := doc.Components[0]
	if comp.Type != "cryptographic-asset" {
		t.Fatalf("component type = %q, want cryptographic-asset", comp.Type)
	}
	if comp.Name != "X25519MLKEM768" || comp.Version != "" {
		t.Fatalf("component = %+v, want the X25519MLKEM768 algorithm", comp)
	}
	if comp.BOMRef != "crypto/192.0.2.10-X25519MLKEM768-X25519MLKEM768" {
		t.Fatalf("bom-ref = %q", comp.BOMRef)
	}

	cp := comp.CryptoProperties
	if cp == nil {
		t.Fatal("component has no crypto properties")
	}
	if cp.AssetType != "algorithm" {
		t.Fatalf("asset type = %q, want algorithm", cp.AssetType)
	}
	if cp.AlgorithmProperties == nil {
		t.Fatal("component has no algorithm properties")
	}
	ap := cp.AlgorithmProperties
	if ap.Primitive != "combiner" {
		t.Fatalf("primitive = %q, want combiner", ap.Primitive)
	}
	if ap.ParameterSetIdentifier != "X25519MLKEM768" {
		t.Fatalf("parameter set = %q, want X25519MLKEM768", ap.ParameterSetIdentifier)
	}
	if strings.Join(ap.CryptoFunctions, ",") != "keygen,encapsulate,decapsulate,keyderive" {
		t.Fatalf("crypto functions = %v", ap.CryptoFunctions)
	}
	if cp.ProtocolProperties == nil {
		t.Fatal("component has no protocol properties")
	}
	pp := cp.ProtocolProperties
	if pp.Type != "tls" || pp.Version != "TLSv1.3" {
		t.Fatalf("protocol = %+v, want tls/TLSv1.3", pp)
	}
	if len(pp.CipherSuites) != 1 || pp.CipherSuites[0].Name != "X25519MLKEM768" {
		t.Fatalf("cipher suites = %+v", pp.CipherSuites)
	}
}

func TestBuildWithNoAssets(t *testing.T) {
	c := NewCollector()
	doc := c.Build("1.2.3", time.Now())
	if len(doc.Components) != 0 {
		t.Fatalf("document holds %d components, want none", len(doc.Components))
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Fatalf("document header = %q/%q", doc.BOMFormat, doc.SpecVersion)
	}
}

func TestWriteProducesIndentedJSON(t *testing.T) {
	c := NewCollector()
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")
	doc := c.Build("1.2.3", time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))

	var buf bytes.Buffer
	if err := Write(&buf, doc); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if !strings.Contains(buf.String(), "\n  \"bomFormat\"") {
		t.Fatalf("output is not indented: %s", buf.String())
	}

	var back Document
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if back.BOMFormat != doc.BOMFormat || back.SpecVersion != doc.SpecVersion {
		t.Fatalf("round trip lost the header: %+v", back)
	}
	if back.SerialNumber != doc.SerialNumber {
		t.Fatalf("round trip serial = %q, want %q", back.SerialNumber, doc.SerialNumber)
	}
	if len(back.Components) != len(doc.Components) {
		t.Fatalf("round trip holds %d components, want %d", len(back.Components), len(doc.Components))
	}
	if back.Components[0].CryptoProperties == nil {
		t.Fatal("round trip lost the crypto properties")
	}
	if back.Components[0].CryptoProperties.AlgorithmProperties.Primitive != "combiner" {
		t.Fatalf("round trip primitive = %q, want combiner", back.Components[0].CryptoProperties.AlgorithmProperties.Primitive)
	}
	if len(back.Metadata.Tools) != 1 {
		t.Fatalf("round trip lists %d tools, want 1", len(back.Metadata.Tools))
	}
}

func TestPrimitiveOf(t *testing.T) {
	cases := map[string]string{
		"X25519MLKEM768":                "combiner",
		"SecP256r1MLKEM768":             "combiner",
		"X25519Kyber768Draft00":         "combiner",
		"mlkem768x25519-sha256":         "combiner",
		"mlkem768nistp256-sha256":       "combiner",
		"mlkem1024nistp384-sha384":      "combiner",
		"sntrup761x25519-sha512":        "combiner",
		"ML-KEM-512":                    "kem",
		"ML-KEM-768":                    "kem",
		"ML-KEM-1024":                   "kem",
		"X25519":                        "key-agree",
		"X448":                          "key-agree",
		"SecP256r1":                     "key-agree",
		"SecP384r1":                     "key-agree",
		"SecP521r1":                     "key-agree",
		"curve25519-sha256":             "key-agree",
		"ecdh-sha2-nistp256":            "key-agree",
		"diffie-hellman-group14-sha256": "key-agree",
		"ffdhe2048":                     "key-agree",
		"0x0000":                        "unknown",
		"":                              "unknown",
		"TLS_AES_128_GCM_SHA256":        "unknown",
	}
	for group, want := range cases {
		if got := primitiveOf(group); got != want {
			t.Errorf("primitiveOf(%q) = %q, want %q", group, got, want)
		}
	}
}

func TestPostureOf(t *testing.T) {
	cases := []struct {
		name  string
		group uint16
		want  string
	}{
		{"hybrid post-quantum group", tlsinspect.GroupX25519MLKEM768, "kem"},
		{"pure post-quantum group", tlsinspect.GroupMLKEM768, "kem"},
		{"classical group", tlsinspect.GroupX25519, "ecc"},
		{"unknown group", uint16(0xFFFF), "ecc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PostureOf(tc.group); got != tc.want {
				t.Fatalf("PostureOf(%d) = %q, want %q", tc.group, got, tc.want)
			}
		})
	}
}

func TestSerialNumberIsDeterministic(t *testing.T) {
	c := NewCollector()
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

	first := c.Build("1.2.3", now)
	second := c.Build("1.2.3", now)
	if first.SerialNumber != second.SerialNumber {
		t.Fatalf("serial numbers differ: %q and %q", first.SerialNumber, second.SerialNumber)
	}

	// A different inventory must produce a different identifier.
	other := NewCollector()
	other.Observe("X25519", "X25519", "TLSv1.3", "192.0.2.11", "198.51.100.6", "ecc")
	if other.Build("1.2.3", now).SerialNumber == first.SerialNumber {
		t.Fatal("different inventories produced the same serial number")
	}

	// So must a different point in time.
	if c.Build("1.2.3", now.Add(time.Minute)).SerialNumber == first.SerialNumber {
		t.Fatal("different timestamps produced the same serial number")
	}
}

func TestSerialNumberShape(t *testing.T) {
	c := NewCollector()
	c.Observe("X25519MLKEM768", "X25519MLKEM768", "TLSv1.3", "192.0.2.10", "198.51.100.5", "kem")
	doc := c.Build("1.2.3", time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))

	id := strings.TrimPrefix(doc.SerialNumber, "urn:uuid:")
	if len(id) != 36 {
		t.Fatalf("serial number %q has %d characters, want 36", id, len(id))
	}
	for i, r := range id {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				t.Fatalf("serial number %q is not dash separated at %d", id, i)
			}
		default:
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Fatalf("serial number %q contains %q", id, r)
			}
		}
	}
}
