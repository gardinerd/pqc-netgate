// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package tlsinspect

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildClientHello assembles a ClientHello from its parts so that the tests
// can state exactly what the peer said.
type clientHelloOpts struct {
	legacyVersion uint16
	cipherSuites  []uint16
	groups        []uint16
	keyShare      []uint16
	versions      []uint16
	sni           string
	grease        bool
}

func buildClientHello(o clientHelloOpts) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, o.legacyVersion)
	body.Write(make([]byte, 32)) // random
	body.WriteByte(0)            // legacy session id

	suites := append([]uint16{}, o.cipherSuites...)
	if o.grease {
		suites = append(suites, 0x0A0A)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(2*len(suites)))
	for _, s := range suites {
		_ = binary.Write(&body, binary.BigEndian, s)
	}
	body.WriteByte(1) // compression methods length
	body.WriteByte(0) // null compression

	var ext bytes.Buffer
	if o.sni != "" {
		var entry bytes.Buffer
		entry.WriteByte(0) // host_name
		_ = binary.Write(&entry, binary.BigEndian, uint16(len(o.sni)))
		entry.WriteString(o.sni)
		var sni bytes.Buffer
		_ = binary.Write(&sni, binary.BigEndian, uint16(entry.Len()))
		sni.Write(entry.Bytes())
		writeExt(&ext, 0x0000, sni.Bytes())
	}
	if len(o.groups) > 0 {
		var g bytes.Buffer
		_ = binary.Write(&g, binary.BigEndian, uint16(2*len(o.groups)))
		for _, v := range o.groups {
			_ = binary.Write(&g, binary.BigEndian, v)
		}
		writeExt(&ext, 0x000A, g.Bytes())
	}
	if len(o.keyShare) > 0 {
		var ks bytes.Buffer
		var list bytes.Buffer
		for _, v := range o.keyShare {
			_ = binary.Write(&list, binary.BigEndian, v)
			_ = binary.Write(&list, binary.BigEndian, uint16(32))
			list.Write(make([]byte, 32))
		}
		_ = binary.Write(&ks, binary.BigEndian, uint16(list.Len()))
		ks.Write(list.Bytes())
		writeExt(&ext, 0x0033, ks.Bytes())
	}
	if len(o.versions) > 0 {
		var v bytes.Buffer
		v.WriteByte(uint8(2 * len(o.versions)))
		for _, ver := range o.versions {
			_ = binary.Write(&v, binary.BigEndian, ver)
		}
		writeExt(&ext, 0x002B, v.Bytes())
	}
	if o.grease {
		writeExt(&ext, 0x0A0A, []byte{0x00})
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	return wrapHandshake(1, body.Bytes())
}

func writeExt(buf *bytes.Buffer, typ uint16, body []byte) {
	_ = binary.Write(buf, binary.BigEndian, typ)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(body)))
	buf.Write(body)
}

func wrapHandshake(typ uint8, body []byte) []byte {
	var out bytes.Buffer
	out.WriteByte(typ)
	out.WriteByte(byte(len(body) >> 16))
	out.WriteByte(byte(len(body) >> 8))
	out.WriteByte(byte(len(body)))
	out.Write(body)
	return out.Bytes()
}

func buildServerHello(version uint16, suite uint16, group uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, version)
	body.Write(make([]byte, 32)) // random
	body.WriteByte(0)            // legacy session id echo
	_ = binary.Write(&body, binary.BigEndian, suite)
	body.WriteByte(0) // compression

	var ext bytes.Buffer
	if group != 0 {
		var ks bytes.Buffer
		_ = binary.Write(&ks, binary.BigEndian, group)
		_ = binary.Write(&ks, binary.BigEndian, uint16(32))
		ks.Write(make([]byte, 32))
		writeExt(&ext, 0x0033, ks.Bytes())
	}
	var sv bytes.Buffer
	_ = binary.Write(&sv, binary.BigEndian, version)
	writeExt(&ext, 0x002B, sv.Bytes())

	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())
	return wrapHandshake(2, body.Bytes())
}

func TestParseClientHello(t *testing.T) {
	raw := buildClientHello(clientHelloOpts{
		legacyVersion: VersionTLS12,
		cipherSuites:  []uint16{0x1301, 0x1302},
		groups:        []uint16{GroupX25519, GroupX25519MLKEM768},
		keyShare:      []uint16{GroupX25519MLKEM768},
		versions:      []uint16{VersionTLS12, VersionTLS13},
		sni:           "example.gov",
	})
	ch, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if ch.Name() != "example.gov" {
		t.Errorf("sni = %q, want example.gov", ch.SNI)
	}
	if !ch.OffersPQC() {
		t.Error("client should offer a post-quantum key exchange")
	}
	if len(ch.SupportedGroups) != 2 {
		t.Errorf("supported groups = %v, want two", ch.SupportedGroups)
	}
	if len(ch.SupportedVersions) != 2 {
		t.Errorf("supported versions = %v, want two", ch.SupportedVersions)
	}
}

func TestParseClientHelloRejectsOtherMessages(t *testing.T) {
	if _, err := ParseClientHello(buildServerHello(VersionTLS13, 0x1301, GroupX25519MLKEM768)); err == nil {
		t.Fatal("a ServerHello should not parse as a ClientHello")
	}
	if _, err := ParseClientHello(nil); err == nil {
		t.Fatal("empty input should be rejected")
	}
	if _, err := ParseClientHello([]byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01}); err == nil {
		t.Fatal("a truncated record should be rejected")
	}
}

func TestParseClientHelloInsideRecord(t *testing.T) {
	raw := buildClientHello(clientHelloOpts{legacyVersion: VersionTLS12, cipherSuites: []uint16{0x1301}})
	var record bytes.Buffer
	record.WriteByte(0x16)
	record.Write([]byte{0x03, 0x03})
	_ = binary.Write(&record, binary.BigEndian, uint16(len(raw)))
	record.Write(raw)

	ch, err := ParseClientHello(record.Bytes())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ch.CipherSuites) != 1 {
		t.Errorf("cipher suites = %v, want one", ch.CipherSuites)
	}
}

func TestGREASEIsTolerated(t *testing.T) {
	raw := buildClientHello(clientHelloOpts{
		legacyVersion: VersionTLS12,
		cipherSuites:  []uint16{0x1301},
		groups:        []uint16{0x0A0A, GroupX25519MLKEM768},
		keyShare:      []uint16{0x0A0A, GroupX25519MLKEM768},
		versions:      []uint16{0x0A0A, VersionTLS13},
		grease:        true,
	})
	ch, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !ch.HasGREASE {
		t.Error("GREASE should be recorded")
	}
	for _, g := range ch.SupportedGroups {
		if IsGREASE(g) {
			t.Error("GREASE group should be filtered out of the supported groups")
		}
	}
	if len(ch.KeyShareGroups) != 1 {
		t.Errorf("key share groups = %v, want one", ch.KeyShareGroups)
	}
}

func TestClassifyNegotiated(t *testing.T) {
	ch, err := ParseClientHello(buildClientHello(clientHelloOpts{
		legacyVersion: VersionTLS12,
		cipherSuites:  []uint16{0x1301},
		groups:        []uint16{GroupX25519MLKEM768},
		keyShare:      []uint16{GroupX25519MLKEM768},
		versions:      []uint16{VersionTLS13},
	}))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := ParseServerHello(buildServerHello(VersionTLS13, 0x1301, GroupX25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	if got := Classify(&ch, &sh); got != PosturePQCNegotiated {
		t.Errorf("posture = %v, want PQC_NEGOTIATED", got)
	}
}

func TestClassifyServerDowngrade(t *testing.T) {
	ch, err := ParseClientHello(buildClientHello(clientHelloOpts{
		legacyVersion: VersionTLS12,
		cipherSuites:  []uint16{0x1301},
		groups:        []uint16{GroupX25519MLKEM768, GroupX25519},
		keyShare:      []uint16{GroupX25519MLKEM768, GroupX25519},
		versions:      []uint16{VersionTLS13},
	}))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := ParseServerHello(buildServerHello(VersionTLS13, 0x1301, GroupX25519))
	if err != nil {
		t.Fatal(err)
	}
	if got := Classify(&ch, &sh); got != PosturePQCOfferedServerClassical {
		t.Errorf("posture = %v, want PQC_OFFERED_SERVER_CLASSICAL", got)
	}
}

func TestClassifyClassicalClient(t *testing.T) {
	ch, err := ParseClientHello(buildClientHello(clientHelloOpts{
		legacyVersion: VersionTLS12,
		cipherSuites:  []uint16{0x1301},
		groups:        []uint16{GroupX25519},
		keyShare:      []uint16{GroupX25519},
		versions:      []uint16{VersionTLS13},
	}))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := ParseServerHello(buildServerHello(VersionTLS13, 0x1301, GroupX25519))
	if err != nil {
		t.Fatal(err)
	}
	if got := Classify(&ch, &sh); got != PostureClientClassicalOnly {
		t.Errorf("posture = %v, want CLIENT_CLASSICAL_ONLY", got)
	}
}

func TestClassifyLegacyWeak(t *testing.T) {
	ch, err := ParseClientHello(buildClientHello(clientHelloOpts{
		legacyVersion: VersionTLS10,
		cipherSuites:  []uint16{0x002F},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := Classify(&ch, nil); got != PostureLegacyWeakTLS {
		t.Errorf("posture = %v, want LEGACY_WEAK_TLS", got)
	}
}

func TestGroupName(t *testing.T) {
	if GroupName(GroupX25519MLKEM768) != "X25519MLKEM768" {
		t.Error("unexpected name for the hybrid group")
	}
	if GroupName(0x1234) != "0x1234" {
		t.Error("unexpected name for an unknown group")
	}
}
