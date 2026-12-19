// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package tlsinspect

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// helloParts describes a ClientHello body field by field, so that a test can
// state exactly which bytes the peer sent, including malformed ones.
type helloParts struct {
	version     uint16
	sessionID   []byte
	suites      []uint16
	compression []byte
	// exts is the raw extension block.
	exts []byte
	// extLen overrides the advertised length of the extension block.
	extLen *uint16
	// omitExtLen leaves the extension length out of the message.
	omitExtLen bool
}

// clientHelloBody assembles a ClientHello body without its handshake header.
func clientHelloBody(p helloParts) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, p.version)
	b.Write(make([]byte, 32)) // random
	b.WriteByte(byte(len(p.sessionID)))
	b.Write(p.sessionID)

	_ = binary.Write(&b, binary.BigEndian, uint16(2*len(p.suites)))
	for _, s := range p.suites {
		_ = binary.Write(&b, binary.BigEndian, s)
	}

	b.WriteByte(byte(len(p.compression)))
	b.Write(p.compression)

	if !p.omitExtLen {
		length := uint16(len(p.exts))
		if p.extLen != nil {
			length = *p.extLen
		}
		_ = binary.Write(&b, binary.BigEndian, length)
		b.Write(p.exts)
	}
	return b.Bytes()
}

// serverParts describes a ServerHello body field by field.
type serverParts struct {
	version     uint16
	sessionID   []byte
	suite       uint16
	compression uint8
	exts        []byte
	extLen      *uint16
	omitExtLen  bool
	omitSuite   bool
	omitComp    bool
}

// serverHelloBody assembles a ServerHello body without its handshake header.
func serverHelloBody(p serverParts) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, p.version)
	b.Write(make([]byte, 32)) // random
	b.WriteByte(byte(len(p.sessionID)))
	b.Write(p.sessionID)

	if !p.omitSuite {
		_ = binary.Write(&b, binary.BigEndian, p.suite)
	}
	if !p.omitComp {
		b.WriteByte(p.compression)
	}
	if !p.omitExtLen {
		length := uint16(len(p.exts))
		if p.extLen != nil {
			length = *p.extLen
		}
		_ = binary.Write(&b, binary.BigEndian, length)
		b.Write(p.exts)
	}
	return b.Bytes()
}

// wrapMessage puts a handshake header in front of a body.
func wrapMessage(typ uint8, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = typ
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

// extension builds one extension as it appears on the wire.
func extension(typ uint16, body []byte) []byte {
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], typ)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(body)))
	copy(out[4:], body)
	return out
}

// uint16Vector builds a length prefixed vector of two byte items.
func uint16Vector(values []uint16) []byte {
	out := make([]byte, 2+2*len(values))
	binary.BigEndian.PutUint16(out[0:2], uint16(2*len(values)))
	for i, v := range values {
		binary.BigEndian.PutUint16(out[2+2*i:], v)
	}
	return out
}

// uint16Vector8 builds a vector of two byte items with a one byte length.
func uint16Vector8(values []uint16) []byte {
	out := make([]byte, 1+2*len(values))
	out[0] = byte(2 * len(values))
	for i, v := range values {
		binary.BigEndian.PutUint16(out[1+2*i:], v)
	}
	return out
}

// nameList builds a length prefixed list of protocol names.
func nameList(names []string) []byte {
	var inner bytes.Buffer
	for _, n := range names {
		inner.WriteByte(byte(len(n)))
		inner.WriteString(n)
	}
	out := make([]byte, 2+inner.Len())
	binary.BigEndian.PutUint16(out[0:2], uint16(inner.Len()))
	copy(out[2:], inner.Bytes())
	return out
}

// keyShareExtension builds a key share extension for the given groups.
func keyShareExtension(groups []uint16) []byte {
	var list bytes.Buffer
	for _, g := range groups {
		_ = binary.Write(&list, binary.BigEndian, g)
		_ = binary.Write(&list, binary.BigEndian, uint16(32))
		list.Write(make([]byte, 32))
	}
	out := make([]byte, 2+list.Len())
	binary.BigEndian.PutUint16(out[0:2], uint16(list.Len()))
	copy(out[2:], list.Bytes())
	return out
}

func TestPostureNames(t *testing.T) {
	cases := map[Posture]string{
		PostureUnknown:                   "UNKNOWN",
		PosturePQCNegotiated:             "PQC_NEGOTIATED",
		PosturePQCOfferedServerClassical: "PQC_OFFERED_SERVER_CLASSICAL",
		PosturePQCOffered:                "PQC_OFFERED",
		PostureClientClassicalOnly:       "CLIENT_CLASSICAL_ONLY",
		PostureLegacyWeakTLS:             "LEGACY_WEAK_TLS",
		Posture(99):                      "UNKNOWN",
	}
	for posture, want := range cases {
		if got := posture.String(); got != want {
			t.Errorf("posture %d name = %q, want %q", posture, got, want)
		}
	}
}

func TestServerHelloProtocolAndReset(t *testing.T) {
	sh := ServerHello{ALPN: []byte("h2")}
	if got := sh.Protocol(); got != "h2" {
		t.Errorf("protocol = %q, want h2", got)
	}
	sh.Reset()
	if got := sh.Protocol(); got != "" {
		t.Errorf("protocol after a reset = %q, want it empty", got)
	}
	if sh.LegacyVersion != 0 || sh.SupportedVersion != 0 || sh.CipherSuite != 0 || sh.KeyShareGroup != 0 {
		t.Error("a reset should clear every field of the server hello")
	}
}

func TestClientHelloNameAndReset(t *testing.T) {
	ch := ClientHello{SNI: []byte("example.gov"), HasGREASE: true}
	if got := ch.Name(); got != "example.gov" {
		t.Errorf("name = %q, want example.gov", got)
	}
	ch.Reset()
	if got := ch.Name(); got != "" {
		t.Errorf("name after a reset = %q, want it empty", got)
	}
	if ch.HasGREASE {
		t.Error("a reset should clear the GREASE flag")
	}
}

func TestOffersPQCFromEitherList(t *testing.T) {
	cases := []struct {
		name string
		ch   ClientHello
		want bool
	}{
		{"key share offers a hybrid group", ClientHello{KeyShareGroups: []uint16{GroupX25519MLKEM768}}, true},
		{"supported groups offer a hybrid group", ClientHello{SupportedGroups: []uint16{GroupSecp256r1MLKEM768}}, true},
		{"a pure post-quantum group counts", ClientHello{KeyShareGroups: []uint16{GroupMLKEM768}}, true},
		{"only classical groups", ClientHello{KeyShareGroups: []uint16{GroupX25519}, SupportedGroups: []uint16{GroupSecp384r1}}, false},
		{"nothing at all", ClientHello{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ch.OffersPQC(); got != tc.want {
				t.Errorf("offers post-quantum = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGroupNames(t *testing.T) {
	cases := map[uint16]string{
		GroupX25519:              "X25519",
		GroupSecp256r1:           "SecP256r1",
		GroupSecp384r1:           "SecP384r1",
		GroupSecp521r1:           "SecP521r1",
		GroupX448:                "X448",
		GroupX25519MLKEM768:      "X25519MLKEM768",
		GroupSecp256r1MLKEM768:   "SecP256r1MLKEM768",
		GroupX25519Kyber768Draft: "X25519Kyber768Draft00",
		GroupMLKEM512:            "ML-KEM-512",
		GroupMLKEM768:            "ML-KEM-768",
		GroupMLKEM1024:           "ML-KEM-1024",
		0x1234:                   "0x1234",
	}
	for group, want := range cases {
		if got := GroupName(group); got != want {
			t.Errorf("name of group %04x = %q, want %q", group, got, want)
		}
	}
}

func TestIsPQCGroup(t *testing.T) {
	pqc := []uint16{GroupX25519MLKEM768, GroupSecp256r1MLKEM768, GroupX25519Kyber768Draft, GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024}
	for _, g := range pqc {
		if !IsPQCGroup(g) {
			t.Errorf("group %04x should be post-quantum", g)
		}
	}
	classical := []uint16{GroupX25519, GroupSecp256r1, GroupSecp384r1, GroupSecp521r1, GroupX448, 0x1234}
	for _, g := range classical {
		if IsPQCGroup(g) {
			t.Errorf("group %04x should be classical", g)
		}
	}
}

func TestIsWeakCipher(t *testing.T) {
	weak := []uint16{
		0x0000, // TLS_NULL_WITH_NULL_NULL
		0x0003, // TLS_RSA_EXPORT_WITH_RC4_40_MD5
		0x0004, // TLS_RSA_WITH_RC4_128_MD5
		0x0005, // TLS_RSA_WITH_RC4_128_SHA
		0x0009, // TLS_RSA_WITH_DES_CBC_SHA
		0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
		0x0016, // TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
		0xC007, // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
		0xC008, // TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
		0xC011, // TLS_ECDHE_RSA_WITH_RC4_128_SHA
		0xC012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
	}
	for _, c := range weak {
		if !IsWeakCipher(c) {
			t.Errorf("cipher %04x should be treated as weak", c)
		}
	}
	strong := []uint16{0x1301, 0x1302, 0xC02F, 0x009C}
	for _, c := range strong {
		if IsWeakCipher(c) {
			t.Errorf("cipher %04x should not be treated as weak", c)
		}
	}
}

func TestParseClientHelloWithoutExtensions(t *testing.T) {
	body := clientHelloBody(helloParts{
		version:     VersionTLS12,
		suites:      []uint16{0x1301},
		compression: []byte{0},
		omitExtLen:  true,
	})
	ch, err := ParseClientHello(wrapMessage(1, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ch.CipherSuites) != 1 || ch.CipherSuites[0] != 0x1301 {
		t.Errorf("cipher suites = %v, want one TLS 1.3 suite", ch.CipherSuites)
	}
}

func TestParseClientHelloRejectsMalformedMessages(t *testing.T) {
	tooLong := uint16(0xFFFF)
	cases := []struct {
		name string
		body []byte
	}{
		{
			name: "the body is too short",
			body: make([]byte, 34),
		},
		{
			name: "the session id runs past the end",
			body: func() []byte {
				b := clientHelloBody(helloParts{version: VersionTLS12, suites: []uint16{0x1301}, compression: []byte{0}})
				// Claim a long session id that the message does not carry.
				b[34] = 0x20
				return b
			}(),
		},
		{
			name: "the cipher suite vector runs past the end",
			body: func() []byte {
				b := clientHelloBody(helloParts{version: VersionTLS12, suites: []uint16{0x1301}, compression: []byte{0}})
				binary.BigEndian.PutUint16(b[35:37], 0x0100)
				return b
			}(),
		},
		{
			name: "the compression vector is missing",
			body: func() []byte {
				var b bytes.Buffer
				_ = binary.Write(&b, binary.BigEndian, VersionTLS12)
				b.Write(make([]byte, 32))
				b.WriteByte(0) // empty session id
				_ = binary.Write(&b, binary.BigEndian, uint16(2))
				_ = binary.Write(&b, binary.BigEndian, uint16(0x1301))
				return b.Bytes()
			}(),
		},
		{
			name: "the compression vector runs past the end",
			body: func() []byte {
				b := clientHelloBody(helloParts{version: VersionTLS12, suites: []uint16{0x1301}, compression: []byte{0}})
				b[39] = 0x10
				return b
			}(),
		},
		{
			name: "the extension length is missing",
			body: func() []byte {
				b := clientHelloBody(helloParts{
					version:     VersionTLS12,
					suites:      []uint16{0x1301},
					compression: []byte{0},
					omitExtLen:  true,
				})
				// One stray byte is not enough to hold the extension length.
				return append(b, 0x00)
			}(),
		},
		{
			name: "the extension block is longer than the message",
			body: clientHelloBody(helloParts{
				version:     VersionTLS12,
				suites:      []uint16{0x1301},
				compression: []byte{0},
				exts:        extension(0x000A, uint16Vector([]uint16{GroupX25519})),
				extLen:      &tooLong,
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseClientHello(wrapMessage(1, tc.body)); err == nil {
				t.Fatal("a malformed client hello should be rejected")
			}
		})
	}
}

func TestParseServerHelloRejectsMalformedMessages(t *testing.T) {
	tooLong := uint16(0xFFFF)
	cases := []struct {
		name string
		body []byte
	}{
		{
			name: "the body is too short",
			body: make([]byte, 37),
		},
		{
			name: "the session id runs past the end",
			body: func() []byte {
				b := serverHelloBody(serverParts{version: VersionTLS13, suite: 0x1301})
				b[34] = 0x20
				return b
			}(),
		},
		{
			name: "the cipher suite is missing",
			body: func() []byte {
				var b bytes.Buffer
				_ = binary.Write(&b, binary.BigEndian, VersionTLS12)
				b.Write(make([]byte, 32))
				b.WriteByte(34) // a long session id
				b.Write(make([]byte, 34))
				return b.Bytes()
			}(),
		},
		{
			name: "the compression method is missing",
			body: func() []byte {
				var b bytes.Buffer
				_ = binary.Write(&b, binary.BigEndian, VersionTLS12)
				b.Write(make([]byte, 32))
				b.WriteByte(1)    // a one byte session id
				b.WriteByte(0x2a) // the session id itself
				_ = binary.Write(&b, binary.BigEndian, uint16(0x1301))
				return b.Bytes()
			}(),
		},
		{
			name: "the extension length is cut short",
			body: func() []byte {
				b := serverHelloBody(serverParts{version: VersionTLS13, suite: 0x1301})
				return b[:len(b)-1]
			}(),
		},
		{
			name: "the extension block is longer than the message",
			body: serverHelloBody(serverParts{
				version: VersionTLS13,
				suite:   0x1301,
				exts:    extension(0x002B, []byte{0x03, 0x04}),
				extLen:  &tooLong,
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseServerHello(wrapMessage(2, tc.body)); err == nil {
				t.Fatal("a malformed server hello should be rejected")
			}
		})
	}
}

func TestHandshakeBodyRejectsNonHandshakes(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
	}{
		{"nothing at all", nil},
		{"a record header that is cut short", []byte{0x16, 0x03, 0x01}},
		{"a record that claims more than it carries", []byte{0x16, 0x03, 0x01, 0x00, 0x10, 0x01}},
		{"a header that is too short", []byte{0x01, 0x00, 0x00}},
		{"a message of another type", []byte{0x02, 0x00, 0x00, 0x00}},
		{"a message that is shorter than its length", []byte{0x01, 0x00, 0x00, 0x10, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := handshakeBody(tc.in, 1); err == nil {
				t.Fatal("the bytes should not be accepted as a handshake")
			}
		})
	}
}

func TestParseExtensionsRejectsMalformedBodies(t *testing.T) {
	cases := []struct {
		name string
		exts []byte
	}{
		{"an extension header that is cut short", []byte{0x00, 0x00, 0x00}},
		{"an extension body that is cut short", extension(0x000A, uint16Vector([]uint16{GroupX25519}))[:5]},
		{"a server name that is cut short", extension(0x0000, []byte{0x00})},
		{"a server name list that runs past the end", extension(0x0000, []byte{0x00, 0x20, 0x00, 0x01, 'a'})},
		{"a server name entry that is cut short", extension(0x0000, []byte{0x00, 0x03, 0x00})},
		{"a server name that claims more than it carries", extension(0x0000, []byte{0x00, 0x05, 0x00, 0x00, 0x10, 'a'})},
		{"a supported groups list that runs past the end", extension(0x000A, []byte{0x00, 0x10, 0x00, 0x1d})},
		{"a key share list that runs past the end", extension(0x0033, []byte{0x00, 0x10, 0x00, 0x1d})},
		{"a key share entry that is cut short", extension(0x0033, []byte{0x00, 0x02, 0x00, 0x1d})},
		{"a key share key that claims more than it carries", extension(0x0033, []byte{0x00, 0x06, 0x00, 0x1d, 0x00, 0x40})},
		{"a supported versions list that runs past the end", extension(0x002B, []byte{0x08, 0x03, 0x04})},
		{"a protocol list that runs past the end", extension(0x0010, []byte{0x00, 0x08, 0x02, 'h', '2'})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := clientHelloBody(helloParts{
				version:     VersionTLS12,
				suites:      []uint16{0x1301},
				compression: []byte{0},
				exts:        tc.exts,
			})
			if _, err := ParseClientHello(wrapMessage(1, body)); err == nil {
				t.Fatal("a malformed extension should be rejected")
			}
		})
	}
}

func TestUnknownExtensionIsIgnored(t *testing.T) {
	body := clientHelloBody(helloParts{
		version:     VersionTLS12,
		suites:      []uint16{0x1301},
		compression: []byte{0},
		exts: append(
			extension(0x1234, []byte{0x01, 0x02, 0x03}),
			extension(0x000A, uint16Vector([]uint16{GroupX25519}))...,
		),
	})
	ch, err := ParseClientHello(wrapMessage(1, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ch.SupportedGroups) != 1 {
		t.Errorf("supported groups = %v, want the unknown extension to be skipped", ch.SupportedGroups)
	}
}

func TestParseServerExtensionsRejectsMalformedBodies(t *testing.T) {
	cases := []struct {
		name string
		exts []byte
	}{
		{"an extension header that is cut short", []byte{0x00, 0x33, 0x00}},
		{"an extension body that is cut short", extension(0x002B, []byte{0x03, 0x04})[:5]},
		{"a key share that is too short", extension(0x0033, []byte{0x00, 0x1d})},
		{"a supported version that is too short", extension(0x002B, []byte{0x03})},
		{"a protocol list that runs past the end", extension(0x0010, []byte{0x00, 0x08, 0x02, 'h', '2'})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := serverHelloBody(serverParts{
				version: VersionTLS13,
				suite:   0x1301,
				exts:    tc.exts,
			})
			if _, err := ParseServerHello(wrapMessage(2, body)); err == nil {
				t.Fatal("a malformed extension should be rejected")
			}
		})
	}
}

func TestServerHelloExtensions(t *testing.T) {
	body := serverHelloBody(serverParts{
		version: VersionTLS13,
		suite:   0x1301,
		exts: append(
			append(
				extension(0x0033, []byte{0x11, 0xec, 0x00, 0x20}),
				extension(0x0010, nameList([]string{"h2", "http/1.1"}))...,
			),
			extension(0x1234, []byte{0x00})...,
		),
	})
	sh, err := ParseServerHello(wrapMessage(2, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sh.KeyShareGroup != GroupX25519MLKEM768 {
		t.Errorf("key share group = %04x, want %04x", sh.KeyShareGroup, GroupX25519MLKEM768)
	}
	if got := sh.Protocol(); got != "h2" {
		t.Errorf("protocol = %q, want h2", got)
	}
	if sh.SupportedVersion != VersionTLS13 {
		t.Errorf("supported version = %04x, want %04x", sh.SupportedVersion, VersionTLS13)
	}
}

func TestServerHelloIgnoresGREASEExtension(t *testing.T) {
	body := serverHelloBody(serverParts{
		version: VersionTLS13,
		suite:   0x1301,
		exts: append(
			extension(0x0a0a, []byte{0x00}),
			extension(0x002B, []byte{0x03, 0x04})...,
		),
	})
	sh, err := ParseServerHello(wrapMessage(2, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sh.SupportedVersion != VersionTLS13 {
		t.Errorf("supported version = %04x, want %04x", sh.SupportedVersion, VersionTLS13)
	}
}

func TestServerHelloIgnoresGREASEKeyShare(t *testing.T) {
	body := serverHelloBody(serverParts{
		version: VersionTLS13,
		suite:   0x1301,
		exts:    extension(0x0033, []byte{0x0a, 0x0a, 0x00, 0x20}),
	})
	sh, err := ParseServerHello(wrapMessage(2, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sh.KeyShareGroup != 0 {
		t.Errorf("key share group = %04x, want it to be left unset", sh.KeyShareGroup)
	}
}

func TestParseServerNameVariants(t *testing.T) {
	cases := []struct {
		name string
		body []byte
		want string
	}{
		{
			name: "a host name entry",
			body: []byte{0x00, 0x05, 0x00, 0x00, 0x02, 'a', 'b'},
			want: "ab",
		},
		{
			name: "an unknown entry type is skipped",
			body: []byte{0x00, 0x08, 0x01, 0x00, 0x01, 'x', 0x00, 0x00, 0x01, 'y'},
			want: "y",
		},
		{
			name: "a list with no host name",
			body: []byte{0x00, 0x04, 0x01, 0x00, 0x01, 'x'},
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseServerName(tc.body)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("server name = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseServerNameRejectsMalformedLists(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"a name list that is cut short", []byte{0x00, 0x01, 0x00}},
		{"a name that claims more than it carries", []byte{0x00, 0x06, 0x00, 0x00, 0x05, 'a', 'b', 'c'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServerName(tc.body); err == nil {
				t.Fatal("a malformed name list should be rejected")
			}
		})
	}
}

func TestParseKeyShareRejectsMalformedLists(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"a key share list that is cut short", []byte{0x00}},
		{"a key that claims more than it carries", []byte{0x00, 0x08, 0x00, 0x1d, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var groups []uint16
			if err := parseKeyShare(&groups, tc.body); err == nil {
				t.Fatal("a malformed key share should be rejected")
			}
		})
	}
}

func TestParseALPNRejectsMalformedLists(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"a protocol list that is cut short", []byte{0x00}},
		{"a name that claims more than it carries", []byte{0x00, 0x03, 0x05, 'a', 'b'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseALPN(tc.body); err == nil {
				t.Fatal("a malformed protocol list should be rejected")
			}
		})
	}
}

func TestParseKeyShareVariants(t *testing.T) {
	var groups []uint16
	body := []byte{0x00, 0x0a, 0x00, 0x1d, 0x00, 0x02, 'a', 'b', 0x11, 0xec, 0x00, 0x00}
	if err := parseKeyShare(&groups, body); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(groups) != 2 || groups[0] != GroupX25519 || groups[1] != GroupX25519MLKEM768 {
		t.Errorf("key share groups = %v, want the two groups that were offered", groups)
	}

	// A reserved identifier is not recorded as a group.
	groups = nil
	if err := parseKeyShare(&groups, []byte{0x00, 0x06, 0x0a, 0x0a, 0x00, 0x02, 'a', 'b'}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(groups) != 0 {
		t.Errorf("key share groups = %v, want the reserved identifier to be dropped", groups)
	}
}

func TestParseALPN(t *testing.T) {
	protocols, err := parseALPN(nameList([]string{"h2", "http/1.1"}))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(protocols) != 2 || string(protocols[0]) != "h2" || string(protocols[1]) != "http/1.1" {
		t.Errorf("protocols = %q, want the two names that were offered", protocols)
	}
}

func TestClientHelloReadsALPN(t *testing.T) {
	body := clientHelloBody(helloParts{
		version:     VersionTLS12,
		suites:      []uint16{0x1301},
		compression: []byte{0},
		exts:        extension(0x0010, nameList([]string{"h2", "http/1.1"})),
	})
	ch, err := ParseClientHello(wrapMessage(1, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ch.ALPN) != 2 || string(ch.ALPN[0]) != "h2" {
		t.Errorf("protocols = %q, want the two names that were offered", ch.ALPN)
	}
}

func TestVectorHelpers(t *testing.T) {
	var values []uint16
	n, err := appendUint16Vector(&values, uint16Vector([]uint16{1, 2, 3}), 0)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if n != 8 || len(values) != 3 {
		t.Errorf("consumed %d bytes and kept %v, want 8 bytes and three values", n, values)
	}

	values = nil
	if _, err := appendUint16Vector(&values, []byte{0x00}, 0); err == nil {
		t.Error("a truncated vector should be rejected")
	}
	if _, err := appendUint16Vector(&values, []byte{0x00, 0x08, 0x00}, 0); err == nil {
		t.Error("a vector longer than the message should be rejected")
	}
	if _, err := appendUint16Vector(&values, []byte{0x00}, 1); err == nil {
		t.Error("a vector with a prefix should still need two bytes")
	}

	values = nil
	n, err = appendUint16Vector8(&values, uint16Vector8([]uint16{1, 2}))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if n != 5 || len(values) != 2 {
		t.Errorf("consumed %d bytes and kept %v, want 5 bytes and two values", n, values)
	}
	if _, err := appendUint16Vector8(&values, nil); err == nil {
		t.Error("an empty list should be rejected")
	}
	if _, err := appendUint16Vector8(&values, []byte{0x08, 0x00}); err == nil {
		t.Error("a list longer than the message should be rejected")
	}
}

func TestByteReaders(t *testing.T) {
	got, n, err := readUint8Vector([]byte{0x02, 'a', 'b'})
	if err != nil || n != 3 || string(got) != "ab" {
		t.Errorf("read = %q, %d, %v, want ab, 3, no error", got, n, err)
	}
	if _, _, err := readUint8Vector(nil); err == nil {
		t.Error("an empty vector should be rejected")
	}
	if _, _, err := readUint8Vector([]byte{0x08, 'a'}); err == nil {
		t.Error("a vector longer than the message should be rejected")
	}

	value, n, err := readUint16([]byte{0x13, 0x01})
	if err != nil || n != 2 || value != 0x1301 {
		t.Errorf("read = %04x, %d, %v, want 1301, 2, no error", value, n, err)
	}
	if _, _, err := readUint16([]byte{0x13}); err == nil {
		t.Error("a single byte should be rejected")
	}

	b, n, err := readUint8([]byte{0x00})
	if err != nil || n != 1 || b != 0 {
		t.Errorf("read = %d, %d, %v, want 0, 1, no error", b, n, err)
	}
	if _, _, err := readUint8(nil); err == nil {
		t.Error("an empty message should be rejected")
	}
}

// clientFor builds a parsed client hello for the classification cases.
func clientFor(t *testing.T, version uint16, suites []uint16, groups []uint16, versions []uint16) *ClientHello {
	t.Helper()
	exts := append(extension(0x000A, uint16Vector(groups)), extension(0x0033, keyShareExtension(groups))...)
	if len(versions) > 0 {
		exts = append(exts, extension(0x002B, uint16Vector8(versions))...)
	}
	body := clientHelloBody(helloParts{
		version:     version,
		suites:      suites,
		compression: []byte{0},
		exts:        exts,
	})
	ch, err := ParseClientHello(wrapMessage(1, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return &ch
}

// serverFor builds a parsed server hello for the classification cases.
func serverFor(t *testing.T, version uint16, suite uint16, group uint16) *ServerHello {
	t.Helper()
	var exts []byte
	if group != 0 {
		exts = append(exts, extension(0x0033, []byte{byte(group >> 8), byte(group), 0x00, 0x20})...)
	}
	exts = append(exts, extension(0x002B, []byte{byte(version >> 8), byte(version)})...)
	sh, err := ParseServerHello(wrapMessage(2, serverHelloBody(serverParts{
		version: VersionTLS12,
		suite:   suite,
		exts:    exts,
	})))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return &sh
}

func TestClassifyEveryPosture(t *testing.T) {
	hybrid := []uint16{GroupX25519MLKEM768}
	classical := []uint16{GroupX25519}

	cases := []struct {
		name string
		ch   *ClientHello
		sh   *ServerHello
		want Posture
	}{
		{
			name: "no client hello at all",
			ch:   nil,
			sh:   nil,
			want: PostureUnknown,
		},
		{
			name: "an old client that cannot speak TLS 1.3",
			ch:   clientFor(t, VersionTLS10, []uint16{0x002F}, classical, nil),
			sh:   nil,
			want: PostureLegacyWeakTLS,
		},
		{
			name: "a weak cipher with no TLS 1.3 suite",
			ch:   clientFor(t, VersionTLS12, []uint16{0x0005}, classical, nil),
			sh:   nil,
			want: PostureLegacyWeakTLS,
		},
		{
			name: "a post-quantum offer with no answer yet",
			ch:   clientFor(t, VersionTLS12, []uint16{0x1301}, hybrid, []uint16{VersionTLS13}),
			sh:   nil,
			want: PosturePQCOffered,
		},
		{
			name: "a classical client with no answer yet",
			ch:   clientFor(t, VersionTLS12, []uint16{0x1301}, classical, []uint16{VersionTLS13}),
			sh:   nil,
			want: PostureClientClassicalOnly,
		},
		{
			name: "a server that answered with an old version",
			ch:   clientFor(t, VersionTLS12, []uint16{0x1301}, hybrid, []uint16{VersionTLS13}),
			sh:   serverFor(t, VersionTLS10, 0x1301, GroupX25519MLKEM768),
			want: PostureLegacyWeakTLS,
		},
		{
			name: "a server that answered with a weak cipher",
			ch:   clientFor(t, VersionTLS12, []uint16{0x1301}, hybrid, []uint16{VersionTLS13}),
			sh:   serverFor(t, VersionTLS13, 0x000A, GroupX25519MLKEM768),
			want: PostureLegacyWeakTLS,
		},
		{
			name: "a negotiated hybrid key exchange",
			ch:   clientFor(t, VersionTLS12, []uint16{0x1301}, hybrid, []uint16{VersionTLS13}),
			sh:   serverFor(t, VersionTLS13, 0x1301, GroupX25519MLKEM768),
			want: PosturePQCNegotiated,
		},
		{
			name: "a server that answered classically",
			ch:   clientFor(t, VersionTLS12, []uint16{0x1301}, hybrid, []uint16{VersionTLS13}),
			sh:   serverFor(t, VersionTLS13, 0x1301, GroupX25519),
			want: PosturePQCOfferedServerClassical,
		},
		{
			name: "a classical client and a classical server",
			ch:   clientFor(t, VersionTLS12, []uint16{0x1301}, classical, []uint16{VersionTLS13}),
			sh:   serverFor(t, VersionTLS13, 0x1301, GroupX25519),
			want: PostureClientClassicalOnly,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.ch, tc.sh); got != tc.want {
				t.Errorf("posture = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClassifyIgnoresWeakCipherWhenTLS13IsOffered(t *testing.T) {
	body := clientHelloBody(helloParts{
		version:     VersionTLS12,
		suites:      []uint16{0x0005, 0x1301},
		compression: []byte{0},
		exts:        extension(0x002B, uint16Vector8([]uint16{VersionTLS13})),
	})
	ch, err := ParseClientHello(wrapMessage(1, body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := Classify(&ch, nil); got != PostureClientClassicalOnly {
		t.Errorf("posture = %v, want CLIENT_CLASSICAL_ONLY", got)
	}
}

func TestOffersTLS13AndContainsTLS13(t *testing.T) {
	ch := ClientHello{SupportedVersions: []uint16{VersionTLS12, VersionTLS13}}
	if !offersTLS13(&ch) {
		t.Error("the client should be offering TLS 1.3")
	}
	ch.SupportedVersions = []uint16{VersionTLS12}
	if offersTLS13(&ch) {
		t.Error("the client should not be offering TLS 1.3")
	}

	ch.CipherSuites = []uint16{0x1301}
	if !containsTLS13(&ch) {
		t.Error("the client should be offering a TLS 1.3 cipher suite")
	}
	ch.CipherSuites = []uint16{0x1305}
	if !containsTLS13(&ch) {
		t.Error("the client should be offering a TLS 1.3 cipher suite")
	}
	ch.CipherSuites = []uint16{0xC02F}
	if containsTLS13(&ch) {
		t.Error("the client should not be offering a TLS 1.3 cipher suite")
	}
}
