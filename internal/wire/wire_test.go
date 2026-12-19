// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package wire

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// extension is one TLS extension as it appears inside a handshake message.
type extension struct {
	typ  uint16
	body []byte
}

// clientHello is the decoded view of a ClientHello body.
type clientHello struct {
	version uint16
	suites  []uint16
	exts    []extension
}

// serverHello is the decoded view of a ServerHello body.
type serverHello struct {
	version uint16
	suite   uint16
	exts    []extension
}

// splitHandshake separates the handshake type and the 24-bit length prefix
// from the body, and checks that the declared length matches the message.
func splitHandshake(t *testing.T, msg []byte) (byte, []byte) {
	t.Helper()
	if len(msg) < 4 {
		t.Fatalf("handshake message too short: %d bytes", len(msg))
	}
	length := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if len(msg) != 4+length {
		t.Fatalf("handshake length %d does not match message of %d bytes", length, len(msg))
	}
	return msg[0], msg[4:]
}

// parseExtensions decodes a concatenation of length-prefixed extensions.
func parseExtensions(t *testing.T, raw []byte) []extension {
	t.Helper()
	var exts []extension
	for len(raw) > 0 {
		if len(raw) < 4 {
			t.Fatalf("truncated extension header: %d bytes left", len(raw))
		}
		typ := binary.BigEndian.Uint16(raw[0:2])
		length := int(binary.BigEndian.Uint16(raw[2:4]))
		if len(raw) < 4+length {
			t.Fatalf("truncated extension body: want %d bytes, have %d", length, len(raw)-4)
		}
		exts = append(exts, extension{typ: typ, body: raw[4 : 4+length]})
		raw = raw[4+length:]
	}
	return exts
}

// parseClientHello decodes the body of a ClientHello message.
func parseClientHello(t *testing.T, body []byte) clientHello {
	t.Helper()
	if len(body) < 37 {
		t.Fatalf("client hello body too short: %d bytes", len(body))
	}
	var ch clientHello
	ch.version = binary.BigEndian.Uint16(body[0:2])
	pos := 34 // legacy version plus random
	sessionIDLen := int(body[pos])
	pos++
	pos += sessionIDLen
	if len(body) < pos+2 {
		t.Fatalf("client hello body ends before the cipher suite list")
	}
	suiteLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+suiteLen {
		t.Fatalf("client hello body ends inside the cipher suite list")
	}
	for i := 0; i+1 < suiteLen; i += 2 {
		ch.suites = append(ch.suites, binary.BigEndian.Uint16(body[pos+i:pos+i+2]))
	}
	pos += suiteLen
	if len(body) < pos+1 {
		t.Fatalf("client hello body ends before the compression methods")
	}
	compressionLen := int(body[pos])
	pos++
	pos += compressionLen
	if len(body) < pos+2 {
		t.Fatalf("client hello body ends before the extension list")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+extLen {
		t.Fatalf("client hello body ends inside the extension list")
	}
	ch.exts = parseExtensions(t, body[pos:pos+extLen])
	return ch
}

// parseServerHello decodes the body of a ServerHello message.
func parseServerHello(t *testing.T, body []byte) serverHello {
	t.Helper()
	if len(body) < 42 {
		t.Fatalf("server hello body too short: %d bytes", len(body))
	}
	var sh serverHello
	sh.version = binary.BigEndian.Uint16(body[0:2])
	pos := 34 // legacy version plus random
	sessionIDLen := int(body[pos])
	pos++
	pos += sessionIDLen
	if len(body) < pos+3 {
		t.Fatalf("server hello body ends before the cipher suite")
	}
	sh.suite = binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2
	pos++ // compression method
	if len(body) < pos+2 {
		t.Fatalf("server hello body ends before the extension list")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+extLen {
		t.Fatalf("server hello body ends inside the extension list")
	}
	sh.exts = parseExtensions(t, body[pos:pos+extLen])
	return sh
}

// findExtension returns the first extension with the given type.
func findExtension(exts []extension, typ uint16) (extension, bool) {
	for _, e := range exts {
		if e.typ == typ {
			return e, true
		}
	}
	return extension{}, false
}

// requireExtension returns the first extension with the given type, failing
// the test when it is absent.
func requireExtension(t *testing.T, exts []extension, typ uint16) extension {
	t.Helper()
	e, ok := findExtension(exts, typ)
	if !ok {
		t.Fatalf("extension 0x%04x is missing", typ)
	}
	return e
}

func TestClientHello(t *testing.T) {
	tests := []struct {
		name string
		opts ClientHelloOptions
		// sni is the host name the server_name extension must carry.
		sni string
		// groups is the group list the supported_groups extension must carry.
		groups []uint16
		// keyShare is the group list the key_share extension must carry.
		keyShare []uint16
		// versions is the list the supported_versions extension must carry.
		versions []uint16
		// grease says whether the GREASE values must be present.
		grease bool
	}{
		{
			name: "minimal",
			opts: ClientHelloOptions{LegacyVersion: 0x0303, CipherSuites: []uint16{0x1301, 0x1302}},
		},
		{
			name: "server name only",
			opts: ClientHelloOptions{
				LegacyVersion: 0x0303,
				CipherSuites:  []uint16{0x1301, 0x1302},
				SNI:           "example.com",
			},
			sni: "example.com",
		},
		{
			name: "supported groups",
			opts: ClientHelloOptions{
				LegacyVersion: 0x0303,
				CipherSuites:  []uint16{0x1301},
				Groups:        []uint16{0x001d, 0x0017},
			},
			groups: []uint16{0x001d, 0x0017},
		},
		{
			name: "key share",
			opts: ClientHelloOptions{
				LegacyVersion: 0x0303,
				CipherSuites:  []uint16{0x1301},
				KeyShare:      []uint16{0x001d},
			},
			keyShare: []uint16{0x001d},
		},
		{
			name: "supported versions",
			opts: ClientHelloOptions{
				LegacyVersion: 0x0303,
				CipherSuites:  []uint16{0x1301},
				Versions:      []uint16{0x0304, 0x0303},
			},
			versions: []uint16{0x0304, 0x0303},
		},
		{
			name: "everything at once",
			opts: ClientHelloOptions{
				LegacyVersion: 0x0303,
				CipherSuites:  []uint16{0x1301, 0x1302},
				SNI:           "netgate.test",
				Groups:        []uint16{0x001d},
				KeyShare:      []uint16{0x001d},
				Versions:      []uint16{0x0304},
			},
			sni:      "netgate.test",
			groups:   []uint16{0x001d},
			keyShare: []uint16{0x001d},
			versions: []uint16{0x0304},
		},
		{
			name: "grease",
			opts: ClientHelloOptions{
				LegacyVersion: 0x0303,
				CipherSuites:  []uint16{0x1301},
				GREASE:        true,
			},
			grease: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := ClientHello(tc.opts)

			typ, body := splitHandshake(t, msg)
			if typ != 1 {
				t.Fatalf("handshake type = %d, want 1 (client hello)", typ)
			}
			ch := parseClientHello(t, body)
			if ch.version != tc.opts.LegacyVersion {
				t.Errorf("legacy version = %#04x, want %#04x", ch.version, tc.opts.LegacyVersion)
			}

			wantSuites := append([]uint16{}, tc.opts.CipherSuites...)
			if tc.grease {
				wantSuites = append(wantSuites, 0x0A0A)
			}
			if len(ch.suites) != len(wantSuites) {
				t.Fatalf("cipher suites = %v, want %v", ch.suites, wantSuites)
			}
			for i, s := range wantSuites {
				if ch.suites[i] != s {
					t.Errorf("cipher suite %d = %#04x, want %#04x", i, ch.suites[i], s)
				}
			}

			// The caller's slice must not be touched by the builder.
			if tc.grease && len(tc.opts.CipherSuites) != len(wantSuites)-1 {
				t.Errorf("the builder modified the caller's cipher suite list: %v", tc.opts.CipherSuites)
			}

			sniExt, hasSNI := findExtension(ch.exts, 0x0000)
			if tc.sni == "" {
				if hasSNI {
					t.Errorf("unexpected server_name extension")
				}
			} else if !hasSNI {
				t.Errorf("server_name extension is missing")
			} else {
				if len(sniExt.body) < 5 {
					t.Fatalf("server_name extension is too short: %d bytes", len(sniExt.body))
				}
				if sniExt.body[2] != 0 {
					t.Errorf("server name type = %d, want 0 (host_name)", sniExt.body[2])
				}
				nameLen := int(binary.BigEndian.Uint16(sniExt.body[3:5]))
				if len(sniExt.body) < 5+nameLen {
					t.Fatalf("server_name extension is truncated: want %d bytes, have %d", 5+nameLen, len(sniExt.body))
				}
				if got := string(sniExt.body[5 : 5+nameLen]); got != tc.sni {
					t.Errorf("server name = %q, want %q", got, tc.sni)
				}
			}

			groupsExt, hasGroups := findExtension(ch.exts, 0x000A)
			if len(tc.groups) == 0 {
				if hasGroups {
					t.Errorf("unexpected supported_groups extension")
				}
			} else if !hasGroups {
				t.Errorf("supported_groups extension is missing")
			} else {
				listLen := int(binary.BigEndian.Uint16(groupsExt.body[0:2]))
				if listLen != 2*len(tc.groups) {
					t.Errorf("group list length = %d, want %d", listLen, 2*len(tc.groups))
				}
				for i, g := range tc.groups {
					if got := binary.BigEndian.Uint16(groupsExt.body[2+2*i : 4+2*i]); got != g {
						t.Errorf("group %d = %#04x, want %#04x", i, got, g)
					}
				}
			}

			keyShareExt, hasKeyShare := findExtension(ch.exts, 0x0033)
			if len(tc.keyShare) == 0 {
				if hasKeyShare {
					t.Errorf("unexpected key_share extension")
				}
			} else if !hasKeyShare {
				t.Errorf("key_share extension is missing")
			} else {
				listLen := int(binary.BigEndian.Uint16(keyShareExt.body[0:2]))
				if listLen != 36*len(tc.keyShare) {
					t.Errorf("key share list length = %d, want %d", listLen, 36*len(tc.keyShare))
				}
				for i, g := range tc.keyShare {
					entry := keyShareExt.body[2+36*i:]
					if got := binary.BigEndian.Uint16(entry[0:2]); got != g {
						t.Errorf("key share group %d = %#04x, want %#04x", i, got, g)
					}
					if got := binary.BigEndian.Uint16(entry[2:4]); got != 32 {
						t.Errorf("key share length %d = %d, want 32", i, got)
					}
					if !bytes.Equal(entry[4:36], make([]byte, 32)) {
						t.Errorf("key share %d carries a non-empty key", i)
					}
				}
			}

			versionsExt, hasVersions := findExtension(ch.exts, 0x002B)
			if len(tc.versions) == 0 {
				if hasVersions {
					t.Errorf("unexpected supported_versions extension")
				}
			} else if !hasVersions {
				t.Errorf("supported_versions extension is missing")
			} else {
				if int(versionsExt.body[0]) != 2*len(tc.versions) {
					t.Errorf("version list length = %d, want %d", versionsExt.body[0], 2*len(tc.versions))
				}
				for i, v := range tc.versions {
					if got := binary.BigEndian.Uint16(versionsExt.body[1+2*i : 3+2*i]); got != v {
						t.Errorf("version %d = %#04x, want %#04x", i, got, v)
					}
				}
			}

			greaseExt, hasGREASE := findExtension(ch.exts, 0x0A0A)
			if tc.grease {
				if !hasGREASE {
					t.Errorf("the GREASE extension is missing")
				} else if !bytes.Equal(greaseExt.body, []byte{0x00}) {
					t.Errorf("GREASE extension body = %v, want [0x00]", greaseExt.body)
				}
			} else if hasGREASE {
				t.Errorf("unexpected GREASE extension")
			}
		})
	}
}

func TestClientHelloExtensionOrder(t *testing.T) {
	msg := ClientHello(ClientHelloOptions{
		LegacyVersion: 0x0303,
		CipherSuites:  []uint16{0x1301},
		SNI:           "order.test",
		Groups:        []uint16{0x001d},
		KeyShare:      []uint16{0x001d},
		Versions:      []uint16{0x0304},
		GREASE:        true,
	})

	_, body := splitHandshake(t, msg)
	ch := parseClientHello(t, body)

	want := []uint16{0x0000, 0x000A, 0x0033, 0x002B, 0x0A0A}
	if len(ch.exts) != len(want) {
		t.Fatalf("got %d extensions, want %d", len(ch.exts), len(want))
	}
	for i, typ := range want {
		if ch.exts[i].typ != typ {
			t.Errorf("extension %d has type %#04x, want %#04x", i, ch.exts[i].typ, typ)
		}
	}
}

func TestClientHelloDoesNotModifyCallerOptions(t *testing.T) {
	suites := []uint16{0x1301}
	opts := ClientHelloOptions{LegacyVersion: 0x0303, CipherSuites: suites, GREASE: true}

	ClientHello(opts)

	if len(suites) != 1 || suites[0] != 0x1301 {
		t.Errorf("the caller's cipher suite list was changed: %v", suites)
	}
}

func TestServerHello(t *testing.T) {
	tests := []struct {
		name  string
		group uint16
	}{
		{name: "without a key share group", group: 0},
		{name: "with a key share group", group: 0x001d},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := ServerHello(0x0303, 0x1301, tc.group)

			typ, body := splitHandshake(t, msg)
			if typ != 2 {
				t.Fatalf("handshake type = %d, want 2 (server hello)", typ)
			}
			sh := parseServerHello(t, body)
			if sh.version != 0x0303 {
				t.Errorf("version = %#04x, want 0x0303", sh.version)
			}
			if sh.suite != 0x1301 {
				t.Errorf("cipher suite = %#04x, want 0x1301", sh.suite)
			}

			keyShareExt, hasKeyShare := findExtension(sh.exts, 0x0033)
			if tc.group == 0 {
				if hasKeyShare {
					t.Errorf("unexpected key_share extension")
				}
			} else {
				if !hasKeyShare {
					t.Fatalf("key_share extension is missing")
				}
				if len(keyShareExt.body) != 36 {
					t.Fatalf("key_share body is %d bytes, want 36", len(keyShareExt.body))
				}
				if got := binary.BigEndian.Uint16(keyShareExt.body[0:2]); got != tc.group {
					t.Errorf("key share group = %#04x, want %#04x", got, tc.group)
				}
				if got := binary.BigEndian.Uint16(keyShareExt.body[2:4]); got != 32 {
					t.Errorf("key share length = %d, want 32", got)
				}
				if !bytes.Equal(keyShareExt.body[4:], make([]byte, 32)) {
					t.Errorf("key share carries a non-empty key")
				}
			}

			versions := requireExtension(t, sh.exts, 0x002B)
			if len(versions.body) != 2 {
				t.Fatalf("supported_versions body is %d bytes, want 2", len(versions.body))
			}
			if got := binary.BigEndian.Uint16(versions.body); got != 0x0303 {
				t.Errorf("negotiated version = %#04x, want 0x0303", got)
			}
		})
	}
}

func TestRecord(t *testing.T) {
	handshake := ClientHello(ClientHelloOptions{LegacyVersion: 0x0303, CipherSuites: []uint16{0x1301}})

	rec := Record(handshake)

	if len(rec) != 5+len(handshake) {
		t.Fatalf("record is %d bytes, want %d", len(rec), 5+len(handshake))
	}
	if rec[0] != 0x16 {
		t.Errorf("record type = %#02x, want 0x16", rec[0])
	}
	if rec[1] != 0x03 || rec[2] != 0x03 {
		t.Errorf("record version = %#02x%#02x, want 0x0303", rec[1], rec[2])
	}
	if got := binary.BigEndian.Uint16(rec[3:5]); got != uint16(len(handshake)) {
		t.Errorf("record length = %d, want %d", got, len(handshake))
	}
	if !bytes.Equal(rec[5:], handshake) {
		t.Errorf("record payload does not match the handshake message")
	}
}

func TestFirstRecord(t *testing.T) {
	record := Record([]byte{0x01, 0x00, 0x00, 0x02, 0xff, 0xfe})

	tests := []struct {
		name string
		buf  []byte
		want []byte
	}{
		{
			name: "an empty buffer holds no record",
			buf:  nil,
			want: nil,
		},
		{
			name: "a buffer shorter than a record header holds no record",
			buf:  []byte{0x16, 0x03, 0x03},
			want: nil,
		},
		{
			name: "a buffer that starts with other bytes still finds the record",
			buf:  append([]byte{0x00, 0x01, 0x02, 0x03}, record...),
			want: record,
		},
		{
			name: "a truncated record is not returned",
			buf:  record[:len(record)-1],
			want: nil,
		},
		{
			name: "a record with a header but no payload is not returned",
			buf:  []byte{0x16, 0x03, 0x03, 0x00, 0x10},
			want: nil,
		},
		{
			name: "a complete record is returned",
			buf:  record,
			want: record,
		},
		{
			name: "only the first record is returned",
			buf:  append(append([]byte{}, record...), record...),
			want: record,
		},
		{
			name: "bytes after the record are left out",
			buf:  append(append([]byte{}, record...), 0x17, 0x03, 0x03, 0x00, 0x01, 0x00),
			want: record,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := firstRecord(tc.buf)
			if !bytes.Equal(got, tc.want) {
				t.Errorf("firstRecord = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRecorder(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	client := NewRecorder(clientConn)
	server := NewRecorder(serverConn)

	clientHello := Record(ClientHello(ClientHelloOptions{
		LegacyVersion: 0x0303,
		CipherSuites:  []uint16{0x1301, 0x1302},
		SNI:           "recorder.test",
		Groups:        []uint16{0x001d},
		KeyShare:      []uint16{0x001d},
		Versions:      []uint16{0x0304},
	}))
	serverHello := Record(ServerHello(0x0303, 0x1301, 0x001d))
	secondRecord := Record([]byte{0x01, 0x00, 0x00, 0x02, 0xaa})

	writeErr := make(chan error, 1)
	go func() {
		if _, err := client.Write(clientHello); err != nil {
			writeErr <- err
			return
		}
		if _, err := client.Write(secondRecord); err != nil {
			writeErr <- err
			return
		}
		writeErr <- nil
	}()

	buf := make([]byte, 4096)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(buf[:n], clientHello) {
		t.Errorf("the server received %v, want the client hello record", buf[:n])
	}

	n, err = server.Read(buf)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(buf[:n], secondRecord) {
		t.Errorf("the server received %v, want the second record", buf[:n])
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("client write: %v", err)
	}

	go func() {
		_, _ = server.Write(serverHello)
	}()

	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(buf[:n], serverHello) {
		t.Errorf("the client received %v, want the server hello record", buf[:n])
	}

	// Each side keeps what it wrote and what it received, so the client
	// side holds the client hello it sent and the server hello it got.
	if got := client.ClientHelloBytes(); !bytes.Equal(got, clientHello) {
		t.Errorf("ClientHelloBytes = %v, want the client hello the client sent", got)
	}
	if got := client.ServerHelloBytes(); !bytes.Equal(got, serverHello) {
		t.Errorf("ServerHelloBytes = %v, want the server hello the client received", got)
	}
	if got := server.ClientHelloBytes(); !bytes.Equal(got, serverHello) {
		t.Errorf("ClientHelloBytes = %v, want the server hello the server sent", got)
	}
	if got := server.ServerHelloBytes(); !bytes.Equal(got, clientHello) {
		t.Errorf("ServerHelloBytes = %v, want the client hello the server received", got)
	}
}

func TestRecorderReturnsNilBeforeARecordArrives(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	client := NewRecorder(clientConn)
	server := NewRecorder(serverConn)

	if got := client.ClientHelloBytes(); got != nil {
		t.Errorf("ClientHelloBytes = %v, want nil before anything was written", got)
	}
	if got := server.ServerHelloBytes(); got != nil {
		t.Errorf("ServerHelloBytes = %v, want nil before anything arrived", got)
	}

	go func() {
		_, _ = client.Write([]byte{0x01, 0x00, 0x00})
	}()

	buf := make([]byte, 64)
	if _, err := server.Read(buf); err != nil {
		t.Fatalf("server read: %v", err)
	}

	// The bytes that crossed the wire are not a record, so there is nothing
	// to hand back yet.
	if got := server.ServerHelloBytes(); got != nil {
		t.Errorf("ServerHelloBytes = %v, want nil for an incomplete record", got)
	}
}
