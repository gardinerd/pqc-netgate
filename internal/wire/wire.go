// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package wire builds and captures TLS handshake messages.
//
// The builders are used by the tests and by the synthetic interceptor; the
// capture helpers let a real Go TLS connection be inspected byte for byte.
package wire

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
)

// ClientHelloOptions describe the handshake a client should offer.
type ClientHelloOptions struct {
	LegacyVersion uint16
	CipherSuites  []uint16
	Groups        []uint16
	KeyShare      []uint16
	Versions      []uint16
	ALPN          []string
	SNI           string
	GREASE        bool
}

// ClientHello builds a ClientHello handshake message.
func ClientHello(o ClientHelloOptions) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, o.LegacyVersion)
	body.Write(make([]byte, 32)) // random
	body.WriteByte(0)            // legacy session id

	suites := append([]uint16{}, o.CipherSuites...)
	if o.GREASE {
		suites = append(suites, 0x0A0A)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(2*len(suites)))
	for _, s := range suites {
		_ = binary.Write(&body, binary.BigEndian, s)
	}
	body.WriteByte(1) // compression methods length
	body.WriteByte(0) // null compression

	var ext bytes.Buffer
	if o.SNI != "" {
		var entry bytes.Buffer
		entry.WriteByte(0) // host_name
		_ = binary.Write(&entry, binary.BigEndian, uint16(len(o.SNI)))
		entry.WriteString(o.SNI)
		var sni bytes.Buffer
		_ = binary.Write(&sni, binary.BigEndian, uint16(entry.Len()))
		sni.Write(entry.Bytes())
		writeExtension(&ext, 0x0000, sni.Bytes())
	}
	if len(o.Groups) > 0 {
		var g bytes.Buffer
		_ = binary.Write(&g, binary.BigEndian, uint16(2*len(o.Groups)))
		for _, v := range o.Groups {
			_ = binary.Write(&g, binary.BigEndian, v)
		}
		writeExtension(&ext, 0x000A, g.Bytes())
	}
	if len(o.KeyShare) > 0 {
		var list bytes.Buffer
		for _, v := range o.KeyShare {
			_ = binary.Write(&list, binary.BigEndian, v)
			_ = binary.Write(&list, binary.BigEndian, uint16(32))
			list.Write(make([]byte, 32))
		}
		var ks bytes.Buffer
		_ = binary.Write(&ks, binary.BigEndian, uint16(list.Len()))
		ks.Write(list.Bytes())
		writeExtension(&ext, 0x0033, ks.Bytes())
	}
	if len(o.Versions) > 0 {
		var v bytes.Buffer
		v.WriteByte(uint8(2 * len(o.Versions)))
		for _, ver := range o.Versions {
			_ = binary.Write(&v, binary.BigEndian, ver)
		}
		writeExtension(&ext, 0x002B, v.Bytes())
	}
	if len(o.ALPN) > 0 {
		var names bytes.Buffer
		for _, name := range o.ALPN {
			names.WriteByte(uint8(len(name)))
			names.WriteString(name)
		}
		var alpn bytes.Buffer
		_ = binary.Write(&alpn, binary.BigEndian, uint16(names.Len()))
		alpn.Write(names.Bytes())
		writeExtension(&ext, 0x0010, alpn.Bytes())
	}
	if o.GREASE {
		writeExtension(&ext, 0x0A0A, []byte{0x00})
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	return wrapHandshake(1, body.Bytes())
}

// ServerHello builds a ServerHello handshake message.
func ServerHello(version uint16, suite uint16, group uint16) []byte {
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
		writeExtension(&ext, 0x0033, ks.Bytes())
	}
	var sv bytes.Buffer
	_ = binary.Write(&sv, binary.BigEndian, version)
	writeExtension(&ext, 0x002B, sv.Bytes())

	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())
	return wrapHandshake(2, body.Bytes())
}

func writeExtension(buf *bytes.Buffer, typ uint16, body []byte) {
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

// Record wraps a handshake message in a TLS record.
func Record(handshake []byte) []byte {
	var out bytes.Buffer
	out.WriteByte(0x16)
	out.Write([]byte{0x03, 0x03})
	_ = binary.Write(&out, binary.BigEndian, uint16(len(handshake)))
	out.Write(handshake)
	return out.Bytes()
}

// Recorder is a connection wrapper that keeps a copy of the bytes that cross
// it, so that a real handshake can be parsed after the fact.
//
// The bytes are gathered into one buffer on each side, because a record can
// arrive over several reads.
type Recorder struct {
	net.Conn
	mu       sync.Mutex
	written  []byte
	received []byte
}

// NewRecorder wraps a connection.
func NewRecorder(c net.Conn) *Recorder {
	return &Recorder{Conn: c}
}

// Write records the bytes and passes them on.
func (r *Recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.written = append(r.written, p...)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

// Read records the bytes and passes them on.
func (r *Recorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if n > 0 {
		r.mu.Lock()
		r.received = append(r.received, p[:n]...)
		r.mu.Unlock()
	}
	return n, err
}

// ClientHelloBytes returns the first complete handshake record the client
// wrote.
func (r *Recorder) ClientHelloBytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return firstRecord(r.written)
}

// ServerHelloBytes returns the first complete handshake record the server
// sent.
func (r *Recorder) ServerHelloBytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return firstRecord(r.received)
}

// firstRecord returns the first complete TLS record in a buffer, or nil when
// the record has not arrived in full.
func firstRecord(buf []byte) []byte {
	for i := 0; i+5 <= len(buf); i++ {
		if buf[i] != 0x16 {
			continue
		}
		length := int(binary.BigEndian.Uint16(buf[i+3 : i+5]))
		if i+5+length > len(buf) {
			return nil
		}
		return buf[i : i+5+length]
	}
	return nil
}
