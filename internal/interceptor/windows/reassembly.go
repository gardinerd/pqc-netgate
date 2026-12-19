// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"encoding/binary"
	"errors"
)

// The TLS record type that carries a handshake message.
const recordHandshake = 0x16

// The TLS record header is a type, a two byte version and a two byte length.
const recordHeaderSize = 5

// The TLS handshake header is a type and a three byte length.
const handshakeHeaderSize = 4

// The largest TLS record the protocol allows. A record that claims to be
// larger is not a record.
const maxRecordSize = 16384 + 2048

// The handshake message types the daemon reads.
const (
	// handshakeClientHello is the message the client sends first.
	handshakeClientHello = 0x01
	// handshakeServerHello is the message the server sends first.
	handshakeServerHello = 0x02
)

// ErrNotHandshake says the bytes are not a handshake message.
var ErrNotHandshake = errors.New("the bytes are not a handshake message")

// ErrStreamTooLong says the handshake is larger than the daemon will hold.
var ErrStreamTooLong = errors.New("the handshake is larger than the daemon will hold")

// handshakeMessage is one whole handshake message.
type handshakeMessage struct {
	// typ is the handshake type, for example a client hello.
	typ uint8
	// body is the message without its header.
	body []byte
}

// bytes returns the message as it appears on the wire, which is the header
// followed by the body.
func (m handshakeMessage) bytes() []byte {
	out := make([]byte, handshakeHeaderSize+len(m.body))
	out[0] = m.typ
	out[1] = byte(len(m.body) >> 16)
	out[2] = byte(len(m.body) >> 8)
	out[3] = byte(len(m.body))
	copy(out[handshakeHeaderSize:], m.body)
	return out
}

// recordReader turns a byte stream into the handshake messages it carries.
//
// The bytes arrive in pieces, and a piece may end in the middle of a record
// or in the middle of a handshake message. The reader holds what it has and
// gives a message back only once the message is whole.
type recordReader struct {
	// buffer holds the bytes that have arrived but have not yet formed a
	// record.
	buffer []byte
	// pending holds the bodies of the handshake records that have arrived but
	// have not yet formed a handshake message.
	pending []byte
	// limit is how much the reader will hold for one connection.
	limit int
}

// newRecordReader returns a reader that holds at most limit bytes.
func newRecordReader(limit int) *recordReader {
	return &recordReader{limit: limit}
}

// release drops what the reader holds.
//
// The reader is used once, for the handshake at the start of a connection.
// Once that handshake has been given there is nothing more to read, and the
// memory it holds is better spent elsewhere.
func (r *recordReader) release() {
	r.buffer = nil
	r.pending = nil
}

// push adds bytes to the reader and returns the handshake messages that are
// now whole.
func (r *recordReader) push(data []byte) ([]handshakeMessage, error) {
	if len(r.buffer)+len(r.pending)+len(data) > r.limit {
		return nil, ErrStreamTooLong
	}
	r.buffer = append(r.buffer, data...)
	var out []handshakeMessage
	for {
		if len(r.buffer) < recordHeaderSize {
			return out, nil
		}
		length := int(binary.BigEndian.Uint16(r.buffer[3:5]))
		if length > maxRecordSize {
			return out, errors.New("the TLS record is larger than the protocol allows")
		}
		total := recordHeaderSize + length
		if len(r.buffer) < total {
			return out, nil
		}
		record := r.buffer[:total]
		r.buffer = r.buffer[total:]
		if record[0] != recordHandshake {
			// The record carries something else, such as application data.
			// The handshake is over and nothing more will come of it.
			continue
		}
		// A handshake message may be spread over more than one record, so the
		// record bodies are joined before the messages are taken out of them.
		r.pending = append(r.pending, record[recordHeaderSize:]...)
		for {
			if len(r.pending) < handshakeHeaderSize {
				break
			}
			messageLength := int(r.pending[1])<<16 | int(r.pending[2])<<8 | int(r.pending[3])
			if len(r.pending) < handshakeHeaderSize+messageLength {
				break
			}
			out = append(out, handshakeMessage{
				typ:  r.pending[0],
				body: r.pending[handshakeHeaderSize : handshakeHeaderSize+messageLength],
			})
			r.pending = r.pending[handshakeHeaderSize+messageLength:]
		}
	}
}
