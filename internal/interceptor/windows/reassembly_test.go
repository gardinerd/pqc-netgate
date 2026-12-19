// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"bytes"
	"testing"
)

// handshake builds a TLS record that carries a handshake message.
func handshake(typ uint8, body []byte) []byte {
	message := make([]byte, handshakeHeaderSize+len(body))
	message[0] = typ
	message[1] = byte(len(body) >> 16)
	message[2] = byte(len(body) >> 8)
	message[3] = byte(len(body))
	copy(message[handshakeHeaderSize:], body)

	record := make([]byte, recordHeaderSize+len(message))
	record[0] = recordHandshake
	record[1] = 0x03
	record[2] = 0x03
	record[3] = byte(len(message) >> 8)
	record[4] = byte(len(message))
	copy(record[recordHeaderSize:], message)
	return record
}

func TestTheReaderGivesAWholeMessage(t *testing.T) {
	reader := newRecordReader(maxStreamBytes)
	body := []byte("the body of the message")

	messages, err := reader.push(handshake(handshakeClientHello, body))
	if err != nil {
		t.Fatalf("push returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the reader gave %d messages, want 1", len(messages))
	}
	if messages[0].typ != handshakeClientHello {
		t.Errorf("the message type is %d, want %d", messages[0].typ, handshakeClientHello)
	}
	if !bytes.Equal(messages[0].body, body) {
		t.Errorf("the body is %q, want %q", messages[0].body, body)
	}
}

func TestTheReaderWaitsForTheRestOfAMessage(t *testing.T) {
	reader := newRecordReader(maxStreamBytes)
	record := handshake(handshakeClientHello, []byte("the body of the message"))

	messages, err := reader.push(record[:len(record)-4])
	if err != nil {
		t.Fatalf("push returned %v", err)
	}
	if len(messages) != 0 {
		t.Fatalf("the reader gave %d messages, want none", len(messages))
	}
	messages, err = reader.push(record[len(record)-4:])
	if err != nil {
		t.Fatalf("push returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the reader gave %d messages, want 1", len(messages))
	}
}

func TestTheReaderJoinsAMessageSplitOverTwoRecords(t *testing.T) {
	reader := newRecordReader(maxStreamBytes)
	body := []byte("the body of the message")
	record := handshake(handshakeServerHello, body)

	// The record is cut in half, so that the message itself is spread over
	// the two halves.
	messages, err := reader.push(record[:len(record)/2])
	if err != nil {
		t.Fatalf("push returned %v", err)
	}
	if len(messages) != 0 {
		t.Fatalf("the reader gave %d messages, want none", len(messages))
	}
	messages, err = reader.push(record[len(record)/2:])
	if err != nil {
		t.Fatalf("push returned %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("the reader gave %d messages, want 1", len(messages))
	}
	if !bytes.Equal(messages[0].body, body) {
		t.Errorf("the body is %q, want %q", messages[0].body, body)
	}
}

func TestTheReaderSkipsARecordThatCarriesSomethingElse(t *testing.T) {
	reader := newRecordReader(maxStreamBytes)

	// A record that carries application data is of no use to the daemon.
	other := make([]byte, recordHeaderSize+4)
	other[0] = 0x17
	other[3] = 0
	other[4] = 4

	messages, err := reader.push(other)
	if err != nil {
		t.Fatalf("push returned %v", err)
	}
	if len(messages) != 0 {
		t.Fatalf("the reader gave %d messages, want none", len(messages))
	}
}

func TestTheReaderRefusesAHandshakeLargerThanItWillHold(t *testing.T) {
	reader := newRecordReader(64)
	if _, err := reader.push(make([]byte, 128)); err == nil {
		t.Fatal("the handshake was accepted although it is larger than the reader will hold")
	}
}

func TestTheMessageIsGivenAsItAppearsOnTheWire(t *testing.T) {
	body := []byte("the body of the message")
	message := handshakeMessage{typ: handshakeClientHello, body: body}

	want := append([]byte{handshakeClientHello, 0, 0, byte(len(body))}, body...)
	if !bytes.Equal(message.bytes(), want) {
		t.Errorf("the message is %v, want %v", message.bytes(), want)
	}
}

func TestTheReaderRefusesARecordLargerThanTheProtocolAllows(t *testing.T) {
	reader := newRecordReader(maxStreamBytes)
	record := make([]byte, recordHeaderSize)
	record[0] = recordHandshake
	record[3] = 0xFF
	record[4] = 0xFF
	if _, err := reader.push(record); err == nil {
		t.Fatal("the record was accepted although it is larger than the protocol allows")
	}
}
