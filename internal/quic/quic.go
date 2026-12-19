// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Package quic reads the TLS handshake out of QUIC Initial packets.
//
// Initial packets are encrypted with keys derived from the connection ID the
// client chose, which travels in the clear, so anything on the path can read
// them (RFC 9001 section 5.2). They carry the ClientHello and the ServerHello,
// which is all the daemon needs. Nothing after them can be read, and this
// package does not try.
package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// The versions whose Initial packets can be read.
const (
	version1 = 0x00000001 // RFC 9000
	version2 = 0x6b3343cf // RFC 9369
)

type versionParams struct {
	salt          []byte
	initialType   byte
	retryType     byte
	key, iv, mask string
}

var versions = map[uint32]versionParams{
	version1: {
		salt: []byte{
			0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
			0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
		},
		initialType: 0, retryType: 3,
		key: "quic key", iv: "quic iv", mask: "quic hp",
	},
	version2: {
		salt: []byte{
			0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
			0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
		},
		initialType: 1, retryType: 0,
		key: "quicv2 key", iv: "quicv2 iv", mask: "quicv2 hp",
	},
}

// packet is one long header packet inside a datagram, still protected.
type packet struct {
	version uint32
	dcid    []byte
	// raw is the whole packet, and pnOffset is where its packet number starts.
	raw      []byte
	pnOffset int
}

// initials returns the Initial packets in a UDP payload. A datagram can carry
// several QUIC packets one after the other. Packets of other kinds, and of
// versions this package does not know, are skipped.
func initials(datagram []byte) []packet {
	var out []packet
	for rest := datagram; len(rest) >= 7 && rest[0]&0x80 != 0; {
		version := binary.BigEndian.Uint32(rest[1:5])
		params, known := versions[version]
		if !known {
			return out
		}
		kind := rest[0] >> 4 & 0x03
		if kind == params.retryType {
			return out
		}
		at := 5
		dcidLen := int(rest[at])
		at++
		if dcidLen > 20 || len(rest) < at+dcidLen+1 {
			return out
		}
		dcid := rest[at : at+dcidLen]
		at += dcidLen
		scidLen := int(rest[at])
		at++
		if scidLen > 20 || len(rest) < at+scidLen {
			return out
		}
		at += scidLen
		if kind == params.initialType {
			token, n := varint(rest[at:])
			if n == 0 || token > uint64(len(rest)) {
				return out
			}
			at += n + int(token)
			if at > len(rest) {
				return out
			}
		}
		length, n := varint(rest[at:])
		if n == 0 {
			return out
		}
		at += n
		if length > uint64(len(rest)-at) {
			return out
		}
		end := at + int(length)
		if kind == params.initialType {
			out = append(out, packet{version: version, dcid: dcid, raw: rest[:end], pnOffset: at})
		}
		rest = rest[end:]
	}
	return out
}

// varint reads a QUIC variable length integer and reports how many bytes it
// took, which is zero if the input is too short.
func varint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}

func expandLabel(secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

var errNotReadable = errors.New("the packet cannot be read with these keys")

// open removes the protection from an Initial packet and returns its frames.
// The keys come from dcid, which is the destination connection ID of the
// client's first Initial, for both directions.
func open(p packet, dcid []byte, fromClient bool) ([]byte, error) {
	params := versions[p.version]
	initial, err := hkdf.Extract(sha256.New, dcid, params.salt)
	if err != nil {
		return nil, err
	}
	side := "server in"
	if fromClient {
		side = "client in"
	}
	secret, err := expandLabel(initial, side, 32)
	if err != nil {
		return nil, err
	}
	key, err := expandLabel(secret, params.key, 16)
	if err != nil {
		return nil, err
	}
	iv, err := expandLabel(secret, params.iv, 12)
	if err != nil {
		return nil, err
	}
	hp, err := expandLabel(secret, params.mask, 16)
	if err != nil {
		return nil, err
	}

	// The sample for the header mask starts four bytes after the start of
	// the packet number, whatever the length of the packet number is.
	if len(p.raw) < p.pnOffset+4+16 {
		return nil, errNotReadable
	}
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], p.raw[p.pnOffset+4:p.pnOffset+20]) // NOSONAR RFC 9001 section 5.4.3 defines the header mask as one AES block, with no mode or padding

	first := p.raw[0] ^ mask[0]&0x0f
	pnLen := int(first&0x03) + 1
	header := append([]byte(nil), p.raw[:p.pnOffset+pnLen]...)
	header[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		header[p.pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(header[p.pnOffset+i])
	}
	// Initial packet numbers are small, so the truncated number is the
	// number itself.
	nonce := append([]byte(nil), iv...)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, p.raw[p.pnOffset+pnLen:], header)
	if err != nil {
		return nil, errNotReadable
	}
	return plain, nil
}

// Chunk is a piece of the handshake stream, at its offset in the stream.
type Chunk struct {
	Offset uint64
	Data   []byte
}

// Decoder reads the Initial packets of one UDP payload. It keeps no state, so
// it can run in another process.
type Decoder interface {
	// Decode returns the pieces of the handshake stream the datagram carries.
	// known is the connection ID the keys are expected to come from, or nil.
	// If a client's datagram can only be read with keys from a connection ID
	// of its own, that ID is returned as fresh.
	Decode(datagram, known []byte, fromClient bool) (chunks []Chunk, fresh []byte)
}

type localDecoder struct{}

func (localDecoder) Decode(datagram, known []byte, fromClient bool) ([]Chunk, []byte) {
	return Decode(datagram, known, fromClient)
}

// Decode is the Decoder that runs in this process.
func Decode(datagram, known []byte, fromClient bool) (chunks []Chunk, fresh []byte) {
	for _, p := range initials(datagram) {
		if known != nil {
			if frames, err := open(p, known, fromClient); err == nil {
				chunks = append(chunks, cryptoChunks(frames)...)
				continue
			}
		}
		if !fromClient {
			continue
		}
		if frames, err := open(p, p.dcid, true); err == nil {
			if got := cryptoChunks(frames); len(got) > 0 {
				fresh = append([]byte(nil), p.dcid...)
				chunks = append(chunks, got...)
			}
		}
	}
	return chunks, fresh
}

// cryptoChunks returns the pieces of the handshake stream that the frames of
// an Initial packet carry.
func cryptoChunks(frames []byte) []Chunk {
	var out []Chunk
	b := frames
	next := func() (uint64, bool) {
		v, n := varint(b)
		b = b[n:]
		return v, n > 0
	}
	for len(b) > 0 {
		kind, ok := next()
		if !ok {
			return out
		}
		switch kind {
		case 0x00, 0x01: // padding, ping
		case 0x02, 0x03: // ack, with or without congestion counts
			_, ok1 := next()
			_, ok2 := next()
			ranges, ok3 := next()
			_, ok4 := next()
			if !ok1 || !ok2 || !ok3 || !ok4 || ranges > uint64(len(b)) {
				return out
			}
			fields := 2 * ranges
			if kind == 0x03 {
				fields += 3
			}
			for ; fields > 0; fields-- {
				if _, ok := next(); !ok {
					return out
				}
			}
		case 0x06: // crypto
			offset, ok1 := next()
			length, ok2 := next()
			if !ok1 || !ok2 || length > uint64(len(b)) {
				return out
			}
			out = append(out, Chunk{Offset: offset, Data: b[:length]})
			b = b[length:]
		default:
			// Anything else ends the part of the packet that is of interest.
			return out
		}
	}
	return out
}
