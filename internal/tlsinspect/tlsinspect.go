// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package tlsinspect parses TLS handshakes without terminating them.
//
// The parser works on borrowed byte slices taken straight off the wire: it
// never copies the payload, and the caller can reuse one ClientHello or
// ServerHello across packets so that the hot path allocates nothing.
package tlsinspect

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
)

// Direction says which way a handshake message is travelling.
type Direction uint8

const (
	// Outbound is a message sent by the local host.
	Outbound Direction = iota
	// Inbound is a message sent by the remote peer.
	Inbound
)

// Posture is the cryptographic posture of a TLS flow.
type Posture uint8

const (
	// PostureUnknown means the handshake could not be classified.
	PostureUnknown Posture = iota
	// PosturePQCNegotiated means both peers settled on a hybrid or pure
	// post-quantum key exchange.
	PosturePQCNegotiated
	// PosturePQCOfferedServerClassical means the local application offered
	// post-quantum key exchange and the server chose a classical one.
	PosturePQCOfferedServerClassical
	// PostureClientClassicalOnly means the local application never offered
	// post-quantum key exchange.
	PostureClientClassicalOnly
	// PostureLegacyWeakTLS means the handshake used a protocol version or a
	// cipher suite that should not be used at all.
	PostureLegacyWeakTLS
	// PosturePQCOffered means the local application offered post-quantum key
	// exchange and the server has not answered yet.
	PosturePQCOffered
	// PosturePlaintext means a connection that could have been upgraded to
	// TLS carried on without it.
	PosturePlaintext
)

// String returns the name of a posture.
func (p Posture) String() string {
	switch p {
	case PosturePQCNegotiated:
		return "PQC_NEGOTIATED"
	case PosturePQCOfferedServerClassical:
		return "PQC_OFFERED_SERVER_CLASSICAL"
	case PostureClientClassicalOnly:
		return "CLIENT_CLASSICAL_ONLY"
	case PostureLegacyWeakTLS:
		return "LEGACY_WEAK_TLS"
	case PosturePQCOffered:
		return "PQC_OFFERED"
	case PosturePlaintext:
		return "PLAINTEXT"
	default:
		return "UNKNOWN"
	}
}

// Key exchange group identifiers.
const (
	GroupX25519              uint16 = 0x001D
	GroupSecp256r1           uint16 = 0x0017
	GroupSecp384r1           uint16 = 0x0018
	GroupSecp521r1           uint16 = 0x0019
	GroupX448                uint16 = 0x001E
	GroupX25519MLKEM768      uint16 = 0x11EC
	GroupSecp256r1MLKEM768   uint16 = 0x11EB
	GroupX25519Kyber768Draft uint16 = 0x6399
	GroupMLKEM512            uint16 = 0x0200
	GroupMLKEM768            uint16 = 0x0201
	GroupMLKEM1024           uint16 = 0x0202
)

// TLS versions.
const (
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// ErrNotATLSHandshake means the bytes are not a TLS handshake message.
var ErrNotATLSHandshake = errors.New("not a TLS handshake message")

// ErrTruncated means the handshake message ends before its own length says.
var ErrTruncated = errors.New("truncated TLS handshake message")

// ClientHello is the first message of a TLS handshake.
type ClientHello struct {
	LegacyVersion     uint16
	CipherSuites      []uint16
	SupportedGroups   []uint16
	KeyShareGroups    []uint16
	SupportedVersions []uint16
	// ALPN holds the protocol names the client offered. Each name borrows
	// the packet's bytes.
	ALPN [][]byte
	// SNI is the server name the client asked for. It borrows the packet's
	// bytes; use Name to get a string of it.
	SNI       []byte
	HasGREASE bool
}

// Name returns the server name as a string.
func (c *ClientHello) Name() string { return string(c.SNI) }

// ServerHello is the server's answer to a ClientHello.
type ServerHello struct {
	LegacyVersion    uint16
	SupportedVersion uint16
	CipherSuite      uint16
	KeyShareGroup    uint16
	// ALPN is the protocol the server chose. It borrows the packet's bytes.
	ALPN []byte
}

// Protocol returns the chosen protocol as a string.
func (s *ServerHello) Protocol() string { return string(s.ALPN) }

// Reset empties the message while keeping the capacity of its slices, so that
// a caller can reuse it across packets without allocating.
func (c *ClientHello) Reset() {
	c.LegacyVersion = 0
	c.CipherSuites = c.CipherSuites[:0]
	c.SupportedGroups = c.SupportedGroups[:0]
	c.KeyShareGroups = c.KeyShareGroups[:0]
	c.SupportedVersions = c.SupportedVersions[:0]
	c.ALPN = c.ALPN[:0]
	c.SNI = c.SNI[:0]
	c.HasGREASE = false
}

// Reset empties the message while keeping any reusable capacity.
func (s *ServerHello) Reset() {
	s.LegacyVersion = 0
	s.SupportedVersion = 0
	s.CipherSuite = 0
	s.KeyShareGroup = 0
	s.ALPN = s.ALPN[:0]
}

// OffersPQC reports whether the client offered a post-quantum key exchange.
func (c *ClientHello) OffersPQC() bool {
	for _, g := range c.KeyShareGroups {
		if IsPQCGroup(g) {
			return true
		}
	}
	for _, g := range c.SupportedGroups {
		if IsPQCGroup(g) {
			return true
		}
	}
	return false
}

// VersionName returns the name of a TLS protocol version.
func VersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}

// CipherSuiteName returns the name of a cipher suite.
func CipherSuiteName(id uint16) string {
	if name := tls.CipherSuiteName(id); name != "" {
		return name
	}
	return fmt.Sprintf("0x%04X", id)
}

// IsPQCGroup reports whether a group identifier is a hybrid or pure
// post-quantum key exchange.
func IsPQCGroup(group uint16) bool {
	switch group {
	case GroupX25519MLKEM768, GroupSecp256r1MLKEM768, GroupX25519Kyber768Draft,
		GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024:
		return true
	}
	return false
}

// GroupName returns a human-readable name for a key exchange group.
func GroupName(group uint16) string {
	switch group {
	case GroupX25519:
		return "X25519"
	case GroupSecp256r1:
		return "SecP256r1"
	case GroupSecp384r1:
		return "SecP384r1"
	case GroupSecp521r1:
		return "SecP521r1"
	case GroupX448:
		return "X448"
	case GroupX25519MLKEM768:
		return "X25519MLKEM768"
	case GroupSecp256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case GroupX25519Kyber768Draft:
		return "X25519Kyber768Draft00"
	case GroupMLKEM512:
		return "ML-KEM-512"
	case GroupMLKEM768:
		return "ML-KEM-768"
	case GroupMLKEM1024:
		return "ML-KEM-1024"
	default:
		return fmt.Sprintf("0x%04X", group)
	}
}

// IsWeakCipher reports whether a cipher suite is one that must not be used.
func IsWeakCipher(suite uint16) bool {
	switch {
	// The first block of the registry: no encryption, export grade, RC2, RC4,
	// IDEA, single DES and 3DES.
	case suite <= 0x001B:
		return true
	}
	switch suite {
	// The elliptic curve suites with no encryption, RC4 or 3DES.
	case 0xC001, 0xC002, 0xC003,
		0xC006, 0xC007, 0xC008,
		0xC00B, 0xC00C, 0xC00D,
		0xC010, 0xC011, 0xC012,
		0xC015, 0xC016, 0xC017:
		return true
	}
	return false
}

// IsGREASE reports whether a value is one of the reserved identifiers that
// implementations use to probe for unknown extensions.
func IsGREASE(value uint16) bool {
	return value&0x0F0F == 0x0A0A && (value>>8) == (value&0xFF)
}

// IsWeakTLSVersion reports whether a protocol version is below TLS 1.2.
func IsWeakTLSVersion(version uint16) bool {
	return version < VersionTLS12
}

// ParseClientHello parses a ClientHello, which may be given either as a bare
// handshake message or inside a TLS record.
func ParseClientHello(b []byte) (ClientHello, error) {
	var out ClientHello
	err := ParseClientHelloInto(&out, b)
	return out, err
}

// ParseClientHelloInto parses a ClientHello into dst, reusing dst's slices.
func ParseClientHelloInto(dst *ClientHello, b []byte) error {
	dst.Reset()
	body, err := handshakeBody(b, 1)
	if err != nil {
		return err
	}
	if len(body) < 35 {
		return ErrTruncated
	}
	dst.LegacyVersion = binary.BigEndian.Uint16(body[0:2])
	body = body[2:]

	// The random and the legacy session id carry nothing this product needs,
	// but they have to be stepped over to reach the cipher suites.
	body = body[32:]
	sessionIDLen := int(body[0])
	if 1+sessionIDLen > len(body) {
		return ErrTruncated
	}
	body = body[1+sessionIDLen:]

	offset := 0
	next, err := appendUint16Vector(&dst.CipherSuites, body[offset:], 0)
	if err != nil {
		return err
	}
	offset += next

	compression, next, err := readUint8Vector(body[offset:])
	if err != nil {
		return err
	}
	_ = compression
	offset += next

	if offset == len(body) {
		// No extensions at all: a very old client, and nothing more to read.
		return nil
	}
	if offset+2 > len(body) {
		return ErrTruncated
	}
	extLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if offset+extLen > len(body) {
		return ErrTruncated
	}
	return parseExtensions(dst, body[offset:offset+extLen])
}

// ParseServerHello parses a ServerHello, which may be given either as a bare
// handshake message or inside a TLS record.
func ParseServerHello(b []byte) (ServerHello, error) {
	var out ServerHello
	err := ParseServerHelloInto(&out, b)
	return out, err
}

// ParseServerHelloInto parses a ServerHello into dst.
func ParseServerHelloInto(dst *ServerHello, b []byte) error {
	dst.Reset()
	body, err := handshakeBody(b, 2)
	if err != nil {
		return err
	}
	if len(body) < 38 {
		return ErrTruncated
	}
	dst.LegacyVersion = binary.BigEndian.Uint16(body[0:2])
	dst.SupportedVersion = dst.LegacyVersion
	body = body[2:]

	// The random and the echoed session id are stepped over.
	body = body[32:]
	sessionIDLen := int(body[0])
	if 1+sessionIDLen > len(body) {
		return ErrTruncated
	}
	body = body[1+sessionIDLen:]

	offset := 0
	suite, next, err := readUint16(body[offset:])
	if err != nil {
		return err
	}
	dst.CipherSuite = suite
	offset += next

	compression, next, err := readUint8(body[offset:])
	if err != nil {
		return err
	}
	_ = compression
	offset += next

	// The extensions are optional before TLS 1.3, and a server that speaks an
	// old version may end its hello here.
	if offset == len(body) {
		return nil
	}
	if offset+2 > len(body) {
		return ErrTruncated
	}
	extLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if offset+extLen > len(body) {
		return ErrTruncated
	}
	return parseServerExtensions(dst, body[offset:offset+extLen])
}

// Classify decides the cryptographic posture of a flow from what the two
// peers said. A nil ServerHello means the server has not answered yet.
func Classify(ch *ClientHello, sh *ServerHello) Posture {
	if ch == nil {
		return PostureUnknown
	}
	if IsWeakTLSVersion(ch.LegacyVersion) && !offersTLS13(ch) {
		return PostureLegacyWeakTLS
	}
	for _, c := range ch.CipherSuites {
		if IsWeakCipher(c) && !containsTLS13(ch) {
			return PostureLegacyWeakTLS
		}
	}
	if sh == nil {
		if ch.OffersPQC() {
			return PosturePQCOffered
		}
		return PostureClientClassicalOnly
	}
	if IsWeakTLSVersion(sh.SupportedVersion) {
		return PostureLegacyWeakTLS
	}
	if IsWeakCipher(sh.CipherSuite) {
		return PostureLegacyWeakTLS
	}
	if IsPQCGroup(sh.KeyShareGroup) {
		return PosturePQCNegotiated
	}
	if ch.OffersPQC() {
		return PosturePQCOfferedServerClassical
	}
	return PostureClientClassicalOnly
}

func offersTLS13(ch *ClientHello) bool {
	for _, v := range ch.SupportedVersions {
		if v == VersionTLS13 {
			return true
		}
	}
	return false
}

func containsTLS13(ch *ClientHello) bool {
	for _, c := range ch.CipherSuites {
		if c == 0x1301 || c == 0x1302 || c == 0x1303 || c == 0x1304 || c == 0x1305 {
			return true
		}
	}
	return false
}

// handshakeBody returns the body of a handshake message of the wanted type,
// accepting both a bare handshake message and a TLS record carrying one.
func handshakeBody(b []byte, want uint8) ([]byte, error) {
	if len(b) == 0 {
		return nil, ErrNotATLSHandshake
	}
	if b[0] == 0x16 {
		// A TLS record: content type handshake, then a two byte version and a
		// two byte length, then the handshake message itself.
		if len(b) < 5 {
			return nil, ErrTruncated
		}
		length := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+length {
			return nil, ErrTruncated
		}
		b = b[5 : 5+length]
	}
	if len(b) < 4 {
		return nil, ErrTruncated
	}
	if b[0] != want {
		return nil, ErrNotATLSHandshake
	}
	length := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if len(b) < 4+length {
		return nil, ErrTruncated
	}
	return b[4 : 4+length], nil
}

// parseExtensions reads the extension block of a ClientHello.
func parseExtensions(dst *ClientHello, ext []byte) error {
	for len(ext) > 0 {
		if len(ext) < 4 {
			return ErrTruncated
		}
		typ := binary.BigEndian.Uint16(ext[0:2])
		length := int(binary.BigEndian.Uint16(ext[2:4]))
		ext = ext[4:]
		if length > len(ext) {
			return ErrTruncated
		}
		body := ext[:length]
		ext = ext[length:]
		if IsGREASE(typ) {
			dst.HasGREASE = true
			continue
		}
		switch typ {
		case 0x0000: // server_name
			sni, err := parseServerName(body)
			if err != nil {
				return err
			}
			dst.SNI = sni
		case 0x000A: // supported_groups
			before := len(dst.SupportedGroups)
			if _, err := appendUint16Vector(&dst.SupportedGroups, body, 0); err != nil {
				return err
			}
			for _, g := range dst.SupportedGroups[before:] {
				if IsGREASE(g) {
					dst.HasGREASE = true
				}
			}
			dst.SupportedGroups = removeGREASE(dst.SupportedGroups[before:])
		case 0x0033: // key_share
			if err := parseKeyShare(&dst.KeyShareGroups, body); err != nil {
				return err
			}
		case 0x002B: // supported_versions
			before := len(dst.SupportedVersions)
			if _, err := appendUint16Vector8(&dst.SupportedVersions, body); err != nil {
				return err
			}
			for _, v := range dst.SupportedVersions[before:] {
				if IsGREASE(v) {
					dst.HasGREASE = true
				}
			}
			dst.SupportedVersions = removeGREASE(dst.SupportedVersions[before:])
		case 0x0010: // application_layer_protocol_negotiation
			protocols, err := parseALPN(body)
			if err != nil {
				return err
			}
			dst.ALPN = append(dst.ALPN, protocols...)
		}
	}
	return nil
}

// parseServerExtensions reads the extension block of a ServerHello.
func parseServerExtensions(dst *ServerHello, ext []byte) error {
	for len(ext) > 0 {
		if len(ext) < 4 {
			return ErrTruncated
		}
		typ := binary.BigEndian.Uint16(ext[0:2])
		length := int(binary.BigEndian.Uint16(ext[2:4]))
		ext = ext[4:]
		if length > len(ext) {
			return ErrTruncated
		}
		body := ext[:length]
		ext = ext[length:]
		if IsGREASE(typ) {
			continue
		}
		switch typ {
		case 0x0033: // key_share
			if len(body) < 4 {
				return ErrTruncated
			}
			group := binary.BigEndian.Uint16(body[0:2])
			if !IsGREASE(group) {
				dst.KeyShareGroup = group
			}
		case 0x002B: // supported_versions
			if len(body) < 2 {
				return ErrTruncated
			}
			dst.SupportedVersion = binary.BigEndian.Uint16(body[0:2])
		case 0x0010: // application_layer_protocol_negotiation
			protocols, err := parseALPN(body)
			if err != nil {
				return err
			}
			if len(protocols) > 0 {
				dst.ALPN = append(dst.ALPN[:0], protocols[0]...)
			}
		}
	}
	return nil
}

func parseServerName(body []byte) ([]byte, error) {
	if len(body) < 2 {
		return nil, ErrTruncated
	}
	listLen := int(binary.BigEndian.Uint16(body[0:2]))
	if 2+listLen > len(body) {
		return nil, ErrTruncated
	}
	list := body[2 : 2+listLen]
	for len(list) > 0 {
		if len(list) < 3 {
			return nil, ErrTruncated
		}
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if nameLen > len(list) {
			return nil, ErrTruncated
		}
		if nameType == 0 {
			return list[:nameLen], nil
		}
		list = list[nameLen:]
	}
	return nil, nil
}

func parseKeyShare(groups *[]uint16, body []byte) error {
	if len(body) < 2 {
		return ErrTruncated
	}
	listLen := int(binary.BigEndian.Uint16(body[0:2]))
	if 2+listLen > len(body) {
		return ErrTruncated
	}
	list := body[2 : 2+listLen]
	for len(list) > 0 {
		if len(list) < 4 {
			return ErrTruncated
		}
		group := binary.BigEndian.Uint16(list[0:2])
		keyLen := int(binary.BigEndian.Uint16(list[2:4]))
		list = list[4:]
		if keyLen > len(list) {
			return ErrTruncated
		}
		if !IsGREASE(group) {
			*groups = append(*groups, group)
		}
		list = list[keyLen:]
	}
	return nil
}

func parseALPN(body []byte) ([][]byte, error) {
	if len(body) < 2 {
		return nil, ErrTruncated
	}
	listLen := int(binary.BigEndian.Uint16(body[0:2]))
	if 2+listLen > len(body) {
		return nil, ErrTruncated
	}
	list := body[2 : 2+listLen]
	var out [][]byte
	for len(list) > 0 {
		if len(list) < 1 {
			return nil, ErrTruncated
		}
		n := int(list[0])
		list = list[1:]
		if n > len(list) {
			return nil, ErrTruncated
		}
		out = append(out, list[:n])
		list = list[n:]
	}
	return out, nil
}

// appendUint16Vector appends the values of a length-prefixed vector of two
// byte items to dst, so that a caller can reuse dst's capacity.
func appendUint16Vector(dst *[]uint16, b []byte, prefix int) (int, error) {
	if len(b) < prefix+2 {
		return 0, ErrTruncated
	}
	length := int(binary.BigEndian.Uint16(b[prefix : prefix+2]))
	if prefix+2+length > len(b) {
		return 0, ErrTruncated
	}
	body := b[prefix+2 : prefix+2+length]
	for i := 0; i+1 < len(body); i += 2 {
		*dst = append(*dst, binary.BigEndian.Uint16(body[i:i+2]))
	}
	return prefix + 2 + length, nil
}

// appendUint16Vector8 appends the values of a vector of two byte items whose
// length is one byte.
func appendUint16Vector8(dst *[]uint16, b []byte) (int, error) {
	if len(b) < 1 {
		return 0, ErrTruncated
	}
	length := int(b[0])
	if 1+length > len(b) {
		return 0, ErrTruncated
	}
	body := b[1 : 1+length]
	for i := 0; i+1 < len(body); i += 2 {
		*dst = append(*dst, binary.BigEndian.Uint16(body[i:i+2]))
	}
	return 1 + length, nil
}

// removeGREASE drops the reserved identifiers from a list of groups.
func removeGREASE(groups []uint16) []uint16 {
	out := groups[:0]
	for _, g := range groups {
		if !IsGREASE(g) {
			out = append(out, g)
		}
	}
	return out
}

func readUint8Vector(b []byte) ([]byte, int, error) {
	if len(b) < 1 {
		return nil, 0, ErrTruncated
	}
	length := int(b[0])
	if 1+length > len(b) {
		return nil, 0, ErrTruncated
	}
	return b[1 : 1+length], 1 + length, nil
}

func readUint16(b []byte) (uint16, int, error) {
	if len(b) < 2 {
		return 0, 0, ErrTruncated
	}
	return binary.BigEndian.Uint16(b[0:2]), 2, nil
}

func readUint8(b []byte) (uint8, int, error) {
	if len(b) < 1 {
		return 0, 0, ErrTruncated
	}
	return b[0], 1, nil
}
