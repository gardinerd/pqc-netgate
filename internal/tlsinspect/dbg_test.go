// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package tlsinspect

import (
	"encoding/binary"
	"fmt"
	"testing"
)

func TestDbg(t *testing.T) {
	raw := buildClientHello(clientHelloOpts{
		legacyVersion: VersionTLS12,
		cipherSuites:  []uint16{0x1301},
		groups:        []uint16{GroupX25519MLKEM768},
		keyShare:      []uint16{GroupX25519MLKEM768},
		versions:      []uint16{VersionTLS13},
	})
	body, _ := handshakeBody(raw, 1)
	b := body[2:]
	b = b[32:]
	b = b[1:]
	off := 0
	next, _ := appendUint16Vector(&[]uint16{}, b[off:], 0)
	off += next
	c, next2, _ := readUint8Vector(b[off:])
	off += next2
	fmt.Println("off", off, "len", len(b), "compression", c)
	extLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	fmt.Println("extLen", extLen, "avail", len(b)-off)
	ext := b[off : off+extLen]
	for len(ext) > 0 {
		typ := binary.BigEndian.Uint16(ext[0:2])
		length := int(binary.BigEndian.Uint16(ext[2:4]))
		fmt.Printf("ext type %04x len %d avail %d\n", typ, length, len(ext)-4)
		ext = ext[4:]
		if length > len(ext) {
			fmt.Println("TRUNCATED here")
			break
		}
		fmt.Printf("   body: % x\n", ext[:length])
		ext = ext[length:]
	}
}
