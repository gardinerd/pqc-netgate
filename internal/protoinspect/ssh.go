// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package protoinspect

import (
	"bytes"
	"encoding/binary"
	"strings"
)

const sshMsgKexInit = 20

func (f *flow) ssh(fromClient bool) Action {
	s, kex, software := &f.server, &f.finding.ServerKex, &f.finding.ServerSoftware
	if fromClient {
		s, kex, software = &f.client, &f.finding.ClientKex, &f.finding.ClientSoftware
	}
	if *kex != nil {
		return Pass
	}
	list, banner, state := parseSSH(s.buf)
	if banner != "" {
		*software = banner
	}
	switch state {
	case sshIncomplete:
		return Pass
	case sshInvalid:
		return Done
	}
	*kex = list
	s.buf = nil
	if f.finding.ClientKex != nil && f.finding.ServerKex != nil {
		f.finished = true
	}
	return Judge
}

type sshState uint8

const (
	sshIncomplete sshState = iota
	sshComplete
	sshInvalid
)

// parseSSH reads a banner and the KEXINIT that follows it from the start of
// one side of a connection, and returns the key exchange methods listed.
func parseSSH(buf []byte) (kex []string, software string, state sshState) {
	rest := buf
	for {
		end := bytes.IndexByte(rest, '\n')
		if end < 0 {
			if len(rest) > maxLine {
				return nil, "", sshInvalid
			}
			return nil, "", sshIncomplete
		}
		line := strings.TrimRight(string(rest[:end]), "\r")
		rest = rest[end+1:]
		if id, ok := strings.CutPrefix(line, "SSH-"); ok {
			if _, after, found := strings.Cut(id, "-"); found {
				software = cleanSoftware(after)
			}
			break
		}
	}
	if len(rest) < 6 {
		return nil, software, sshIncomplete
	}
	length := int(binary.BigEndian.Uint32(rest))
	if length < 2 || length > 35000 {
		return nil, software, sshInvalid
	}
	if len(rest) < 4+length {
		return nil, software, sshIncomplete
	}
	packet := rest[4 : 4+length]
	padding := int(packet[0])
	if 1+padding > len(packet) {
		return nil, software, sshInvalid
	}
	payload := packet[1 : len(packet)-padding]
	// The message number, sixteen bytes of cookie, then the first name-list.
	if len(payload) < 21 || payload[0] != sshMsgKexInit {
		return nil, software, sshInvalid
	}
	n := int(binary.BigEndian.Uint32(payload[17:21]))
	if n == 0 || n > maxSSHList || 21+n > len(payload) {
		return nil, software, sshInvalid
	}
	return strings.Split(string(payload[21:21+n]), ","), software, sshComplete
}

func cleanSoftware(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}

// IsPQCKex reports whether an SSH key exchange method is a hybrid
// post-quantum one.
func IsPQCKex(name string) bool {
	name, _, _ = strings.Cut(name, "@")
	switch name {
	case "sntrup761x25519-sha512", "sntrup4591761x25519-sha512",
		"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384":
		return true
	}
	return false
}

// isKexSignal reports whether an entry in a key exchange list is a flag for
// the other side and not a method that can be chosen.
func isKexSignal(name string) bool {
	return strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-")
}

// NegotiateKex returns the key exchange method two SSH lists agree on: the
// first one the client listed that the server also listed.
func NegotiateKex(client, server []string) string {
	offered := make(map[string]bool, len(server))
	for _, name := range server {
		offered[name] = true
	}
	for _, name := range client {
		if offered[name] && !isKexSignal(name) {
			return name
		}
	}
	return ""
}
