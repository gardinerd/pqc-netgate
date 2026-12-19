// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package protoinspect

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// lines takes the whole lines off the front of a buffer. partial is what
// follows the last of them.
func (s *side) lines() (whole []string, partial string) {
	for {
		end := bytes.IndexByte(s.buf, '\n')
		if end < 0 {
			return whole, string(s.buf)
		}
		whole = append(whole, strings.TrimRight(string(s.buf[:end]), "\r"))
		s.buf = s.buf[end+1:]
	}
}

func (f *flow) upgrade() Action {
	f.upgraded = true
	f.finding.Known, f.finding.Offered, f.finding.Requested, f.finding.Upgraded = true, true, true, true
	f.client.buf, f.server.buf = nil, nil
	return Judge
}

func (f *flow) plaintext() Action {
	f.finished = true
	return Judge
}

func (f *flow) smtp(fromClient bool) Action {
	if fromClient {
		whole, partial := f.client.lines()
		if len(partial) > maxLine {
			return Done
		}
		// A command is recognised by how it starts, without waiting for the
		// end of its line: AUTH carries credentials on that same line.
		for _, line := range append(whole, partial) {
			verb := strings.ToUpper(line[:min(len(line), 9)])
			switch {
			case strings.HasPrefix(verb, "STARTTLS"):
				f.asked = "starttls"
				f.finding.Requested = true
			case strings.HasPrefix(verb, "MAIL "), strings.HasPrefix(verb, "AUTH "):
				return f.plaintext()
			case strings.HasPrefix(verb, "EHLO "), strings.HasPrefix(verb, "LHLO "):
				f.asked = "ehlo"
			}
		}
		return Pass
	}
	whole, partial := f.server.lines()
	if len(partial) > maxLine {
		return Done
	}
	for _, line := range whole {
		upper := strings.ToUpper(line)
		switch f.asked {
		case "ehlo":
			if strings.HasPrefix(upper, "250") && len(upper) >= 4 {
				if strings.TrimSpace(upper[4:]) == "STARTTLS" {
					f.finding.Offered = true
				}
				if upper[3] == ' ' {
					f.finding.Known = true
					f.asked = ""
				}
			}
		case "starttls":
			f.asked = ""
			if strings.HasPrefix(upper, "220") {
				return f.upgrade()
			}
			f.finding.Known, f.finding.Offered = true, false
		}
	}
	return Pass
}

func (f *flow) imap(fromClient bool) Action {
	if fromClient {
		whole, partial := f.client.lines()
		if len(partial) > maxLine {
			return Done
		}
		for _, line := range append(whole, partial) {
			tag, rest, ok := strings.Cut(line, " ")
			if !ok {
				continue
			}
			verb := strings.ToUpper(rest[:min(len(rest), 13)])
			switch {
			case strings.HasPrefix(verb, "STARTTLS"):
				f.asked, f.tag = "starttls", tag
				f.finding.Requested = true
			case strings.HasPrefix(verb, "LOGIN "), strings.HasPrefix(verb, "AUTHENTICATE "):
				return f.plaintext()
			}
		}
		return Pass
	}
	whole, partial := f.server.lines()
	if len(partial) > maxLine {
		return Done
	}
	for _, line := range whole {
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "* PREAUTH") {
			return Done
		}
		if strings.HasPrefix(upper, "* CAPABILITY ") || strings.Contains(upper, "[CAPABILITY ") {
			f.finding.Known = true
			f.finding.Offered = false
			for _, word := range strings.FieldsFunc(upper, func(r rune) bool { return r == ' ' || r == '[' || r == ']' }) {
				if word == "STARTTLS" {
					f.finding.Offered = true
				}
			}
		}
		if f.asked == "starttls" {
			if answer, ok := strings.CutPrefix(line, f.tag+" "); ok {
				f.asked = ""
				if strings.HasPrefix(strings.ToUpper(answer), "OK") {
					return f.upgrade()
				}
				f.finding.Known, f.finding.Offered = true, false
			}
		}
	}
	return Pass
}

// The request codes of the PostgreSQL protocol's first message.
const (
	postgresSSLRequest    = 80877103
	postgresGSSRequest    = 80877104
	postgresCancelRequest = 80877102
)

func (f *flow) postgres(fromClient bool) Action {
	if !fromClient {
		if len(f.server.buf) == 0 {
			return Pass
		}
		answer := f.server.buf[0]
		f.server.buf = nil
		asked := f.asked
		f.asked = ""
		switch {
		case asked == "ssl" && answer == 'S':
			return f.upgrade()
		case asked == "ssl":
			f.finding.Known, f.finding.Offered = true, false
			return Pass
		case asked == "gss" && answer == 'N':
			return Pass
		}
		return Done
	}
	buf := f.client.buf
	if len(buf) < 8 {
		return Pass
	}
	length := binary.BigEndian.Uint32(buf)
	code := binary.BigEndian.Uint32(buf[4:])
	switch {
	case length == 8 && code == postgresSSLRequest:
		f.asked = "ssl"
		f.finding.Requested = true
	case length == 8 && code == postgresGSSRequest:
		f.asked = "gss"
	case code>>16 == 3:
		return f.plaintext()
	default:
		return Done
	}
	f.client.buf = buf[8:]
	return Pass
}
