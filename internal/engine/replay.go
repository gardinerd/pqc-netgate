// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"slices"

	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

func clientReplay(ch *tlsinspect.ClientHello) *telemetry.Replay {
	r := &telemetry.Replay{
		LegacyVersion:     ch.LegacyVersion,
		Ciphers:           slices.Clone(ch.CipherSuites),
		SupportedVersions: slices.Clone(ch.SupportedVersions),
		Groups:            slices.Clone(ch.SupportedGroups),
		KeyShares:         slices.Clone(ch.KeyShareGroups),
	}
	for _, name := range ch.ALPN {
		r.ALPN = append(r.ALPN, string(name))
	}
	return r
}

func serverReplay(sh *tlsinspect.ServerHello) *telemetry.Replay {
	r := &telemetry.Replay{
		LegacyVersion:   sh.LegacyVersion,
		SelectedVersion: sh.SupportedVersion,
		Cipher:          sh.CipherSuite,
		Group:           sh.KeyShareGroup,
	}
	if len(sh.ALPN) > 0 {
		r.ALPN = []string{sh.Protocol()}
	}
	return r
}

// DecideRecorded judges a recorded handshake message again, with the same
// code that judged it when it was on the wire. The packet's payload is not
// used: what the message said comes from the record.
func (e *Engine) DecideRecorded(p Packet, sni string, r *telemetry.Replay) Decision {
	if p.Direction == tlsinspect.Outbound {
		ch := &tlsinspect.ClientHello{
			LegacyVersion:     r.LegacyVersion,
			CipherSuites:      r.Ciphers,
			SupportedVersions: r.SupportedVersions,
			SupportedGroups:   r.Groups,
			KeyShareGroups:    r.KeyShares,
			SNI:               []byte(sni),
		}
		for _, name := range r.ALPN {
			ch.ALPN = append(ch.ALPN, []byte(name))
		}
		return e.judgeClientHello(p, ch)
	}
	sh := &tlsinspect.ServerHello{
		LegacyVersion:    r.LegacyVersion,
		SupportedVersion: r.SelectedVersion,
		CipherSuite:      r.Cipher,
		KeyShareGroup:    r.Group,
	}
	if len(r.ALPN) > 0 {
		sh.ALPN = []byte(r.ALPN[0])
	}
	return e.judgeServerHello(p, sh)
}

// DecideRecordedFinding judges the recorded unencrypted part of an SSH or
// STARTTLS connection again.
func (e *Engine) DecideRecordedFinding(p Packet, r *telemetry.Replay) Decision {
	return e.judgeFinding(p, &protoinspect.Finding{
		Protocol:  p.Protocol,
		ClientKex: r.ClientKex, ServerKex: r.ServerKex,
		Known: r.Known, Offered: r.Offered, Requested: r.Requested, Upgraded: r.Upgraded,
	})
}
