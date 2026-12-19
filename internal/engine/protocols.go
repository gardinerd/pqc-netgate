// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"net/netip"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// protocolLabel is what an event says was inspected.
func protocolLabel(p Packet) string {
	if p.Protocol != "" {
		return p.Protocol
	}
	port := p.DstPort
	if p.Direction == tlsinspect.Inbound {
		port = p.SrcPort
	}
	if port == 853 {
		if p.Transport == "quic" {
			return "doq"
		}
		return "dot"
	}
	return ""
}

func serverOf(p Packet) (netip.Addr, uint16) {
	if p.Direction == tlsinspect.Inbound {
		return p.SrcIP, p.SrcPort
	}
	return p.DstIP, p.DstPort
}

func findingReplay(f *protoinspect.Finding) *telemetry.Replay {
	return &telemetry.Replay{
		ClientKex: f.ClientKex, ServerKex: f.ServerKex,
		Known: f.Known, Offered: f.Offered, Requested: f.Requested, Upgraded: f.Upgraded,
	}
}

// judgeFinding decides about the unencrypted part of an SSH or STARTTLS
// connection.
func (e *Engine) judgeFinding(p Packet, f *protoinspect.Finding) Decision {
	p.Protocol = f.Protocol
	addr, port := serverOf(p)
	// The policy is asked about the connection as the client opened it,
	// whichever side's message completed the finding.
	asked := p
	if p.Direction == tlsinspect.Inbound {
		asked.SrcIP, asked.DstIP = p.DstIP, p.SrcIP
		asked.SrcPort, asked.DstPort = p.DstPort, p.SrcPort
		asked.Direction = tlsinspect.Outbound
	}
	flow := e.policyFlow(asked, "")
	action, zone := e.actionFor(p, flow, 0)
	// These protocols have no server name, so a pin is named after the
	// protocol and the server's address and port.
	pin := f.Protocol + "://" + netip.AddrPortFrom(addr, port).String()
	d := Decision{Verdict: VerdictAccept, Action: action, Zone: zone}
	if f.Protocol == protoinspect.SSH {
		e.judgeSSH(p, f, pin, addr.String(), &d)
	} else {
		e.judgeUpgrade(f, pin, addr.String(), &d)
	}
	return d
}

func (e *Engine) judgeSSH(p Packet, f *protoinspect.Finding, pin, endpoint string, d *Decision) {
	d.Software = f.ServerSoftware
	if d.Software == "" {
		d.Software = f.ClientSoftware
	}
	offered := firstPQCKex(f.ClientKex)
	refuse := func(reason string) {
		switch {
		case d.Action == policy.ActionEnforce:
			d.Verdict, d.Reason = VerdictDrop, reason
		case d.Action == policy.ActionRatchet && e.isPinned(pin, endpoint):
			d.Verdict, d.Reason = VerdictDrop, "PQC_DOWNGRADE_BLOCKED"
		}
	}
	switch {
	case f.ClientKex != nil && f.ServerKex != nil:
		chosen := protoinspect.NegotiateKex(f.ClientKex, f.ServerKex)
		d.Group = chosen
		switch {
		case protoinspect.IsPQCKex(chosen):
			d.Posture = tlsinspect.PosturePQCNegotiated
			if e.ratchet != nil {
				e.ratchet.Pin(pin, endpoint, 0, chosen)
			}
		case offered != "":
			d.Posture = tlsinspect.PosturePQCOfferedServerClassical
			refuse("PQC_NOT_NEGOTIATED")
		default:
			d.Posture = tlsinspect.PostureClientClassicalOnly
			refuse("PQC_NOT_OFFERED")
		}
		if d.Verdict != VerdictDrop {
			d.Verdict = VerdictMark
		}
	case f.ClientKex != nil:
		if offered != "" {
			d.Posture = tlsinspect.PosturePQCOffered
			d.Group = offered
			return
		}
		d.Posture = tlsinspect.PostureClientClassicalOnly
		refuse("PQC_NOT_OFFERED")
	default:
		// Only the server has spoken. Nothing is decided until the client has.
		d.Posture = tlsinspect.PostureUnknown
		if firstPQCKex(f.ServerKex) == "" {
			d.Posture = tlsinspect.PosturePQCOfferedServerClassical
			refuse("PQC_NOT_NEGOTIATED")
		}
	}
}

func firstPQCKex(list []string) string {
	for _, name := range list {
		if protoinspect.IsPQCKex(name) {
			return name
		}
	}
	return ""
}

func (e *Engine) judgeUpgrade(f *protoinspect.Finding, pin, endpoint string, d *Decision) {
	known := e.isPinned(pin, endpoint)
	if f.Offered && e.ratchet != nil {
		e.ratchet.Pin(pin, endpoint, 0, "STARTTLS")
	}
	if f.Upgraded {
		d.Posture = tlsinspect.PostureUnknown
		d.Reason = "STARTTLS_ACCEPTED"
		return
	}
	// The client is about to carry on in plaintext.
	d.Posture = tlsinspect.PosturePlaintext
	switch {
	case f.Offered:
		d.Reason = "STARTTLS_NOT_USED"
	case known:
		d.Reason = "STARTTLS_STRIPPED"
	default:
		d.Reason = "STARTTLS_NOT_OFFERED"
	}
	switch {
	case d.Action == policy.ActionEnforce,
		d.Action == policy.ActionRatchet && d.Reason == "STARTTLS_STRIPPED":
		d.Verdict = VerdictDrop
	default:
		d.Verdict = VerdictMark
	}
}
