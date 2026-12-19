// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"net/netip"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
)

// protocolSegment deals with a segment on a port that is inspected for SSH or
// for a STARTTLS upgrade. It returns the protocol of the port, whether the
// segment was dealt with, and the packet to judge if there is one. A segment
// that is not dealt with belongs to the TLS path.
func (i *Interceptor) protocolSegment(p *packet, now time.Time) (string, bool, *interceptor.Packet) {
	outbound := p.direction == interceptor.Outbound
	client, server := netip.AddrPortFrom(p.src, p.srcPort), netip.AddrPortFrom(p.dst, p.dstPort)
	if !outbound {
		client, server = server, client
	}
	protocol := i.currentPorts().ProtocolFor(server.Port())
	if protocol == "" {
		return "", false, nil
	}
	action, finding := i.protos.Segment(protocol, protoinspect.Segment{
		FromClient: outbound, Client: client, Server: server, Seq: p.seq, Payload: p.tcpPayload,
	}, now)
	switch action {
	case protoinspect.TLS:
		return protocol, false, nil
	case protoinspect.Judge:
		return protocol, true, &interceptor.Packet{
			Direction: p.direction,
			SrcIP:     p.src,
			SrcPort:   p.srcPort,
			DstIP:     p.dst,
			DstPort:   p.dstPort,
			Protocol:  protocol,
			Finding:   &finding,
			Handle:    p,
		}
	case protoinspect.Done:
		_ = i.verdict(p, interceptor.VerdictMark)
	case protoinspect.Drop:
		_ = i.refuse(p)
	default:
		_ = i.verdict(p, interceptor.VerdictAccept)
	}
	return protocol, true, nil
}
