// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package interceptor is the boundary between the daemon and the operating
// system's network stack.
package interceptor

import (
	"context"
	"errors"
	"net/netip"

	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// Direction says which way a packet is travelling.
type Direction = tlsinspect.Direction

const (
	// Outbound is a packet sent by the local host.
	Outbound = tlsinspect.Outbound
	// Inbound is a packet sent by the remote peer.
	Inbound = tlsinspect.Inbound
)

// Packet is one handshake message the operating system handed over.
type Packet struct {
	Direction Direction
	SrcIP     netip.Addr
	SrcPort   uint16
	DstIP     netip.Addr
	DstPort   uint16
	Payload   []byte
	// Transport is what carried the handshake: empty for TCP, or
	// TransportQUIC.
	Transport string
	// Protocol is the protocol being inspected when it is not plain TLS or
	// QUIC. Finding is set when the message to judge comes from the
	// unencrypted part of such a connection.
	Protocol string
	Finding  *protoinspect.Finding
	// Passive says the message was read from a copy, so nothing can be done
	// about the connection. It is judged and recorded as in audit mode.
	Passive bool
	// Process and Unit identify the local program, when the operating system
	// can say who opened the connection.
	Process string
	Unit    string
	PID     int32
	// Handle is whatever the interceptor needs to answer for this packet.
	Handle any
}

// TransportQUIC is the transport of a handshake that was read out of QUIC
// Initial packets.
const TransportQUIC = "quic"

// Verdict is what the daemon says should happen to a packet.
type Verdict uint8

const (
	// VerdictAccept lets the packet continue.
	VerdictAccept Verdict = iota
	// VerdictMark lets the packet continue and asks the operating system to
	// remember the flow, so that later packets bypass the daemon.
	VerdictMark
	// VerdictDrop blocks the packet.
	VerdictDrop
)

// String returns the name of a verdict.
func (v Verdict) String() string {
	switch v {
	case VerdictAccept:
		return "accept"
	case VerdictMark:
		return "mark"
	case VerdictDrop:
		return "drop"
	default:
		return "unknown"
	}
}

// Interceptor receives packets from the operating system and applies the
// daemon's verdicts to them.
//
// Every implementation must fail open: if the daemon cannot read a packet or
// cannot answer in time, the packet is let through.
type Interceptor interface {
	// Attach installs whatever the operating system needs.
	Attach(ctx context.Context) error
	// Packets yields the packets the operating system hands over.
	Packets(ctx context.Context) <-chan Packet
	// Verdict applies a decision to a packet.
	Verdict(ctx context.Context, p Packet, v Verdict) error
	// Detach removes whatever Attach installed.
	Detach(ctx context.Context) error
	// Describe explains what is installed, for the doctor command.
	Describe() []string
}

// ErrUnsupported says that a platform cannot intercept packets.
var ErrUnsupported = errors.New("this platform has no packet interceptor")

// FlowRememberer is implemented by interceptors that can remember a flow in
// the operating system's own rules, so that the packets of a flow that was
// already judged do not trouble the daemon again.
type FlowRememberer interface {
	// RememberFlow puts one flow into the fast path.
	RememberFlow(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16) error
}

// Restorer is implemented by interceptors that can put their rules back
// after something else has changed them.
type Restorer interface {
	// Restore reinstalls whatever Attach installed.
	Restore() error
}

// Notifier is implemented by interceptors that can report that the operating
// system removed their rules.
type Notifier interface {
	// Drift reports that the rules were changed underneath the daemon.
	Drift() <-chan error
}

// Coverage is implemented by interceptors that can say whether they see
// every connection the host makes.
//
// A report on a host where the interception is incomplete is narrower than
// the reader may assume, so the interceptor says so itself.
type Coverage interface {
	// Complete reports whether the interception covers the whole host.
	Complete() bool
	// Reason explains why the interception is not complete.
	Reason() string
}

// Refuser is implemented by interceptors that can say whether they are able
// to refuse a connection at all. One that reads copies of the traffic says
// no, whatever the policy asks for, and the daemon says so too instead of
// reporting a mode it cannot carry out.
type Refuser interface {
	// CanRefuse reports whether a connection can be refused.
	CanRefuse() bool
}

// Leaver is implemented by an interceptor that can leave behind what keeps the
// zones that fail closed shut, when the daemon stops for good.
//
// Detach removes everything, which is what a change of mode needs. A daemon
// that is told to stop calls Leave instead, so that a zone which refuses what
// the daemon cannot judge stays closed from then until a daemon runs again, as
// it does when the daemon is killed. Leave does what Detach does in every other
// respect. An interceptor that has nothing to leave behind does not implement
// it, and Detach is used.
type Leaver interface {
	Leave(ctx context.Context) error
}

// Leave stops an interceptor for good, leaving what keeps the zones that fail
// closed shut, where it can.
func Leave(ctx context.Context, i Interceptor) error {
	if l, ok := i.(Leaver); ok {
		return l.Leave(ctx)
	}
	return i.Detach(ctx)
}
