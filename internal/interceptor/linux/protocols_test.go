// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/quic"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
)

// session feeds an interceptor the segments of one connection and records
// what it answers the kernel.
type session struct {
	t                    *testing.T
	i                    *Interceptor
	sent                 []netlink.Message
	id                   uint32
	port                 uint16
	clientSeq, serverSeq uint32
	now                  time.Time
}

func newSession(t *testing.T, protocol string, port uint16) *session {
	s := &session{t: t, i: New(Options{}), port: port, clientSeq: 1000, serverSeq: 9000, now: time.Now()}
	s.i.ports = interceptor.Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{protocol: {port}}}
	s.i.queue = &queue{number: 4200, conn: nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		s.sent = append(s.sent, req...)
		return nil, nil
	})}
	return s
}

func (s *session) packet(direction interceptor.Direction, seq uint32, data string) *packet {
	s.id++
	client, server := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.7")
	p := &packet{id: s.id, direction: direction, seq: seq, tcpPayload: []byte(data),
		src: client, srcPort: 40000, dst: server, dstPort: s.port}
	if direction == interceptor.Inbound {
		p.src, p.srcPort, p.dst, p.dstPort = server, s.port, client, 40000
	}
	return p
}

func (s *session) client(data string) (bool, *interceptor.Packet) {
	seq := s.clientSeq
	s.clientSeq += uint32(len(data))
	return s.handle(s.packet(interceptor.Outbound, seq, data))
}

func (s *session) server(data string) (bool, *interceptor.Packet) {
	seq := s.serverSeq
	s.serverSeq += uint32(len(data))
	return s.handle(s.packet(interceptor.Inbound, seq, data))
}

func (s *session) handle(p *packet) (bool, *interceptor.Packet) {
	s.sent = nil
	_, handled, finding := s.i.protocolSegment(p, s.now)
	return handled, finding
}

// answered checks the single verdict the last step sent to the kernel.
func (s *session) answered(want string) {
	s.t.Helper()
	if len(s.sent) != 1 {
		s.t.Fatalf("%d verdicts were sent, want one %s", len(s.sent), want)
	}
	attrs, err := parseAttributes(s.sent[0].Data[4:])
	if err != nil {
		s.t.Fatal(err)
	}
	got := "drop"
	if decisionOf(attrs) == verdictAccept {
		got = "accept"
		if mark := attrs[attrMark]; len(mark) == 4 && binary.BigEndian.Uint32(mark) == doneMark {
			got = "mark"
		}
	}
	if got != want {
		s.t.Fatalf("the kernel was told %s, want %s", got, want)
	}
}

func (s *session) decide(p *interceptor.Packet, v interceptor.Verdict) {
	s.t.Helper()
	if p == nil {
		s.t.Fatal("there was nothing to judge")
	}
	s.sent = nil
	if err := s.i.Verdict(context.Background(), *p, v); err != nil {
		s.t.Fatal(err)
	}
}

func sshKexinit(methods string) string {
	payload := append([]byte{20}, make([]byte, 16)...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(methods)))
	payload = append(payload, methods...)
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+6))
	out = append(out, 6)
	out = append(out, payload...)
	return string(append(out, make([]byte, 6)...))
}

const sshBanner = "SSH-2.0-OpenSSH_9.2\r\n"

// upToTheClientsKexinit plays an SSH connection in which the server speaks
// first, up to the client's KEXINIT, which is returned for a verdict. From
// here the client needs nothing more from the server to carry on.
func upToTheClientsKexinit(s *session) *interceptor.Packet {
	s.t.Helper()
	_, fromServer := s.server(sshBanner + sshKexinit("curve25519-sha256"))
	s.decide(fromServer, interceptor.VerdictAccept)
	s.answered("accept")
	s.client(sshBanner)
	s.answered("accept")
	_, fromClient := s.client(sshKexinit("curve25519-sha256"))
	if fromClient == nil || fromClient.Protocol != interceptor.ProtocolSSH || fromClient.Finding == nil {
		s.t.Fatalf("the client's KEXINIT was not handed over for a verdict: %+v", fromClient)
	}
	if len(s.sent) != 0 {
		s.t.Fatal("the kernel was answered before there was a verdict")
	}
	return fromClient
}

func TestARefusedSSHConnectionNeverReachesTheFastPath(t *testing.T) {
	s := newSession(t, interceptor.ProtocolSSH, 22)
	hello := upToTheClientsKexinit(s)
	helloSeq := s.clientSeq - uint32(len(sshKexinit("curve25519-sha256")))
	next := s.clientSeq

	s.handle(s.packet(interceptor.Outbound, next, "ecdh init"))
	s.answered("drop")

	s.decide(hello, interceptor.VerdictDrop)
	s.answered("drop")

	s.handle(s.packet(interceptor.Outbound, next, "ecdh init"))
	s.answered("drop")
	s.handle(s.packet(interceptor.Outbound, helloSeq, sshKexinit("curve25519-sha256")))
	s.answered("drop")
	s.server("ecdh reply")
	s.answered("drop")

	// And long after the time a verdict is waited for.
	s.now = s.now.Add(time.Minute)
	s.handle(s.packet(interceptor.Outbound, next, "ecdh init"))
	s.answered("drop")
}

func TestAnAllowedSSHConnectionReachesTheFastPath(t *testing.T) {
	s := newSession(t, interceptor.ProtocolSSH, 22)
	hello := upToTheClientsKexinit(s)
	s.decide(hello, interceptor.VerdictAccept)
	s.answered("accept")
	s.client("ecdh init")
	s.answered("mark")
}

func TestARefusalOfTheServersMessageIsRememberedToo(t *testing.T) {
	s := newSession(t, interceptor.ProtocolSSH, 22)
	_, fromServer := s.server(sshBanner + sshKexinit("curve25519-sha256"))
	s.decide(fromServer, interceptor.VerdictDrop)
	s.client(sshBanner)
	s.answered("drop")
}

func TestAStrippedUpgradeStaysRefused(t *testing.T) {
	s := newSession(t, interceptor.ProtocolSMTP, 25)
	s.server("220 mail ready\r\n")
	s.client("EHLO me\r\n")
	s.server("250 mail\r\n")
	_, plaintext := s.client("AUTH PLAIN AGEAYg==\r\n")
	s.decide(plaintext, interceptor.VerdictDrop)
	s.client("MAIL FROM:<a@example>\r\n")
	s.answered("drop")
}

func TestTLSAfterAnUpgradeIsLeftToTheTLSPath(t *testing.T) {
	s := newSession(t, interceptor.ProtocolSMTP, 25)
	s.server("220 mail ready\r\n")
	s.client("EHLO me\r\n")
	s.server("250-mail\r\n250 STARTTLS\r\n")
	s.client("STARTTLS\r\n")
	_, goAhead := s.server("220 go ahead\r\n")
	s.decide(goAhead, interceptor.VerdictAccept)
	if handled, finding := s.client("\x16\x03\x01rest"); handled || finding != nil || len(s.sent) != 0 {
		t.Fatalf("handled=%v finding=%+v verdicts=%d, want the segment untouched", handled, finding, len(s.sent))
	}
}

func TestAPortWithNoProtocolIsLeftToTheTLSPath(t *testing.T) {
	s := newSession(t, interceptor.ProtocolSSH, 22)
	p := s.packet(interceptor.Outbound, 1, "anything")
	p.dstPort = 443
	if handled, finding := s.handle(p); handled || finding != nil || len(s.sent) != 0 {
		t.Fatal("a segment to a TLS port was taken by the protocol path")
	}
}

func TestVerdictsThatCannotBeApplied(t *testing.T) {
	if err := New(Options{}).Verdict(context.Background(), interceptor.Packet{}, interceptor.VerdictAccept); err == nil {
		t.Error("a verdict was accepted by an interceptor that is not attached")
	}
	s := newSession(t, interceptor.ProtocolSSH, 22)
	if err := s.i.Verdict(context.Background(), interceptor.Packet{}, interceptor.VerdictAccept); err == nil {
		t.Error("a verdict was accepted for a packet with no handle")
	}
}

// helloDecoder stands in for Initial decryption: a datagram that starts with
// 'c' carries a whole ClientHello, one that starts with 's' a whole
// ServerHello, and anything else carries nothing.
type helloDecoder struct{}

func (helloDecoder) Decode(datagram, known []byte, fromClient bool) ([]quic.Chunk, []byte) {
	switch {
	case fromClient && datagram[0] == 'c':
		return []quic.Chunk{{Data: []byte{1, 0, 0, 2, 3, 3}}}, []byte{1, 2, 3, 4}
	case !fromClient && datagram[0] == 's':
		return []quic.Chunk{{Data: []byte{2, 0, 0, 2, 3, 3}}}, nil
	}
	return nil, nil
}

func newQUICSession(t *testing.T) (*session, func(interceptor.Direction, string) *interceptor.Packet) {
	s := newSession(t, interceptor.ProtocolSSH, 22)
	s.i.quic = quic.NewTrackerWith(helloDecoder{})
	s.port = 443
	return s, func(direction interceptor.Direction, data string) *interceptor.Packet {
		p := s.packet(direction, 0, "")
		p.udp, p.udpPayload = true, []byte(data)
		s.sent = nil
		if out, judge := s.i.quicPacket(p, s.now); judge {
			return &out
		}
		return nil
	}
}

func TestAQUICHelloWaitsForItsVerdict(t *testing.T) {
	s, datagram := newQUICSession(t)
	hello := datagram(interceptor.Outbound, "client hello")
	if hello == nil || hello.Transport != interceptor.TransportQUIC || len(hello.Payload) == 0 {
		t.Fatalf("the ClientHello was not handed over: %+v", hello)
	}
	if len(s.sent) != 0 {
		t.Fatal("the kernel was answered before there was a verdict")
	}
	s.decide(hello, interceptor.VerdictAccept)
	s.answered("accept")

	answer := datagram(interceptor.Inbound, "server hello")
	if answer == nil || answer.Direction != interceptor.Inbound {
		t.Fatalf("the ServerHello was not handed over: %+v", answer)
	}
	s.decide(answer, interceptor.VerdictAccept)
	s.answered("accept")

	datagram(interceptor.Outbound, "later")
	s.answered("accept")
}

func TestARefusedQUICConnectionStaysRefused(t *testing.T) {
	s, datagram := newQUICSession(t)
	s.decide(datagram(interceptor.Outbound, "client hello"), interceptor.VerdictDrop)
	s.answered("drop")
	datagram(interceptor.Outbound, "later")
	s.answered("drop")
	datagram(interceptor.Inbound, "server hello")
	s.answered("drop")
}

func TestADatagramOfNoKnownConnectionPasses(t *testing.T) {
	s, datagram := newQUICSession(t)
	if datagram(interceptor.Inbound, "stray") != nil {
		t.Fatal("a stray datagram was handed over for a verdict")
	}
	s.answered("accept")
}
