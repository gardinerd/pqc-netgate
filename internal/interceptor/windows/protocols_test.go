// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
)

// wire builds the IPv4 packets of one connection and keeps its sequence numbers.
type wire struct {
	t                    *testing.T
	i                    *Interceptor
	port                 uint16
	clientSeq, serverSeq uint32
}

func newWire(t *testing.T, protocol string, port uint16) *wire {
	i := New(Options{ObserveOnly: true})
	ports := interceptor.DefaultPorts()
	ports.Protocols = map[string][]uint16{protocol: {port}}
	if err := i.SetPorts(ports); err != nil {
		t.Fatal(err)
	}
	return &wire{t: t, i: i, port: port, clientSeq: 1000, serverSeq: 5000}
}

func (w *wire) send(direction interceptor.Direction, payload []byte) []interceptor.Packet {
	src, dst := [4]byte{192, 0, 2, 1}, [4]byte{198, 51, 100, 1}
	srcPort, dstPort, seq := uint16(40000), w.port, &w.clientSeq
	if direction == interceptor.Inbound {
		src, dst, srcPort, dstPort, seq = dst, src, dstPort, srcPort, &w.serverSeq
	}
	raw := make([]byte, 40, 40+len(payload))
	raw[0], raw[9] = 0x45, protocolTCP
	binary.BigEndian.PutUint16(raw[2:], uint16(40+len(payload)))
	copy(raw[12:], src[:])
	copy(raw[16:], dst[:])
	binary.BigEndian.PutUint16(raw[20:], srcPort)
	binary.BigEndian.PutUint16(raw[22:], dstPort)
	binary.BigEndian.PutUint32(raw[24:], *seq)
	raw[32] = 5 << 4
	*seq += uint32(len(payload))
	return w.i.process(direction, append(raw, payload...))
}

func TestAnSSHKeyExchangeIsReadFromTheCopies(t *testing.T) {
	w := newWire(t, interceptor.ProtocolSSH, 22)
	kexinit := func(methods string) []byte {
		payload := append([]byte{20}, make([]byte, 16)...)
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(methods)))
		payload = append(payload, methods...)
		packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+4))
		return append(append(append(packet, 4), payload...), 0, 0, 0, 0)
	}
	banner := []byte("SSH-2.0-OpenSSH_9.9\r\n")
	var found []interceptor.Packet
	found = append(found, w.send(interceptor.Outbound, banner)...)
	found = append(found, w.send(interceptor.Inbound, banner)...)
	found = append(found, w.send(interceptor.Outbound, kexinit("curve25519-sha256"))...)
	found = append(found, w.send(interceptor.Inbound, kexinit("sntrup761x25519-sha512,curve25519-sha256"))...)
	if len(found) == 0 {
		t.Fatal("nothing was handed over for a whole key exchange")
	}
	for _, p := range found {
		if p.Finding == nil || p.Protocol != interceptor.ProtocolSSH {
			t.Fatalf("not an SSH finding: %+v", p)
		}
		if !p.Passive || p.Handle != nil {
			t.Fatalf("a finding read from a copy was handed over as one that can be refused: %+v", p)
		}
	}
}

func TestTheHelloAfterAnSMTPUpgradeIsRead(t *testing.T) {
	w := newWire(t, interceptor.ProtocolSMTP, 25)
	w.send(interceptor.Inbound, []byte("220 mail ESMTP\r\n"))
	w.send(interceptor.Outbound, []byte("EHLO test\r\n"))
	w.send(interceptor.Inbound, []byte("250-mail\r\n250 STARTTLS\r\n"))
	w.send(interceptor.Outbound, []byte("STARTTLS\r\n"))
	w.send(interceptor.Inbound, []byte("220 go ahead\r\n"))
	body := []byte{handshakeClientHello, 0, 0, 4, 3, 3, 0, 0}
	record := append([]byte{0x16, 3, 1, 0, byte(len(body))}, body...)
	found := w.send(interceptor.Outbound, record)
	if len(found) != 1 {
		t.Fatalf("got %d packets for the ClientHello, want 1: %+v", len(found), found)
	}
	p := found[0]
	if p.Finding != nil || len(p.Payload) == 0 || p.Protocol != interceptor.ProtocolSMTP {
		t.Fatalf("want a TLS hello labelled smtp, got %+v", p)
	}
	if p.Passive {
		t.Fatal("the hello after an upgrade can be held, so it must not be marked passive")
	}
}

func TestCleartextOnAProtocolPortIsNotTakenForTLS(t *testing.T) {
	w := newWire(t, interceptor.ProtocolSMTP, 25)
	w.send(interceptor.Inbound, []byte("220 mail ESMTP\r\n"))
	for _, p := range w.send(interceptor.Outbound, []byte("EHLO test\r\n")) {
		if p.Finding == nil {
			t.Fatalf("cleartext was handed over as a TLS message: %+v", p)
		}
	}
	if len(w.i.streams.streams) != 0 {
		t.Fatal("cleartext was put into the TLS reassembler")
	}
}

// Nothing read from a copy can be refused, so its verdict is known at once. A
// finding that was left unresolved would have the tracker treat what the
// client sends next as running ahead of a verdict.
func TestAFindingFromACopyLeavesNoVerdictOutstanding(t *testing.T) {
	w := newWire(t, interceptor.ProtocolSSH, 22)
	methods := "curve25519-sha256"
	payload := append([]byte{20}, make([]byte, 16)...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(methods)))
	payload = append(payload, methods...)
	kexinit := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+6))
	kexinit = append(append(append(kexinit, 6), payload...), make([]byte, 6)...)

	opening := append([]byte("SSH-2.0-OpenSSH_9.9\r\n"), kexinit...)
	if got := w.send(interceptor.Outbound, opening); len(got) != 1 || got[0].Finding == nil {
		t.Fatalf("the client's key exchange was not read: %+v", got)
	}
	action, _ := w.i.protos.Segment(interceptor.ProtocolSSH, protoinspect.Segment{
		FromClient: true,
		Client:     netip.MustParseAddrPort("192.0.2.1:40000"),
		Server:     netip.MustParseAddrPort("198.51.100.1:22"),
		Seq:        w.clientSeq,
		Payload:    []byte("ecdh init"),
	}, time.Now())
	if action == protoinspect.Drop {
		t.Fatal("the tracker is still waiting for a verdict on a finding read from a copy")
	}
}
