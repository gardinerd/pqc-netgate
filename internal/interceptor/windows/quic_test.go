// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	ip := 20
	if src.Addr().Is6() {
		ip = 40
	}
	out := make([]byte, ip+8+len(payload))
	if ip == 20 {
		out[0], out[9] = 0x45, 17
		copy(out[12:], src.Addr().AsSlice())
		copy(out[16:], dst.Addr().AsSlice())
	} else {
		out[0], out[6] = 0x60, 17
		copy(out[8:], src.Addr().AsSlice())
		copy(out[24:], dst.Addr().AsSlice())
	}
	binary.BigEndian.PutUint16(out[ip:], src.Port())
	binary.BigEndian.PutUint16(out[ip+2:], dst.Port())
	copy(out[ip+8:], payload)
	return out
}

func TestParseDatagram(t *testing.T) {
	for name, ends := range map[string][2]string{
		"IPv4": {"192.0.2.10:51000", "198.51.100.7:443"},
		"IPv6": {"[2001:db8::10]:51000", "[2001:db8::7]:443"},
	} {
		src, dst := netip.MustParseAddrPort(ends[0]), netip.MustParseAddrPort(ends[1])
		d, ok := parseDatagram(udpPacket(src, dst, []byte{0xc0, 7}))
		if !ok || d.src != src || d.dst != dst || string(d.payload) != "\xc0\x07" {
			t.Errorf("%s: got %+v, %v", name, d, ok)
		}
	}
	if _, ok := parseDatagram(ipv4TCP(clientAddr, serverAddr, 1, 2, 3, 0x10, make([]byte, 10))); ok {
		t.Error("a TCP packet was read as a datagram")
	}
}

func TestQUICFilter(t *testing.T) {
	filter := quicFilter([]uint16{443, 8443})
	for _, want := range []string{"udp.DstPort == 443", "udp.SrcPort == 8443", "udp.Payload[0] >= 0x80", "outbound", "inbound"} {
		if !strings.Contains(filter, want) {
			t.Errorf("the filter %q does not say %q", filter, want)
		}
	}
}

func TestADatagramThatIsNotAReadableHandshakeIsSentOn(t *testing.T) {
	f := newHoldFake()
	w := newQUICWatcher(f, []uint16{443})
	raw := udpPacket(netip.MustParseAddrPort("192.0.2.10:51000"), netip.MustParseAddrPort("198.51.100.7:443"), []byte{0xc0, 1, 2, 3})
	if _, judge := w.receive(raw, nil); judge || f.count() != 1 {
		t.Fatalf("judge = %v, sent = %d, want it sent on at once", judge, f.count())
	}
	if _, judge := w.receive([]byte{1, 2}, nil); judge || f.count() != 2 {
		t.Fatal("something that is not a packet was not sent on")
	}
}

// clientInitial is the sample client Initial from RFC 9001 appendix A.2,
// which carries a whole ClientHello for example.com.
func clientInitial(t *testing.T) []byte {
	t.Helper()
	return udpPacket(netip.MustParseAddrPort("192.0.2.10:51000"), netip.MustParseAddrPort("198.51.100.7:443"), rfcClientInitial(t))
}

func TestAQUICHelloIsHeldUntilTheVerdict(t *testing.T) {
	for _, c := range []struct {
		verdict interceptor.Verdict
		sent    int
	}{{interceptor.VerdictAccept, 1}, {interceptor.VerdictMark, 1}, {interceptor.VerdictDrop, 0}} {
		f := newHoldFake()
		w := newQUICWatcher(f, []uint16{443})
		p, judge := w.receive(clientInitial(t), nil)
		if !judge || f.count() != 0 {
			t.Fatalf("judge = %v, sent = %d, want the hello held for a verdict", judge, f.count())
		}
		if p.Transport != "quic" || p.Direction != interceptor.Outbound || p.DstPort != 443 || p.Payload[0] != 0x16 || p.Payload[5] != 1 {
			t.Fatalf("the daemon was handed %+v", p)
		}
		i := New(Options{})
		i.setQUIC(w)
		if err := i.Verdict(t.Context(), p, c.verdict); err != nil {
			t.Fatal(err)
		}
		if f.count() != c.sent {
			t.Errorf("after %v, %d datagrams were sent, want %d", c.verdict, f.count(), c.sent)
		}
	}
}

func TestAQUICHelloWithNoVerdictIsReleased(t *testing.T) {
	f := newHoldFake()
	w := newQUICWatcher(f, []uint16{443})
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.receive(clientInitial(t), nil)
	now = now.Add(3 * time.Second)
	if w.healthy() {
		t.Error("a datagram that was never released does not count as a stall")
	}
	w.sweep()
	if f.count() != 1 || !w.healthy() {
		t.Fatalf("sent = %d, healthy = %v, want the hello let through", f.count(), w.healthy())
	}
}

func TestStoppingReleasesHeldQUIC(t *testing.T) {
	f := newHoldFake()
	w := newQUICWatcher(f, []uint16{443})
	w.receive(clientInitial(t), nil)
	w.stop()
	if f.count() != 1 {
		t.Fatalf("%d datagrams were sent on stopping, want the held one", f.count())
	}
}

func TestAStuckQUICReadLoopIsUnhealthy(t *testing.T) {
	w := newQUICWatcher(newHoldFake(), []uint16{443})
	w.setBusy(time.Now().Add(-time.Minute))
	if w.healthy() {
		t.Fatal("a read loop that is stuck does not count as a stall")
	}
}

func TestAHoldingDaemonHoldsQUICToo(t *testing.T) {
	d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
	i := New(Options{})
	if err := i.attachTo(d); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	q := i.quicWatcher()
	if q == nil {
		t.Fatal("no QUIC handle was opened")
	}
	if _, only := q.session.(sniffed); only {
		t.Fatal("the daemon holds TCP hellos and only reads QUIC ones")
	}
}

func TestAnObservingDaemonOnlyReadsQUIC(t *testing.T) {
	d := &wiredDiverter{reads: [][][]byte{nil, nil, nil}, hold: newHoldFake()}
	i := New(Options{ObserveOnly: true})
	if err := i.attachTo(d); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	q := i.quicWatcher()
	if q == nil {
		t.Fatal("no QUIC handle was opened")
	}
	if _, only := q.session.(sniffed); !only {
		t.Fatal("a daemon that was asked only to observe holds QUIC packets")
	}
}

func TestAQUICHelloWithNoVerdictIsDroppedInAStrictZone(t *testing.T) {
	f := newHoldFake()
	w := newQUICWatcher(f, []uint16{443})
	w.strict = func(a netip.Addr) bool { return a == netip.MustParseAddr("198.51.100.7") }
	now := time.Unix(1000, 0)
	w.now = func() time.Time { return now }
	w.receive(clientInitial(t), nil)
	now = now.Add(3 * time.Second)
	w.sweep()
	if f.count() != 0 {
		t.Fatalf("%d datagrams were sent, want the hello of a zone that refuses what it cannot judge dropped", f.count())
	}
}

func TestStoppingDropsHeldQUICOfAStrictZone(t *testing.T) {
	f := newHoldFake()
	w := newQUICWatcher(f, []uint16{443})
	w.strict = func(netip.Addr) bool { return true }
	w.receive(clientInitial(t), nil)
	w.stop()
	if f.count() != 0 {
		t.Fatalf("%d datagrams were sent on stopping, want none", f.count())
	}
}
