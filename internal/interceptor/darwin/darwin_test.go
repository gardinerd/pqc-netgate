// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package darwin

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/quic"
)

var (
	host   = netip.MustParseAddr("192.0.2.10")
	server = netip.MustParseAddr("203.0.113.7")
)

// ipv4 builds an IPv4 packet that carries a TCP segment or a UDP datagram.
func ipv4(src, dst netip.Addr, udp bool, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	var transport []byte
	proto := byte(protocolTCP)
	if udp {
		proto = protocolUDP
		transport = make([]byte, 8)
		binary.BigEndian.PutUint16(transport[4:], uint16(8+len(payload)))
	} else {
		transport = make([]byte, 20)
		binary.BigEndian.PutUint32(transport[4:], seq)
		transport[12] = 0x50
	}
	binary.BigEndian.PutUint16(transport[0:], srcPort)
	binary.BigEndian.PutUint16(transport[2:], dstPort)
	header := make([]byte, 20)
	header[0], header[9] = 0x45, proto
	binary.BigEndian.PutUint16(header[2:], uint16(20+len(transport)+len(payload)))
	s, d := src.As4(), dst.As4()
	copy(header[12:], s[:])
	copy(header[16:], d[:])
	return append(append(header, transport...), payload...)
}

func ipv6(src, dst netip.Addr, srcPort, dstPort uint16, seq uint32, payload []byte) []byte {
	header := make([]byte, 40)
	header[0], header[6] = 0x60, protocolTCP
	binary.BigEndian.PutUint16(header[4:], uint16(20+len(payload)))
	s, d := src.As16(), dst.As16()
	copy(header[8:], s[:])
	copy(header[24:], d[:])
	transport := make([]byte, 20)
	binary.BigEndian.PutUint16(transport[0:], srcPort)
	binary.BigEndian.PutUint16(transport[2:], dstPort)
	binary.BigEndian.PutUint32(transport[4:], seq)
	transport[12] = 0x50
	return append(append(header, transport...), payload...)
}

func ethernet(ethertype uint16, ip []byte) []byte {
	out := make([]byte, 14)
	binary.BigEndian.PutUint16(out[12:], ethertype)
	return append(out, ip...)
}

func null(ip []byte) []byte { return append([]byte{2, 0, 0, 0}, ip...) }

// record is a TLS handshake record whose body is n bytes.
func record(n int) []byte {
	out := []byte{recordHandshake, 3, 1, byte(n >> 8), byte(n)}
	body := make([]byte, n)
	body[0] = 1
	return append(out, body...)
}

func TestTheLinkHeaderIsTakenOff(t *testing.T) {
	ip := ipv4(host, server, false, 40000, 443, 1, []byte("x"))
	for _, c := range []struct {
		name  string
		link  int
		frame []byte
		want  bool
	}{
		{"ethernet ipv4", linkEthernet, ethernet(0x0800, ip), true},
		{"ethernet ipv6", linkEthernet, ethernet(0x86dd, ip), true},
		{"ethernet with a tag", linkEthernet, append(append(make([]byte, 12), 0x81, 0x00, 0, 1, 0x08, 0x00), ip...), true},
		{"ethernet arp", linkEthernet, ethernet(0x0806, ip), false},
		{"ethernet tagged arp", linkEthernet, append(append(make([]byte, 12), 0x81, 0x00, 0, 1, 0x08, 0x06), ip...), false},
		{"ethernet too short", linkEthernet, make([]byte, 10), false},
		{"tag too short", linkEthernet, append(make([]byte, 12), 0x81, 0x00, 0), false},
		{"tunnel", linkNull, null(ip), true},
		{"raw", linkRaw, ip, true},
		{"empty after the header", linkNull, []byte{2, 0, 0, 0}, false},
		{"a link type that is not read", 105, ip, false},
	} {
		got, err := ipPacket(c.link, c.frame)
		if (err == nil) != c.want {
			t.Errorf("%s: error %v, want ok=%v", c.name, err, c.want)
			continue
		}
		if c.want && string(got) != string(ip) {
			t.Errorf("%s: the IP packet was not found", c.name)
		}
	}
	if _, ok := linkHeaderLength(999); ok {
		t.Error("an unknown link type has a header length")
	}
}

func TestThePacketIsReadDownToThePayload(t *testing.T) {
	p, err := parsePacket(ipv4(host, server, false, 40000, 443, 77, []byte("hello")))
	if err != nil || p.src != host || p.dst != server || p.srcPort != 40000 || p.dstPort != 443 || p.seq != 77 || string(p.payload) != "hello" || p.udp {
		t.Fatalf("the TCP segment was read wrong: %+v, %v", p, err)
	}
	p, err = parsePacket(ipv4(host, server, true, 50000, 443, 0, []byte("dgram")))
	if err != nil || !p.udp || string(p.payload) != "dgram" {
		t.Fatalf("the UDP datagram was read wrong: %+v, %v", p, err)
	}
	// A frame padded to the minimum length carries bytes that are not the packet.
	padded := append(ipv4(host, server, true, 50000, 443, 0, []byte("dgram")), make([]byte, 12)...)
	if p, err = parsePacket(padded); err != nil || string(p.payload) != "dgram" {
		t.Fatalf("the padding was read as payload: %q, %v", p.payload, err)
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	p, err = parsePacket(ipv6(v6, v6, 40000, 443, 5, []byte("six")))
	if err != nil || p.src != v6 || string(p.payload) != "six" || p.seq != 5 {
		t.Fatalf("the IPv6 segment was read wrong: %+v, %v", p, err)
	}
}

func TestPacketsThatAreNotReadAreRefusedPlainly(t *testing.T) {
	good := ipv4(host, server, false, 1, 443, 1, nil)
	fragment := slicesClone(good)
	fragment[6] = 0x00
	fragment[7] = 0x08
	badHeader := slicesClone(good)
	badHeader[0] = 0x43
	icmp := slicesClone(good)
	icmp[9] = 1
	shortTCP := slicesClone(good)[:30]
	badTCP := slicesClone(good)
	badTCP[20+12] = 0x10
	shortUDP := ipv4(host, server, true, 1, 443, 0, nil)[:24]
	v6 := ipv6(host.Next().Next(), host, 1, 443, 1, nil)
	for name, raw := range map[string][]byte{
		"empty":         nil,
		"not ip":        {0x10, 0, 0},
		"short ipv4":    good[:10],
		"bad header":    badHeader,
		"fragment":      fragment,
		"icmp":          icmp,
		"short tcp":     shortTCP,
		"bad tcp":       badTCP,
		"short udp":     shortUDP,
		"short ipv6":    v6[:30],
		"ipv6 no tcp":   append(append([]byte{}, v6[:6]...), append([]byte{58}, v6[7:]...)...),
		"ipv6 fragment": append(append([]byte{}, v6[:6]...), append([]byte{44}, v6[7:]...)...),
	} {
		if _, err := parsePacket(raw); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

func TestAnIPv6ExtensionHeaderIsSkipped(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::1")
	plain := ipv6(v6, v6, 1, 443, 9, []byte("data"))
	// A hop-by-hop header of eight bytes between the IP header and the segment.
	with := append(append([]byte{}, plain[:40]...), append([]byte{protocolTCP, 0, 0, 0, 0, 0, 0, 0}, plain[40:]...)...)
	with[6] = 0
	binary.BigEndian.PutUint16(with[4:], binary.BigEndian.Uint16(with[4:])+8)
	p, err := parsePacket(with)
	if err != nil || string(p.payload) != "data" || p.dstPort != 443 {
		t.Fatalf("the segment behind an extension header was not found: %+v, %v", p, err)
	}
	truncated := append(append([]byte{}, plain[:40]...), 0)
	truncated[6] = 0
	if _, err := parsePacket(truncated); err == nil {
		t.Error("a truncated extension header was read")
	}
	long := append(append([]byte{}, plain[:40]...), protocolTCP, 200)
	long[6] = 0
	if _, err := parsePacket(long); err == nil {
		t.Error("an extension header longer than the packet was read")
	}
}

func TestTheCaptureFilterKeepsOnlyInspectedPorts(t *testing.T) {
	ports := []uint16{443, 8443, 22}
	for _, link := range []int{linkNull, linkEthernet, linkRaw} {
		offset, _ := linkHeaderLength(link)
		vm, err := bpf.NewVM(captureFilter(ports, uint32(offset)))
		if err != nil {
			t.Fatal(err)
		}
		wrap := func(ip []byte) []byte {
			switch link {
			case linkNull:
				return null(ip)
			case linkEthernet:
				return ethernet(0x0800, ip)
			}
			return ip
		}
		v6 := netip.MustParseAddr("2001:db8::1")
		wrapV6 := func(ip []byte) []byte {
			if link == linkEthernet {
				return ethernet(0x86dd, ip)
			}
			return wrap(ip)
		}
		icmp := ipv4(host, server, false, 443, 443, 0, nil)
		icmp[9] = 1
		for _, c := range []struct {
			name   string
			packet []byte
			want   bool
		}{
			{"tcp to 443", wrap(ipv4(host, server, false, 40000, 443, 1, nil)), true},
			{"tcp from 443", wrap(ipv4(server, host, false, 443, 40000, 1, nil)), true},
			{"udp to 443", wrap(ipv4(host, server, true, 40000, 443, 0, nil)), true},
			{"tcp to 22", wrap(ipv4(host, server, false, 40000, 22, 1, nil)), true},
			{"tcp to 80", wrap(ipv4(host, server, false, 40000, 80, 1, nil)), false},
			{"icmp", wrap(icmp), false},
			{"ipv6 to 8443", wrapV6(ipv6(v6, v6, 40000, 8443, 1, nil)), true},
			{"ipv6 to 80", wrapV6(ipv6(v6, v6, 40000, 80, 1, nil)), false},
			{"not ip", wrap([]byte{0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43}), false},
		} {
			n, err := vm.Run(c.packet)
			if err != nil {
				t.Fatalf("link %d, %s: %v", link, c.name, err)
			}
			if (n > 0) != c.want {
				t.Errorf("link %d, %s: kept %d bytes, want kept=%v", link, c.name, n, c.want)
			}
		}
	}
}

// fakeCapture stands in for the operating system.
type fakeCapture struct {
	mu      sync.Mutex
	frames  chan frame
	startAt error
	ports   []uint16
	stopped bool
	reading []string
	failed  []string
}

func newFake() *fakeCapture { return &fakeCapture{frames: make(chan frame, 64)} }

func (f *fakeCapture) start(_ context.Context, ports []uint16) (<-chan frame, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startAt != nil {
		return nil, f.startAt
	}
	f.ports = ports
	return f.frames, nil
}
func (f *fakeCapture) setPorts(p []uint16) error { f.ports = p; return nil }
func (f *fakeCapture) stop() error               { f.stopped = true; return nil }
func (f *fakeCapture) status() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reading, f.failed
}

// run starts a monitor on a fake capture and returns what it yields.
func run(t *testing.T, opts Options) (*Monitor, *fakeCapture, <-chan interceptor.Packet) {
	t.Helper()
	fake := newFake()
	m := newMonitor(fake, opts)
	m.locals = func() map[netip.Addr]struct{} { return map[netip.Addr]struct{}{host: {}} }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := m.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	return m, fake, m.Packets(ctx)
}

func next(t *testing.T, ch <-chan interceptor.Packet) interceptor.Packet {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(2 * time.Second):
		t.Fatal("no packet arrived")
	}
	return interceptor.Packet{}
}

func none(t *testing.T, ch <-chan interceptor.Packet) {
	t.Helper()
	select {
	case p := <-ch:
		t.Fatalf("an unexpected packet arrived: %+v", p)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestAWholeHelloIsHandedOverAsACopy(t *testing.T) {
	_, fake, packets := run(t, Options{})
	hello := record(200)
	fake.frames <- frame{link: linkEthernet, data: ethernet(0x0800, ipv4(host, server, false, 40000, 443, 1, hello))}
	p := next(t, packets)
	if p.Direction != interceptor.Outbound || p.DstIP != server || p.DstPort != 443 || p.SrcPort != 40000 {
		t.Errorf("the packet was described wrong: %+v", p)
	}
	if !p.Passive {
		t.Error("a message read from a copy was not marked passive, so it could be taken for one that can be refused")
	}
	if string(p.Payload) != string(hello) {
		t.Error("the hello was not handed over whole")
	}
}

func TestAnAnswerFromTheServerIsInbound(t *testing.T) {
	_, fake, packets := run(t, Options{})
	fake.frames <- frame{link: linkNull, data: null(ipv4(server, host, false, 443, 40000, 1, record(90)))}
	if p := next(t, packets); p.Direction != interceptor.Inbound || p.SrcPort != 443 {
		t.Errorf("the server's message was not inbound: %+v", p)
	}
}

func TestAHelloInSeveralSegmentsIsPutTogether(t *testing.T) {
	_, fake, packets := run(t, Options{})
	hello := record(2000)
	first, second, third := hello[:700], hello[700:1500], hello[1500:]
	send := func(seq uint32, b []byte) {
		fake.frames <- frame{link: linkRaw, data: ipv4(host, server, false, 40000, 443, seq, b)}
	}
	send(1, first)
	none(t, packets)
	send(701, second)
	none(t, packets)
	send(1501, third)
	if p := next(t, packets); string(p.Payload) != string(hello) {
		t.Errorf("the hello was put together wrong: %d bytes", len(p.Payload))
	}
}

func TestSegmentsThatDoNotFitAreDropped(t *testing.T) {
	m, fake, packets := run(t, Options{})
	hello := record(2000)
	send := func(seq uint32, b []byte) {
		fake.frames <- frame{link: linkRaw, data: ipv4(host, server, false, 40000, 443, seq, b)}
	}
	send(1, hello[:700])
	send(9999, hello[700:1500]) // not the next byte
	send(701, hello[1500:])     // the attempt is over
	none(t, packets)
	if m.reasm.size() != 0 {
		t.Error("a broken hello is still kept")
	}
	// A hello that never finishes is forgotten.
	send(1, hello[:700])
	time.Sleep(50 * time.Millisecond)
	m.reasm.expire(time.Now().Add(2 * helloHold))
	if m.reasm.size() != 0 {
		t.Error("a hello that waited too long is still kept")
	}
	// A segment with no data, and a record that is not a handshake, start nothing.
	send(1, nil)
	send(1, []byte{23, 3, 3, 0, 5, 1, 2, 3, 4, 5})
	none(t, packets)
}

func TestTheNumberOfHellosKeptIsBounded(t *testing.T) {
	r := newReassembler()
	now := time.Now()
	for n := 0; n < maxHelloFlows+10; n++ {
		p := packet{src: host, dst: server, srcPort: uint16(1000 + n), dstPort: 443, seq: 1, payload: record(2000)[:700]}
		r.add(&p, now)
	}
	if r.size() != maxHelloFlows {
		t.Errorf("%d hellos are kept, the limit is %d", r.size(), maxHelloFlows)
	}
	big := packet{src: host, dst: server, srcPort: 1, dstPort: 443, seq: 1, payload: record(2000)[:700]}
	r.add(&big, now)
	huge := packet{src: host, dst: server, srcPort: 1, dstPort: 443, seq: 701, payload: make([]byte, maxHelloBytes)}
	if _, ok := r.add(&huge, now); ok {
		t.Error("a hello longer than a record can be was accepted")
	}
}

func TestOtherPortsAndOtherFramesAreIgnored(t *testing.T) {
	_, fake, packets := run(t, Options{})
	fake.frames <- frame{link: linkRaw, data: ipv4(host, server, false, 40000, 80, 1, record(50))}
	fake.frames <- frame{link: linkEthernet, data: ethernet(0x0806, []byte("arp"))}
	fake.frames <- frame{link: 999, data: []byte("x")}
	fake.frames <- frame{link: linkRaw, data: []byte{0x10}}
	fake.frames <- frame{link: linkRaw, data: ipv4(host, server, false, 40000, 443, 1, nil)}
	none(t, packets)
}

func TestSSHIsFollowedOnItsPort(t *testing.T) {
	m, fake, packets := run(t, Options{})
	if err := m.SetPorts(interceptor.Ports{TLS: []uint16{443}, Protocols: map[string][]uint16{interceptor.ProtocolSSH: {22}}}); err != nil {
		t.Fatal(err)
	}
	if !contains(fake.ports, 22) {
		t.Errorf("the capture was not given the SSH port: %v", fake.ports)
	}
	kex := func(methods string) []byte {
		payload := append([]byte{20}, make([]byte, 16)...)
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(methods)))
		payload = append(payload, methods...)
		out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+6))
		out = append(out, 6)
		out = append(out, payload...)
		return append(out, make([]byte, 6)...)
	}
	banner := []byte("SSH-2.0-OpenSSH_9.2\r\n")
	send := func(src, dst netip.Addr, sp, dp uint16, seq uint32, b []byte) {
		fake.frames <- frame{link: linkRaw, data: ipv4(src, dst, false, sp, dp, seq, b)}
	}
	send(server, host, 22, 40000, 1, append(append([]byte{}, banner...), kex("curve25519-sha256")...))
	send(host, server, 40000, 22, 1, banner)
	send(host, server, 40000, 22, 1+uint32(len(banner)), kex("curve25519-sha256"))
	var found bool
	for n := 0; n < 2 && !found; n++ {
		select {
		case p := <-packets:
			found = p.Protocol == interceptor.ProtocolSSH && p.Finding != nil && p.Passive
		case <-time.After(time.Second):
		}
	}
	if !found {
		t.Fatal("the SSH key exchange was not handed over")
	}
}

func contains(list []uint16, port uint16) bool {
	for _, p := range list {
		if p == port {
			return true
		}
	}
	return false
}

// helloDecoder stands in for the decryption of a QUIC Initial: a datagram
// that starts with 'c' holds a ClientHello.
type helloDecoder struct{}

func (helloDecoder) Decode(datagram, known []byte, fromClient bool) ([]quic.Chunk, []byte) {
	if fromClient && datagram[0] == 'c' {
		return []quic.Chunk{{Data: []byte{1, 0, 0, 2, 3, 3}}}, []byte{1, 2, 3, 4}
	}
	return nil, nil
}

func TestAQUICHelloIsHandedOver(t *testing.T) {
	_, fake, packets := run(t, Options{QUIC: helloDecoder{}})
	// A packet with no long header is not an Initial.
	fake.frames <- frame{link: linkRaw, data: ipv4(host, server, true, 50000, 443, 0, []byte{0x40, 1})}
	fake.frames <- frame{link: linkRaw, data: ipv4(host, server, true, 50000, 443, 0, nil)}
	none(t, packets)
	// 'c' has the high bit clear, so the datagram gets a long header from the test.
	dg := []byte{0xc0 | 'c'&0x3f, 1, 2}
	dg[0] = 0xc3
	fake.frames <- frame{link: linkRaw, data: ipv4(host, server, true, 50000, 443, 0, dg)}
	none(t, packets)
}

func TestACapturePutsUnreadableTrafficAside(t *testing.T) {
	// A QUIC decoder that reads the first byte as the marker.
	m, fake, packets := run(t, Options{QUIC: markerDecoder{}})
	_ = m
	fake.frames <- frame{link: linkRaw, data: ipv4(host, server, true, 50000, 443, 0, []byte{0xc3, 'c'})}
	p := next(t, packets)
	if p.Transport != interceptor.TransportQUIC || !p.Passive || len(p.Payload) == 0 {
		t.Errorf("the QUIC hello was described wrong: %+v", p)
	}
}

type markerDecoder struct{}

func (markerDecoder) Decode(datagram, known []byte, fromClient bool) ([]quic.Chunk, []byte) {
	if fromClient && len(datagram) > 1 && datagram[1] == 'c' {
		return []quic.Chunk{{Data: []byte{1, 0, 0, 2, 3, 3}}}, []byte{1, 2, 3, 4}
	}
	return nil, nil
}

func TestTheAddressesOfTheHostAreReadAgainFromTimeToTime(t *testing.T) {
	m := newMonitor(newFake(), Options{})
	calls := 0
	m.locals = func() map[netip.Addr]struct{} {
		calls++
		return map[netip.Addr]struct{}{host: {}}
	}
	now := time.Now()
	if !m.isLocal(host, now) || m.isLocal(server, now) {
		t.Fatal("the host's own address was not told from the server's")
	}
	m.isLocal(host, now.Add(time.Second))
	if calls != 1 {
		t.Errorf("the addresses were read %d times within a second", calls)
	}
	m.isLocal(host, now.Add(10*time.Second))
	if calls != 2 {
		t.Errorf("the addresses were not read again after a while: %d reads", calls)
	}
	if got := localAddresses(); got == nil {
		t.Error("the host's addresses were not listed")
	}
}

func TestTheMonitorSaysWhatItReads(t *testing.T) {
	fake := newFake()
	m := newMonitor(fake, Options{})
	if m.Complete() || !strings.Contains(m.Reason(), "no network interface") {
		t.Errorf("a monitor that reads nothing says it is complete: %q", m.Reason())
	}
	fake.reading = []string{"en0", "utun3"}
	if !m.Complete() || m.Reason() != "" {
		t.Errorf("a monitor that reads every interface says it is not complete: %q", m.Reason())
	}
	fake.failed = []string{"awdl0: bind to the interface: device busy"}
	if m.Complete() || !strings.Contains(m.Reason(), "awdl0") {
		t.Errorf("an interface that could not be read is not named: %q", m.Reason())
	}
	text := strings.Join(m.Describe(), "\n")
	for _, want := range []string{"BPF", "nothing can be refused", "en0, utun3", "not read:", "awdl0"} {
		if !strings.Contains(text, want) {
			t.Errorf("the description does not say %q:\n%s", want, text)
		}
	}
}

func TestTheMonitorStartsAndStops(t *testing.T) {
	fake := newFake()
	fake.startAt = errors.New("no permission to open /dev/bpf")
	m := newMonitor(fake, Options{})
	if err := m.Attach(context.Background()); err == nil || !strings.Contains(err.Error(), "/dev/bpf") {
		t.Errorf("a capture that cannot start did not say why: %v", err)
	}
	// With nothing attached, Packets yields nothing and closes.
	ctx, cancel := context.WithCancel(context.Background())
	if _, ok := <-m.Packets(ctx); ok {
		t.Error("a monitor that was never attached yielded a packet")
	}
	cancel()
	if err := m.Verdict(context.Background(), interceptor.Packet{}, interceptor.VerdictDrop); err != nil {
		t.Errorf("a verdict on a copy failed: %v", err)
	}
	if err := m.Detach(context.Background()); err != nil || !fake.stopped {
		t.Errorf("the capture was not stopped: %v", err)
	}
}

func TestTheCaptureIsUnavailableWhereThereIsNoBPF(t *testing.T) {
	if Available() == nil {
		t.Skip("this platform has capture devices")
	}
	c := newCapturer()
	if _, err := c.start(context.Background(), []uint16{443}); err == nil {
		t.Error("a capture started where there are no capture devices")
	}
	if err := c.setPorts([]uint16{443}); err == nil {
		t.Error("the ports were changed on a capture that never started")
	}
	if r, f := c.status(); len(r)+len(f) != 0 {
		t.Error("an unavailable capture reports interfaces")
	}
	if err := c.stop(); err != nil {
		t.Error(err)
	}
}
