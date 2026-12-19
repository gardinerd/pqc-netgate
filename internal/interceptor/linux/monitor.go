// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/quic"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Monitor reads a copy of the handshakes from a packet socket. It installs no
// firewall rules and is not in the path of any connection, so nothing it does
// or fails to do can delay or refuse one.
type Monitor struct {
	mu    sync.Mutex
	ports interceptor.Ports
	file  *os.File
	out   chan interceptor.Packet

	reasm  *reassembler
	protos protoinspect.Inspector
	quic   *quic.Tracker
}

// NewMonitor returns a monitor that is not yet attached.
func NewMonitor() *Monitor {
	return NewMonitorWith(Options{})
}

// NewMonitorWith returns a monitor that uses the parsers in opts.
func NewMonitorWith(opts Options) *Monitor {
	return &Monitor{
		ports:  interceptor.DefaultPorts(),
		out:    make(chan interceptor.Packet, 1024),
		reasm:  newReassembler(),
		protos: inspectorOr(opts.Protocols),
		quic:   quic.NewTrackerWith(opts.QUIC),
	}
}

// captureFilter builds the program that lets the kernel discard everything
// which is not TCP or UDP to or from an inspected port.
func captureFilter(ports []uint16) []bpf.Instruction {
	const whole = 1 << 18
	compare := func(load bpf.Instruction) []bpf.Instruction {
		out := []bpf.Instruction{load}
		for _, port := range ports {
			out = append(out,
				bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(port), SkipTrue: 1},
				bpf.RetConstant{Val: whole},
			)
		}
		return out
	}
	transport := func(offset uint32) []bpf.Instruction {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: offset, Size: 1},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.IPPROTO_TCP, SkipTrue: 2},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.IPPROTO_UDP, SkipTrue: 1},
			bpf.RetConstant{},
		}
	}
	v4 := transport(9)
	v4 = append(v4, bpf.LoadMemShift{})
	v4 = append(v4, compare(bpf.LoadIndirect{Off: 0, Size: 2})...)
	v4 = append(v4, compare(bpf.LoadIndirect{Off: 2, Size: 2})...)
	v4 = append(v4, bpf.RetConstant{})
	v6 := transport(6)
	v6 = append(v6, compare(bpf.LoadAbsolute{Off: 40, Size: 2})...)
	v6 = append(v6, compare(bpf.LoadAbsolute{Off: 42, Size: 2})...)
	v6 = append(v6, bpf.RetConstant{})

	program := []bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x40, SkipTrue: 1},
		bpf.Jump{Skip: uint32(len(v4))},
	}
	program = append(program, v4...)
	program = append(program,
		bpf.LoadAbsolute{Off: 0, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x60, SkipTrue: 1},
		bpf.RetConstant{},
	)
	return append(program, v6...)
}

func setFilter(f *os.File, ports []uint16) error {
	raw, err := bpf.Assemble(captureFilter(ports))
	if err != nil {
		return err
	}
	filters := make([]unix.SockFilter, len(raw))
	for n, r := range raw {
		filters[n] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err := conn.Control(func(fd uintptr) {
		setErr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
			&unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]})
	}); err != nil {
		return err
	}
	return setErr
}

var openPacketSocket = func() (int, error) {
	allProtocols := uint16(unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8)
	return unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(allProtocols))
}

// Attach opens the packet socket.
func (m *Monitor) Attach(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	fd, err := openPacketSocket()
	if err != nil {
		return fmt.Errorf("open a packet socket: %w", err)
	}
	f := os.NewFile(uintptr(fd), "packet socket")
	if err := setFilter(f, m.ports.TCP()); err != nil {
		f.Close()
		return fmt.Errorf("attach the capture filter: %w", err)
	}
	// Handshakes arrive in bursts, and a packet that does not fit in the
	// socket's buffer is one that is not seen.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	m.file = f
	return nil
}

// Packets yields the handshakes that were read.
func (m *Monitor) Packets(ctx context.Context) <-chan interceptor.Packet {
	m.mu.Lock()
	f := m.file
	m.mu.Unlock()
	go m.expire(ctx)
	go func() {
		defer close(m.out)
		if f == nil {
			return
		}
		conn, err := f.SyscallConn()
		if err != nil {
			return
		}
		buf := make([]byte, 1<<18)
		for {
			var n int
			var from unix.Sockaddr
			var readErr error
			err := conn.Read(func(fd uintptr) bool {
				n, from, readErr = unix.Recvfrom(int(fd), buf, 0)
				return readErr != unix.EAGAIN
			})
			if err != nil {
				return
			}
			if readErr != nil {
				if readErr == unix.EINTR || readErr == unix.ENOBUFS || readErr == unix.ENETDOWN {
					continue
				}
				return
			}
			link, ok := from.(*unix.SockaddrLinklayer)
			if !ok {
				continue
			}
			judged, ok := m.observe(buf[:n], link.Pkttype, time.Now())
			if !ok {
				continue
			}
			select {
			case m.out <- judged:
			case <-ctx.Done():
				return
			}
		}
	}()
	return m.out
}

// observe takes one captured IP packet, and returns a message to judge if the
// packet completed one.
func (m *Monitor) observe(data []byte, kind uint8, now time.Time) (interceptor.Packet, bool) {
	none := interceptor.Packet{}
	p := &packet{payload: slices.Clone(data)}
	switch kind {
	case unix.PACKET_OUTGOING:
		p.direction = interceptor.Outbound
	case unix.PACKET_HOST:
		p.direction = interceptor.Inbound
	default:
		return none, false
	}
	if p.parseAddresses() != nil {
		return none, false
	}
	outbound := p.direction == interceptor.Outbound
	client, server := netip.AddrPortFrom(p.src, p.srcPort), netip.AddrPortFrom(p.dst, p.dstPort)
	if !outbound {
		client, server = server, client
	}
	m.mu.Lock()
	ports := m.ports
	m.mu.Unlock()
	protocol := ports.ProtocolFor(server.Port())
	if protocol == "" && !slices.Contains(ports.TLS, server.Port()) {
		return none, false
	}
	out := interceptor.Packet{Direction: p.direction, SrcIP: p.src, SrcPort: p.srcPort, DstIP: p.dst, DstPort: p.dstPort}
	if p.udp {
		if protocol != "" || len(p.udpPayload) == 0 || p.udpPayload[0]&0x80 == 0 {
			return none, false
		}
		result := m.quic.Add(quic.Flow{Client: client, Server: server}, outbound, p.udpPayload, p, now)
		if result.Action != quic.Judge {
			return none, false
		}
		m.quic.Decide(result.Ref, false, now)
		out.Payload, out.Transport = result.Record, interceptor.TransportQUIC
		return out, true
	}
	if len(p.tcpPayload) == 0 {
		return none, false
	}
	if protocol != "" {
		action, finding := m.protos.Segment(protocol, protoinspect.Segment{
			FromClient: outbound, Client: client, Server: server, Seq: p.seq, Payload: p.tcpPayload,
		}, now)
		out.Protocol = protocol
		switch action {
		case protoinspect.Judge:
			m.protos.Resolve(protocol, client, server, outbound, false)
			out.Finding = &finding
			return out, true
		case protoinspect.TLS:
		default:
			return none, false
		}
	}
	result, whole, _ := m.reasm.add(p, now)
	if result != outcomeWhole {
		return none, false
	}
	out.Payload = whole
	return out, true
}

func (m *Monitor) expire(ctx context.Context) {
	ticker := time.NewTicker(helloHold / 4)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			m.reasm.expire(now)
			m.quic.Expire(now)
		}
	}
}

// Verdict does nothing: the packets were copies and have already gone.
func (m *Monitor) Verdict(context.Context, interceptor.Packet, interceptor.Verdict) error {
	return nil
}

// Detach closes the packet socket.
func (m *Monitor) Detach(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.file == nil {
		return nil
	}
	err := m.file.Close()
	m.file = nil
	return err
}

// SetPorts changes which ports are watched.
func (m *Monitor) SetPorts(ports interceptor.Ports) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.file != nil {
		if err := setFilter(m.file, ports.TCP()); err != nil {
			return err
		}
	}
	m.ports = ports
	return nil
}

// Describe explains what is in use.
func (m *Monitor) Describe() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return []string{
		fmt.Sprintf("interceptor: linux packet capture, ports %v", m.ports.TCP()),
		"monitor mode: no firewall rules are installed, and nothing can be refused",
	}
}
