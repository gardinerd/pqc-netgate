// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package darwin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/quic"
)

// frame is one captured frame with the link type of the device it came from.
type frame struct {
	link int
	data []byte
}

// capturer is the part that talks to the operating system.
type capturer interface {
	// start begins reading. Frames arrive until ctx ends or stop is called.
	start(ctx context.Context, ports []uint16) (<-chan frame, error)
	// setPorts changes what the kernel lets through.
	setPorts(ports []uint16) error
	// stop ends the capture and releases the devices.
	stop() error
	// status names the interfaces that are being read and the ones that
	// could not be opened, with the reason.
	status() (reading []string, failed []string)
}

// Options are the parsers the monitor uses. A parser left nil runs in this
// process.
type Options struct {
	Protocols protoinspect.Inspector
	QUIC      quic.Decoder
}

// Monitor reads a copy of the handshakes from the capture devices. It
// installs no firewall rules and is not in the path of any connection, so
// nothing it does or fails to do can delay or refuse one.
type Monitor struct {
	mu     sync.Mutex
	ports  interceptor.Ports
	source capturer
	frames <-chan frame
	out    chan interceptor.Packet

	reasm  *reassembler
	protos protoinspect.Inspector
	quic   *quic.Tracker

	localMu     sync.Mutex
	locals      func() map[netip.Addr]struct{}
	localCache  map[netip.Addr]struct{}
	localExpiry time.Time
}

// New returns a monitor that reads the host's capture devices.
func New() *Monitor {
	return NewWith(Options{})
}

// NewWith returns a monitor that uses the parsers in opts.
func NewWith(opts Options) *Monitor {
	return newMonitor(newCapturer(), opts)
}

func newMonitor(source capturer, opts Options) *Monitor {
	protos := opts.Protocols
	if protos == nil {
		protos = protoinspect.New()
	}
	return &Monitor{
		ports:  interceptor.DefaultPorts(),
		source: source,
		out:    make(chan interceptor.Packet, 1024),
		reasm:  newReassembler(),
		protos: protos,
		quic:   quic.NewTrackerWith(opts.QUIC),
		locals: localAddresses,
	}
}

// localAddresses is every address the host holds. A captured packet is
// outbound when it comes from one of them.
func localAddresses() map[netip.Addr]struct{} {
	out := map[netip.Addr]struct{}{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			out[prefix.Addr().Unmap()] = struct{}{}
		}
	}
	return out
}

func (m *Monitor) isLocal(a netip.Addr, now time.Time) bool {
	m.localMu.Lock()
	defer m.localMu.Unlock()
	// The addresses change when the host changes network, so they are read
	// again every few seconds.
	if m.localCache == nil || now.After(m.localExpiry) {
		m.localCache = m.locals()
		m.localExpiry = now.Add(5 * time.Second)
	}
	_, ok := m.localCache[a.Unmap()]
	return ok
}

// Attach starts the capture.
func (m *Monitor) Attach(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	frames, err := m.source.start(ctx, m.ports.TCP())
	if err != nil {
		return err
	}
	m.frames = frames
	return nil
}

// Packets yields the handshakes that were read.
func (m *Monitor) Packets(ctx context.Context) <-chan interceptor.Packet {
	m.mu.Lock()
	frames := m.frames
	m.mu.Unlock()
	go m.expire(ctx)
	go func() {
		defer close(m.out)
		if frames == nil {
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case f, ok := <-frames:
				if !ok {
					return
				}
				judged, ok := m.observe(f, time.Now())
				if !ok {
					continue
				}
				select {
				case m.out <- judged:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return m.out
}

// observe takes one captured frame and returns a message to judge if the
// frame completed one.
func (m *Monitor) observe(f frame, now time.Time) (interceptor.Packet, bool) {
	none := interceptor.Packet{}
	raw, err := ipPacket(f.link, f.data)
	if err != nil {
		return none, false
	}
	p, err := parsePacket(raw)
	if err != nil {
		return none, false
	}
	direction := interceptor.Inbound
	if m.isLocal(p.src, now) {
		direction = interceptor.Outbound
	}
	outbound := direction == interceptor.Outbound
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
	// Every message is read from a copy, so nothing can be done about the
	// connection. It is judged and recorded as in audit mode.
	out := interceptor.Packet{
		Direction: direction, SrcIP: p.src, SrcPort: p.srcPort, DstIP: p.dst, DstPort: p.dstPort,
		Passive: true,
	}
	if p.udp {
		if protocol != "" || len(p.payload) == 0 || p.payload[0]&0x80 == 0 {
			return none, false
		}
		result := m.quic.Add(quic.Flow{Client: client, Server: server}, outbound, p.payload, p, now)
		if result.Action != quic.Judge {
			return none, false
		}
		m.quic.Decide(result.Ref, false, now)
		out.Payload, out.Transport = result.Record, interceptor.TransportQUIC
		return out, true
	}
	if len(p.payload) == 0 {
		return none, false
	}
	if protocol != "" {
		action, finding := m.protos.Segment(protocol, protoinspect.Segment{
			FromClient: outbound, Client: client, Server: server, Seq: p.seq, Payload: p.payload,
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
	whole, ok := m.reasm.add(&p, now)
	if !ok {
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

// Detach stops the capture.
func (m *Monitor) Detach(context.Context) error {
	return m.source.stop()
}

// SetPorts changes which ports are watched.
func (m *Monitor) SetPorts(ports interceptor.Ports) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.source.setPorts(ports.TCP()); err != nil {
		return err
	}
	m.ports = ports
	return nil
}

// CanRefuse says no: the packets are copies, and have gone by the time they
// are judged.
func (m *Monitor) CanRefuse() bool { return false }

// Complete reports whether every interface the host has is being read.
func (m *Monitor) Complete() bool {
	reading, failed := m.source.status()
	return len(reading) > 0 && len(failed) == 0
}

// Reason says why the capture is not complete.
func (m *Monitor) Reason() string {
	reading, failed := m.source.status()
	switch {
	case len(reading) == 0 && len(failed) == 0:
		return "no network interface is being read"
	case len(failed) > 0:
		return "these interfaces could not be read: " + strings.Join(failed, "; ")
	}
	return ""
}

// Describe explains what is in use.
func (m *Monitor) Describe() []string {
	m.mu.Lock()
	ports := m.ports.TCP()
	m.mu.Unlock()
	reading, failed := m.source.status()
	lines := []string{
		fmt.Sprintf("interceptor:    macOS packet capture (BPF), ports %v", ports),
		"monitor mode:   the handshakes are read from copies, so nothing can be refused",
	}
	if len(reading) > 0 {
		lines = append(lines, "interfaces:     "+strings.Join(reading, ", "))
	}
	for _, f := range failed {
		lines = append(lines, "not read:       "+f)
	}
	return lines
}

var _ interface {
	interceptor.Interceptor
	interceptor.Coverage
	interceptor.Configurable
	interceptor.Refuser
} = (*Monitor)(nil)

// errUnsupported is what the capture says on a platform that has no BPF.
var errUnsupported = errors.New("packet capture through /dev/bpf is only available on macOS")
