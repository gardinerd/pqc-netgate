// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The netfilter queue protocol, as described by the kernel's
// include/uapi/linux/netfilter/nfnetlink_queue.h.
const (
	// Every message to or from the queue carries the queue subsystem in the
	// high byte of its type, and the message kind in the low byte.
	nfnlSubsysQueue = 3

	msgPacket  = 0
	msgVerdict = 1
	msgConfig  = 2

	attrCfgCmd      = 1
	attrCfgParams   = 2
	attrCfgQueueLen = 3
	attrCfgMask     = 4
	attrCfgFlags    = 5

	cfgCmdBind   = 1
	cfgCmdUnbind = 2

	// The queue hands over the whole packet, up to this many bytes. Without
	// the copy mode the kernel sends the packet's metadata and no payload.
	cfgCopyPacket = 2
	copyRange     = 0xffff

	cfgFlagFailOpen  = 0x0001
	cfgFlagConntrack = 0x0002

	attrPacketHdr  = 1
	attrVerdictHdr = 2
	attrMark       = 3
	attrPayload    = 10

	// rejectMark is put on a refused packet, so that the daemon's reset chain
	// answers it with a TCP reset.
	rejectMark = 0x70716e72

	// doneMark is put on the packet that finished a flow's inspection, so
	// that the daemon's done chains mark the flow's connection.
	doneMark = 0x70716e73

	// tlsHandshakeRecord is the first byte of a TLS record that carries a
	// handshake message.
	tlsHandshakeRecord = 0x16

	// packetHdrLen is the size of the packed packet header: the packet id,
	// the hardware protocol and the hook.
	packetHdrLen = 7

	verdictAccept = 1
	verdictDrop   = 0

	hookPreRouting = 0
	hookLocalOut   = 3

	// familyAny is the protocol family of the messages that configure the
	// queue and carry the verdicts. The queue is not bound to one family, so
	// it sees the IPv4 and the IPv6 traffic the table matches.
	familyAny = 0
)

// queue is one netfilter queue bound to a protocol family.
type queue struct {
	family uint16
	number uint16
	conn   *netlink.Conn
	seq    uint32

	mu     sync.Mutex
	closed bool
	// waiting is when each packet that has not been answered yet was
	// received. It is how a daemon that has stopped answering is noticed.
	waiting map[uint32]time.Time
}

// stallAfter is how long a packet may wait for its verdict before the daemon
// counts as stuck. It is longer than a hello may be held for its segments and
// the engine may take to decide.
const stallAfter = 4 * time.Second

// track notes that a packet is waiting for a verdict.
func (q *queue) track(p *packet, now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.waiting == nil {
		q.waiting = map[uint32]time.Time{}
	}
	q.waiting[p.id] = now
}

// healthy reports whether the daemon is answering the packets it is given.
func (q *queue) healthy(now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, since := range q.waiting {
		if now.Sub(since) >= stallAfter {
			return false
		}
	}
	return true
}

var dialNetfilter = func() (*netlink.Conn, error) { return netlink.Dial(unix.NETLINK_NETFILTER, nil) }

// newQueue binds the queue the daemon's ordinary rules point at. When it is
// full the kernel lets the overflow through, so that a daemon that cannot keep
// up does not stop the host's traffic.
func newQueue(family uint16, number uint16) (*queue, error) {
	return bindQueue(family, number, cfgFlagFailOpen|cfgFlagConntrack)
}

// newStrictQueue binds the queue that the zones which fail closed point at.
// It has no fail open flag, so when it is full the kernel drops the overflow,
// and a daemon that stops answering holds the connections of those zones
// where they are.
func newStrictQueue(family uint16, number uint16) (*queue, error) {
	return bindQueue(family, number, cfgFlagConntrack)
}

func bindQueue(family uint16, number uint16, flags uint32) (*queue, error) {
	conn, err := dialNetfilter()
	if err != nil {
		return nil, fmt.Errorf("cannot open a netfilter socket: %w", err)
	}
	q := &queue{family: family, number: number, conn: conn}
	if err := q.configure(cfgCmdBind, 4096, flags); err != nil {
		conn.Close()
		return nil, err
	}
	return q, nil
}

// configure binds or unbinds the queue.
func (q *queue) configure(command uint8, queueLen uint32, flags uint32) error {
	cmd := make([]byte, 4)
	cmd[0] = command
	binary.BigEndian.PutUint16(cmd[2:], q.family)

	attrs := []netlinkAttribute{{typ: attrCfgCmd, data: cmd}}
	if command == cfgCmdBind {
		params := make([]byte, 5)
		binary.BigEndian.PutUint32(params[0:4], copyRange)
		params[4] = cfgCopyPacket
		attrs = append(attrs,
			netlinkAttribute{typ: attrCfgParams, data: params},
			netlinkAttribute{typ: attrCfgQueueLen, data: bigEndian32(queueLen)},
			// The mask names the flags that are being set.
			netlinkAttribute{typ: attrCfgMask, data: bigEndian32(flags)},
			netlinkAttribute{typ: attrCfgFlags, data: bigEndian32(flags)},
		)
	}
	_, err := q.request(msgConfig, attrs)
	return err
}

// request sends a netlink message and waits for the kernel's answer.
func (q *queue) request(typ uint16, attrs []netlinkAttribute) ([]netlink.Message, error) {
	q.mu.Lock()
	q.seq++
	seq := q.seq
	q.mu.Unlock()

	payload := nfgenmsg(q.family, q.number)
	for _, a := range attrs {
		payload = append(payload, a.encode()...)
	}
	msg := netlink.Message{
		Header: netlink.Header{
			Type:     queueMessageType(typ),
			Flags:    netlink.Request | netlink.Acknowledge,
			Sequence: seq,
		},
		Data: payload,
	}
	return q.conn.Execute(msg)
}

// packet is one message the kernel handed over.
type packet struct {
	// owner is the queue the packet came from, which has to be the one that
	// answers for it.
	owner   *queue
	id      uint32
	hwProto uint16
	hook    uint8
	payload []byte
	// tcpPayload is what the TCP segment carries, with the IP and TCP
	// headers taken off. It is empty for a segment that carries no data.
	tcpPayload []byte
	// seq is the TCP sequence number of the first byte of tcpPayload.
	seq uint32
	// udp says the packet is a UDP datagram, and udpPayload is what it
	// carries.
	udp        bool
	udpPayload []byte
	// peers are the earlier segments of a hello that spans several. They are
	// held until the daemon has judged the hello, and the verdict applies
	// to them as well.
	peers     []*packet
	direction interceptor.Direction
	src       netip.Addr
	dst       netip.Addr
	srcPort   uint16
	dstPort   uint16
}

// receive yields the packets the kernel sends.
func (q *queue) receive() ([]netlink.Message, error) {
	return q.conn.Receive()
}

// parsePacket reads a packet message from the kernel.
func parsePacket(data []byte) (*packet, error) {
	if len(data) < 4 {
		return nil, errors.New("short packet message")
	}
	attrs, err := parseAttributes(data[4:])
	if err != nil {
		return nil, err
	}
	p := &packet{}
	if raw, ok := attrs[attrPacketHdr]; ok {
		if len(raw) >= packetHdrLen {
			p.id = binary.BigEndian.Uint32(raw[0:4])
			p.hwProto = binary.BigEndian.Uint16(raw[4:6])
			p.hook = raw[6]
		}
	}
	p.payload = attrs[attrPayload]
	if p.hook == hookLocalOut {
		p.direction = interceptor.Outbound
	} else {
		p.direction = interceptor.Inbound
	}
	if err := p.parseAddresses(); err != nil {
		return nil, err
	}
	return p, nil
}

// parseAddresses reads the addresses and ports out of the packet, and finds
// the TCP payload that follows the headers.
func (p *packet) parseAddresses() error {
	data := p.payload
	if len(data) < 20 {
		return errors.New("the packet is too short")
	}
	var offset int
	switch data[0] >> 4 {
	case 4:
		ihl := int(data[0]&0x0F) * 4
		if ihl < 20 || data[9] != unix.IPPROTO_TCP && data[9] != unix.IPPROTO_UDP || len(data) < ihl+4 {
			return errors.New("not a TCP or UDP packet")
		}
		p.udp = data[9] == unix.IPPROTO_UDP
		p.src = netip.AddrFrom4([4]byte{data[12], data[13], data[14], data[15]})
		p.dst = netip.AddrFrom4([4]byte{data[16], data[17], data[18], data[19]})
		offset = ihl
	case 6:
		if len(data) < 44 {
			return errors.New("the packet is too short")
		}
		// The next header names what follows the fixed header. The
		// extension headers that can sit before the TCP header are stepped
		// over, and anything else is not TCP.
		next := data[6]
		offset = 40
		for next == 0 || next == 43 || next == 60 {
			if len(data) < offset+8 {
				return errors.New("not a TCP packet")
			}
			next = data[offset]
			offset += (int(data[offset+1]) + 1) * 8
		}
		if next != unix.IPPROTO_TCP && next != unix.IPPROTO_UDP || len(data) < offset+4 {
			return errors.New("not a TCP or UDP packet")
		}
		p.udp = next == unix.IPPROTO_UDP
		p.src = netip.AddrFrom16([16]byte(data[8:24]))
		p.dst = netip.AddrFrom16([16]byte(data[24:40]))
	default:
		return errors.New("not an IP packet")
	}
	p.srcPort = binary.BigEndian.Uint16(data[offset : offset+2])
	p.dstPort = binary.BigEndian.Uint16(data[offset+2 : offset+4])

	if p.udp {
		if len(data) >= offset+8 {
			p.udpPayload = data[offset+8:]
		}
		return nil
	}

	// The TCP header is longer than its fixed part when it carries options,
	// and its length is in the high four bits of byte twelve. A packet cut
	// short before that byte has no payload to hand over.
	if len(data) >= offset+20 {
		header := int(data[offset+12]>>4) * 4
		if header >= 20 && len(data) >= offset+header {
			p.tcpPayload = data[offset+header:]
			p.seq = binary.BigEndian.Uint32(data[offset+4 : offset+8])
		}
	}
	return nil
}

// verdict tells the kernel what to do with a packet.
func (q *queue) verdict(p *packet, v interceptor.Verdict) error {
	// A mark is an accept that also tells the done chains that this
	// connection needs no more inspection.
	if v == interceptor.VerdictMark {
		return q.answer(p, verdictAccept, netlinkAttribute{typ: attrMark, data: bigEndian32(doneMark)})
	}
	decision := uint32(verdictAccept)
	if v == interceptor.VerdictDrop {
		decision = verdictDrop
	}
	return q.answer(p, decision)
}

// reject hands a packet on with the mark that makes the reset chain refuse
// it, which answers the program that sent it with a TCP reset.
func (q *queue) reject(p *packet) error {
	return q.answer(p, verdictAccept, netlinkAttribute{typ: attrMark, data: bigEndian32(rejectMark)})
}

// replace lets the given bytes through in place of the packet.
func (q *queue) replace(p *packet, with []byte) error {
	return q.answer(p, verdictAccept, netlinkAttribute{typ: attrPayload, data: with})
}

// answer sends a verdict for a packet, with any attributes that go with it.
func (q *queue) answer(p *packet, decision uint32, extra ...netlinkAttribute) error {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return errors.New("the queue is closed")
	}
	q.seq++
	seq := q.seq
	q.mu.Unlock()

	// The verdict header names the verdict and the packet it is for.
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr[0:4], decision)
	binary.BigEndian.PutUint32(hdr[4:8], p.id)

	payload := nfgenmsg(q.family, q.number)
	payload = append(payload, netlinkAttribute{typ: attrVerdictHdr, data: hdr}.encode()...)
	for _, a := range extra {
		payload = append(payload, a.encode()...)
	}
	msg := netlink.Message{
		Header: netlink.Header{
			Type:     queueMessageType(msgVerdict),
			Flags:    netlink.Request,
			Sequence: seq,
		},
		Data: payload,
	}
	_, err := q.conn.Send(msg)
	if err == nil {
		q.mu.Lock()
		delete(q.waiting, p.id)
		q.mu.Unlock()
	}
	return err
}

// close unbinds the queue.
//
// The kernel unbinds a queue when its socket is closed. An unbind request is
// not sent first: waiting for the answer to it would wait behind the reader
// that is blocked on the same socket, for as long as no traffic arrives.
func (q *queue) close() error {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return nil
	}
	q.closed = true
	q.mu.Unlock()
	return q.conn.Close()
}

// netlinkAttribute is one netlink attribute.
type netlinkAttribute struct {
	typ  uint16
	data []byte
}

func (a netlinkAttribute) encode() []byte {
	length := 4 + len(a.data)
	out := make([]byte, (length+3)/4*4)
	binary.NativeEndian.PutUint16(out[0:2], uint16(length))
	binary.NativeEndian.PutUint16(out[2:4], a.typ)
	copy(out[4:], a.data)
	return out
}

// parseAttributes reads the attributes of a netlink message.
func parseAttributes(data []byte) (map[uint16][]byte, error) {
	out := map[uint16][]byte{}
	for len(data) >= 4 {
		length := int(binary.NativeEndian.Uint16(data[0:2]))
		typ := binary.NativeEndian.Uint16(data[2:4])
		if length < 4 || length > len(data) {
			return out, errors.New("malformed netlink attribute")
		}
		out[typ] = data[4:length]
		// The last attribute of a message is not padded, so the step to the
		// next one stops at the end of the data.
		next := (length + 3) / 4 * 4
		if next > len(data) {
			next = len(data)
		}
		data = data[next:]
	}
	return out, nil
}

// nfgenmsg builds the generic netfilter message header: the family, the
// version, and the queue number in network byte order.
func nfgenmsg(family uint16, queue uint16) []byte {
	out := []byte{byte(family), 0, 0, 0}
	binary.BigEndian.PutUint16(out[2:4], queue)
	return out
}

// queueMessageType gives the netlink type of a queue message.
func queueMessageType(kind uint16) netlink.HeaderType {
	return netlink.HeaderType(nfnlSubsysQueue<<8 | kind)
}

func bigEndian32(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

var _ = os.ErrDeadlineExceeded
var _ = hookPreRouting
