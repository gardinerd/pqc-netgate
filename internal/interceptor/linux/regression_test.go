// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// The host's connections go to a server port and the answers come back from
// it. An inbound rule that compared the destination port would never see a
// ServerHello, and nothing would ever be pinned.
func TestEachChainComparesTheServersPort(t *testing.T) {
	conn, sent := testConn(t)
	if err := install(conn, 4200, interceptor.Ports{TLS: []uint16{443}}, nil); err != nil {
		t.Fatal(err)
	}
	load := func(offset uint32) []byte {
		out, err := expr.Marshal(unix.NFPROTO_INET, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	source, destination := load(0), load(2)
	rules := map[string]int{}
	for _, m := range *sent {
		var chain string
		switch {
		case bytes.Contains(m.Data, []byte(PreroutingChain+"\x00")):
			chain = PreroutingChain
		case bytes.Contains(m.Data, []byte(OutputChain+"\x00")):
			chain = OutputChain
		default:
			continue
		}
		from, to := bytes.Contains(m.Data, source), bytes.Contains(m.Data, destination)
		if !from && !to {
			continue
		}
		rules[chain]++
		if chain == OutputChain && from {
			t.Error("a rule in the outbound chain compares the source port")
		}
		if chain == PreroutingChain && to {
			t.Error("a rule in the inbound chain compares the destination port")
		}
	}
	// One rule for TCP and one for QUIC, on each side.
	if rules[OutputChain] != 2 || rules[PreroutingChain] != 2 {
		t.Fatalf("port rules per chain: %v, want two in each", rules)
	}
}

// Only the handshake packets of a QUIC connection have a long header. A rule
// without this test would send every packet of every HTTP/3 download through
// the daemon.
func TestOnlyQUICLongHeaderPacketsAreQueued(t *testing.T) {
	exprs := quicQueueExprs(4200, 443, transportDestPort)
	want := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 8, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x80}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x80}},
	}
	if len(exprs) != 8 || !reflect.DeepEqual(exprs[4:7], want) {
		t.Fatalf("the rule does not select long header packets: %#v", exprs)
	}
	if _, ok := exprs[7].(*expr.Queue); !ok {
		t.Fatalf("the rule ends in %T, want the queue", exprs[7])
	}
}

// A hybrid ClientHello does not fit in one segment. What reaches the daemon
// has to be the whole hello, not its last piece.
func TestAHelloInTwoSegmentsReachesTheDaemonWhole(t *testing.T) {
	hello := record(1800)
	segment := func(seq uint32, data []byte) []byte {
		b := make([]byte, 40, 40+len(data))
		b[0], b[9] = 0x45, unix.IPPROTO_TCP
		binary.BigEndian.PutUint16(b[2:], uint16(40+len(data)))
		copy(b[12:], []byte{192, 0, 2, 10, 198, 51, 100, 7})
		binary.BigEndian.PutUint16(b[20:], 51000)
		binary.BigEndian.PutUint16(b[22:], 443)
		binary.BigEndian.PutUint32(b[24:], seq)
		b[32], b[33] = 0x50, 0x18
		return append(b, data...)
	}
	message := func(id uint32, payload []byte) netlink.Message {
		return netlink.Message{
			Header: netlink.Header{Type: queueMessageType(msgPacket)},
			Data:   buildPacketMessage(unix.AF_INET, id, unix.ETH_P_IP, hookLocalOut, payload),
		}
	}
	calls := 0
	conn := nltest.Dial(func([]netlink.Message) ([]netlink.Message, error) {
		calls++
		if calls == 1 {
			return []netlink.Message{
				message(1, segment(1000, hello[:1200])),
				message(2, segment(2200, hello[1200:])),
			}, nil
		}
		return nil, errors.New("the queue went away")
	})
	i := New(Options{})
	i.queue = &queue{family: unix.AF_INET, number: 4200, conn: conn}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, ok := <-i.Packets(ctx)
	if !ok {
		t.Fatal("no hello was handed over")
	}
	if !bytes.Equal(p.Payload, hello) {
		t.Fatalf("the daemon was given %d bytes, want the whole hello of %d", len(p.Payload), len(hello))
	}
	if raw := p.Handle.(*packet); len(raw.peers) != 1 || raw.peers[0].id != 1 {
		t.Fatalf("the verdict will not reach the first segment: %+v", raw.peers)
	}
}

// The firewall rules stay in force only while they are renewed. A daemon that
// has stopped answering must stop renewing them, or a hang cuts the host off.
func TestAHungDaemonStopsRenewingItsRules(t *testing.T) {
	tick := make(chan time.Time)
	stop := make(chan struct{})
	done := make(chan struct{})
	start := time.Now()
	q := &queue{}
	renewed := 0
	go func() {
		defer close(done)
		renewWhileHealthy(context.Background(), stop, tick, q.healthy, func() { renewed++ })
	}()

	// The channel is unbuffered, so each send returns once the loop has
	// finished with the tick before it.
	q.track(&packet{id: 1}, start)
	tick <- start.Add(stallAfter / 2)
	tick <- start.Add(stallAfter)
	tick <- start.Add(10 * stallAfter)
	close(stop)
	<-done
	if renewed != 1 {
		t.Fatalf("renewed %d times, want once: before the packet had waited too long, and never after", renewed)
	}
}

func TestRenewalStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	renewWhileHealthy(ctx, nil, nil, nil, nil)
}
