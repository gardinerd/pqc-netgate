// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

func failClosedPorts(prefixes ...string) interceptor.Ports {
	ports := interceptor.Ports{TLS: []uint16{443}}
	for _, p := range prefixes {
		ports.FailClosed = append(ports.FailClosed, netip.MustParsePrefix(p))
	}
	return ports
}

func queueOf(t *testing.T, r *nftables.Rule) *expr.Queue {
	t.Helper()
	q, ok := r.Exprs[len(r.Exprs)-1].(*expr.Queue)
	if !ok {
		t.Fatalf("the last expression is %T, want a queue statement", r.Exprs[len(r.Exprs)-1])
	}
	return q
}

func TestFailClosedRulesQueueWithoutTheBypassFlag(t *testing.T) {
	rules := failClosedRules(4200, failClosedPorts("10.1.0.0/16"), transportDestPort, ipv4Destination, ipv6Destination)
	if len(rules) != 2 {
		t.Fatalf("there are %d rules, want one for TCP and one for QUIC", len(rules))
	}
	for _, r := range rules {
		q := queueOf(t, r)
		if q.Num != 4200 || q.Total != 1 {
			t.Errorf("the queue is %+v", q)
		}
		if q.Flag&expr.QueueFlagBypass != 0 {
			t.Error("a rule that fails closed carries the bypass flag, so the packet would pass when the daemon is gone")
		}
	}
}

func TestFailClosedRulesCompareTheMaskedAddress(t *testing.T) {
	cases := []struct {
		prefix string
		offset uint32
		mask   []byte
		value  []byte
	}{
		{"10.1.0.0/16", ipv4Destination, []byte{255, 255, 0, 0}, []byte{10, 1, 0, 0}},
		{"10.1.2.3/32", ipv4Source, []byte{255, 255, 255, 255}, []byte{10, 1, 2, 3}},
		{"172.20.0.0/12", ipv4Destination, []byte{255, 240, 0, 0}, []byte{172, 16, 0, 0}},
		{"192.0.2.128/25", ipv4Destination, []byte{255, 255, 255, 128}, []byte{192, 0, 2, 128}},
	}
	for _, c := range cases {
		rules := failClosedRules(4200, failClosedPorts(c.prefix), transportDestPort, c.offset, ipv6Destination)
		var load *expr.Payload
		var mask *expr.Bitwise
		var compare *expr.Cmp
		for _, e := range rules[0].Exprs {
			switch e := e.(type) {
			case *expr.Payload:
				if load == nil {
					load = e
				}
			case *expr.Bitwise:
				if mask == nil {
					mask = e
				}
			case *expr.Cmp:
				if compare == nil && len(e.Data) == 4 {
					compare = e
				}
			}
		}
		if load == nil || mask == nil || compare == nil {
			t.Fatalf("%s: the rule does not load, mask and compare an address", c.prefix)
		}
		if load.Base != expr.PayloadBaseNetworkHeader || load.Offset != c.offset || load.Len != 4 {
			t.Errorf("%s: the address is loaded as %+v", c.prefix, load)
		}
		if !bytes.Equal(mask.Mask, c.mask) {
			t.Errorf("%s: the mask is %v, want %v", c.prefix, mask.Mask, c.mask)
		}
		if !bytes.Equal(compare.Data, c.value) {
			t.Errorf("%s: the comparison is with %v, want %v", c.prefix, compare.Data, c.value)
		}
	}
}

func TestFailClosedRulesCoverIPv6(t *testing.T) {
	rules := failClosedRules(4200, failClosedPorts("2001:db8:1::/48"), transportSourcePort, ipv4Source, ipv6Source)
	var load *expr.Payload
	var mask *expr.Bitwise
	for _, e := range rules[0].Exprs {
		if p, ok := e.(*expr.Payload); ok && load == nil {
			load = p
		}
		if b, ok := e.(*expr.Bitwise); ok && mask == nil {
			mask = b
		}
	}
	if load == nil || load.Offset != ipv6Source || load.Len != 16 {
		t.Fatalf("the address is loaded as %+v", load)
	}
	want := make([]byte, 16)
	for i := 0; i < 6; i++ {
		want[i] = 0xff
	}
	if !bytes.Equal(mask.Mask, want) {
		t.Errorf("the mask is %v, want %v", mask.Mask, want)
	}
}

func TestFailClosedRulesAreMatchedOnTheServersSide(t *testing.T) {
	out := failClosedRules(4200, failClosedPorts("10.1.0.0/16"), transportDestPort, ipv4Destination, ipv6Destination)
	back := failClosedRules(4200, failClosedPorts("10.1.0.0/16"), transportSourcePort, ipv4Source, ipv6Source)
	portOffset := func(r *nftables.Rule) (offsets []uint32) {
		for _, e := range r.Exprs {
			if p, ok := e.(*expr.Payload); ok && p.Base == expr.PayloadBaseTransportHeader && p.Len == 2 {
				offsets = append(offsets, p.Offset)
			}
		}
		return offsets
	}
	if got := portOffset(out[0]); len(got) != 1 || got[0] != transportDestPort {
		t.Errorf("what the host sends is matched on the port at %v", got)
	}
	if got := portOffset(back[0]); len(got) != 1 || got[0] != transportSourcePort {
		t.Errorf("what comes back is matched on the port at %v", got)
	}
}

func TestTheFailClosedRulesComeBeforeTheAliveGate(t *testing.T) {
	alive := &nftables.Set{Name: "alive"}
	rules := sideRules(4200, failClosedPorts("10.1.0.0/16"), alive, transportDestPort, ipv4Destination, ipv6Destination)
	gate := -1
	var bypassed, strict int
	for n, r := range rules {
		if len(r.Exprs) > 1 && gate < 0 && isLookup(r.Exprs[len(r.Exprs)-2]) {
			gate = n
		}
		if q, ok := r.Exprs[len(r.Exprs)-1].(*expr.Queue); ok {
			if q.Flag&expr.QueueFlagBypass != 0 {
				if q.Num != 4200 {
					t.Errorf("rule %d that fails open is on queue %d", n, q.Num)
				}
				bypassed++
				if gate < 0 {
					t.Errorf("rule %d fails open and comes before the alive gate", n)
				}
			} else {
				strict++
				if q.Num != 4201 {
					t.Errorf("rule %d that fails closed is on queue %d, want the strict queue 4201", n, q.Num)
				}
				if gate >= 0 {
					t.Errorf("rule %d fails closed and comes after the alive gate, which would release it", n)
				}
			}
		}
	}
	if gate < 0 {
		t.Fatal("there is no alive gate")
	}
	if strict != 2 || bypassed == 0 {
		t.Errorf("%d rules fail closed and %d fail open", strict, bypassed)
	}
}

func TestWithoutFailClosedRangesTheRulesAreAsBefore(t *testing.T) {
	alive := &nftables.Set{Name: "alive"}
	rules := sideRules(4200, failClosedPorts(), alive, transportDestPort, ipv4Destination, ipv6Destination)
	for n, r := range rules {
		if q, ok := r.Exprs[len(r.Exprs)-1].(*expr.Queue); ok && q.Flag&expr.QueueFlagBypass == 0 {
			t.Errorf("rule %d does not fail open", n)
		}
	}
}

func TestInstallAcceptsFailClosedRanges(t *testing.T) {
	fakeKernel(t)
	conn, err := newNftConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := install(conn, 4200, failClosedPorts("10.1.0.0/16", "2001:db8::/32"), nil); err != nil {
		t.Fatal(err)
	}
}

func TestWithoutFailClosedRangesNoRuleIsAdded(t *testing.T) {
	if rules := failClosedRules(4200, failClosedPorts(), transportDestPort, ipv4Destination, ipv6Destination); len(rules) != 0 {
		t.Fatalf("there are %d rules for no ranges", len(rules))
	}
}

func TestTheInterceptorSaysItFailsClosed(t *testing.T) {
	var c interceptor.FailClosedCapable = New(Options{})
	if !c.FailsClosed() {
		t.Error("the Linux interceptor does not report that it can fail closed")
	}
}

func isLookup(e expr.Any) bool {
	_, ok := e.(*expr.Lookup)
	return ok
}

// bindMessage captures the configuration message a queue sends when it is
// bound.
func bindMessage(t *testing.T, bind func(uint16, uint16) (*queue, error), number uint16) netlink.Message {
	t.Helper()
	previous := dialNetfilter
	t.Cleanup(func() { dialNetfilter = previous })
	var first netlink.Message
	seen := false
	dialNetfilter = func() (*netlink.Conn, error) {
		return nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
			if !seen {
				first, seen = req[0], true
			}
			return []netlink.Message{acknowledgement(req[0])}, nil
		}), nil
	}
	if _, err := bind(familyAny, number); err != nil {
		t.Fatal(err)
	}
	return first
}

func TestTheStrictQueueDoesNotFailOpenAndTheOrdinaryOneDoes(t *testing.T) {
	failOpen := attributeBytes(5, bigEndian32(cfgFlagFailOpen|cfgFlagConntrack))
	conntrackOnly := attributeBytes(5, bigEndian32(cfgFlagConntrack))

	ordinary := bindMessage(t, newQueue, 4200)
	if !bytes.Contains(ordinary.Data[4:], failOpen) {
		t.Error("the ordinary queue does not let the overflow through")
	}
	strict := bindMessage(t, newStrictQueue, 4201)
	if !bytes.Contains(strict.Data[4:], conntrackOnly) || bytes.Contains(strict.Data[4:], failOpen) {
		t.Errorf("the strict queue has the fail open flag: % x", strict.Data[4:])
	}
	if strict.Data[2] != 0x10 || strict.Data[3] != 0x69 {
		t.Errorf("the strict queue is bound as % x, want queue 4201", strict.Data[2:4])
	}
}

func TestAttachBindsTheStrictQueueNextToTheOrdinaryOne(t *testing.T) {
	fakeKernel(t)
	var numbers []uint16
	previous, previousStrict := openQueue, openStrictQueue
	t.Cleanup(func() { openQueue, openStrictQueue = previous, previousStrict })
	openQueue = func(f, n uint16) (*queue, error) { numbers = append(numbers, n); return previous(f, n) }
	openStrictQueue = func(f, n uint16) (*queue, error) { numbers = append(numbers, n); return previousStrict(f, n) }

	i := New(Options{QueueNumber: 4300})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := i.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Detach(ctx) }()
	if len(numbers) != 2 || numbers[0] != 4300 || numbers[1] != 4301 {
		t.Fatalf("the queues bound are %v, want 4300 and 4301", numbers)
	}
	if i.strict == nil {
		t.Error("the strict queue is not held")
	}
}

func TestAttachFailsWhenTheStrictQueueCannotBeBound(t *testing.T) {
	fakeKernel(t)
	previous := openStrictQueue
	t.Cleanup(func() { openStrictQueue = previous })
	openStrictQueue = func(uint16, uint16) (*queue, error) { return nil, errors.New("queue 4201 is taken") }
	i := New(Options{})
	if err := i.Attach(context.Background()); err == nil || !strings.Contains(err.Error(), "4201") {
		t.Fatalf("Attach returned %v", err)
	}
	if i.queue != nil || i.strict != nil {
		t.Error("a queue is left bound after the attach failed")
	}
}

// TestAPacketIsAnsweredOnTheQueueItCameFrom checks that a verdict for a
// packet of the strict queue is sent on that queue, because the queue number
// is part of the message and the kernel matches the packet id on it.
func TestAPacketIsAnsweredOnTheQueueItCameFrom(t *testing.T) {
	var sentTo []byte
	mk := func(number uint16) *queue {
		return &queue{family: familyAny, number: number, conn: nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
			sentTo = append([]byte{}, req[0].Data[2:4]...)
			return nil, nil
		})}
	}
	i := &Interceptor{queue: mk(4200), strict: mk(4201)}
	if err := i.verdict(&packet{id: 1, owner: i.strict}, interceptor.VerdictAccept); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sentTo, []byte{0x10, 0x69}) {
		t.Errorf("the verdict went to queue bytes % x, want 10 69", sentTo)
	}
	if err := i.verdict(&packet{id: 2}, interceptor.VerdictAccept); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sentTo, []byte{0x10, 0x68}) {
		t.Errorf("a packet with no owner went to % x, want the ordinary queue 10 68", sentTo)
	}
}

type answer struct{ verdict, id uint32 }

// recordingQueue is a queue whose answers are kept, so that a test can read
// what the kernel would have been told.
func recordingQueue(number uint16, into *[]answer) *queue {
	return &queue{family: familyAny, number: number, waiting: map[uint32]time.Time{}, conn: nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
		data := req[0].Data
		*into = append(*into, answer{binary.BigEndian.Uint32(data[8:12]), binary.BigEndian.Uint32(data[12:16])})
		return nil, nil
	})}
}

// A handshake that cannot be put together is let through everywhere except in
// a zone that refuses what the daemon cannot judge, where it is refused.
func TestAHelloThatCannotBePutTogetherIsRefusedOnlyInAStrictZone(t *testing.T) {
	var ordinary, strict []answer
	i := &Interceptor{queue: recordingQueue(4200, &ordinary), strict: recordingQueue(4201, &strict)}
	i.strict.number = 4201

	give := func(owner *queue, ids ...uint32) {
		var packets []*packet
		for _, id := range ids {
			packets = append(packets, &packet{id: id, owner: owner, direction: interceptor.Outbound})
		}
		i.giveUp(packets)
	}
	give(i.queue, 1, 2)
	give(i.strict, 3, 4, 5)
	give(i.strict)

	if len(ordinary) != 2 || ordinary[0].verdict != verdictAccept || ordinary[1].verdict != verdictAccept {
		t.Errorf("the ordinary queue was answered %v, want accept for both segments", ordinary)
	}
	if len(strict) != 3 {
		t.Fatalf("the strict queue was answered %d times, want once for each of the three segments: %v", len(strict), strict)
	}
	for _, a := range strict {
		if a.verdict != verdictDrop {
			t.Errorf("segment %d of a hello in the strict zone was answered %d, want drop", a.id, a.verdict)
		}
	}
}

// Datagrams that the QUIC tracker lets go are refused in the same way.
func TestQUICDatagramsThatAreLetGoAreRefusedOnlyInAStrictZone(t *testing.T) {
	var ordinary, strict []answer
	i := &Interceptor{queue: recordingQueue(4200, &ordinary), strict: recordingQueue(4201, &strict)}
	i.releaseAll([]any{&packet{id: 7, owner: i.queue}, &packet{id: 8, owner: i.strict}})
	if len(ordinary) != 1 || ordinary[0].verdict != verdictAccept {
		t.Errorf("the ordinary datagram was answered %v, want accept", ordinary)
	}
	if len(strict) != 1 || strict[0].verdict != verdictDrop {
		t.Errorf("the datagram of the strict zone was answered %v, want drop", strict)
	}
}

func TestAHelloThatHasNoRoomToBeHeldIsReportedApartFromOneThatIsNotAHello(t *testing.T) {
	r := newReassembler()
	whole := record(3000)
	for n := 0; n < maxHelloFlows; n++ {
		p := segment(1000, whole[:1400])
		p.srcPort = uint16(10000 + n)
		r.add(p, time.Now())
	}
	overflow := segment(1000, whole[:1400])
	overflow.srcPort = 60000
	if got, _, _ := r.add(overflow, time.Now()); got != outcomeOverflow {
		t.Errorf("a hello with no room gave %v, want overflow", got)
	}
	if got, _, _ := r.add(segment(1, []byte("GET / HTTP/1.1\r\n")), time.Now()); got != outcomeIgnore {
		t.Errorf("a payload that is not a hello gave %v, want ignore", got)
	}
}

// nftMessages counts what a batch of netlink messages asked the firewall to do,
// by the kind of object and the verb.
func nftMessages(sent []netlink.Message) (newRules, deleteTables int) {
	for _, m := range sent {
		switch m.Header.Type & 0xff {
		case unix.NFT_MSG_NEWRULE:
			newRules++
		case unix.NFT_MSG_DELTABLE:
			deleteTables++
		}
	}
	return
}

// Stopping the daemon removes the firewall rules, except those of the zones
// that fail closed, which stay so that those addresses stay closed until a
// daemon runs again.
func TestLeavingKeepsTheZonesThatFailClosedAndDetachingDoesNot(t *testing.T) {
	strict := interceptor.Ports{TLS: []uint16{443}, FailClosed: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	plain := interceptor.Ports{TLS: []uint16{443}}
	cases := []struct {
		name      string
		ports     interceptor.Ports
		leave     bool
		wantRules bool
	}{
		{"detaching with a zone that fails closed", strict, false, false},
		{"leaving with a zone that fails closed", strict, true, true},
		{"leaving with no such zone", plain, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fakeKernel(t)
			conn, sent := testConn(t)
			newNftConn = func() (*nftables.Conn, error) { return conn, nil }
			i := New(Options{})
			if err := i.SetPorts(c.ports); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := i.Attach(ctx); err != nil {
				t.Fatal(err)
			}
			*sent = nil
			var err error
			if c.leave {
				err = i.Leave(ctx)
			} else {
				err = i.Detach(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			rules, deleted := nftMessages(*sent)
			if deleted == 0 {
				t.Error("the daemon's table was not replaced or removed")
			}
			if c.wantRules && rules == 0 {
				t.Error("the rules of the zone that fails closed were not left in place")
			}
			if !c.wantRules && rules != 0 {
				t.Errorf("%d rules were left in place, want none", rules)
			}
			if c.wantRules && (mentions(*sent, aliveSetName) || mentions(*sent, DoneOutputChain)) {
				t.Error("the rules that let traffic through when the daemon is gone were left as well")
			}
		})
	}
}

func TestWhatIsLeftHasARulePerRangePortAndSide(t *testing.T) {
	conn, sent := testConn(t)
	ports := interceptor.Ports{TLS: []uint16{443}, FailClosed: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/48")}}
	if err := installHeld(conn, 4200, ports, nil); err != nil {
		t.Fatal(err)
	}
	rules, deleted := nftMessages(*sent)
	if deleted != 1 {
		t.Errorf("%d tables were deleted, want the old one once", deleted)
	}
	// Each side has a jump to the fast path, then for each range a rule for
	// the TCP port and one for the QUIC handshake.
	if want := 2*(1+2*2) + 1; rules != want {
		t.Errorf("%d rules were installed, want %d", rules, want)
	}
}

func pinnedPorts() interceptor.Ports {
	return interceptor.Ports{TLS: []uint16{443}, FailClosedPinned: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
}

func TestThePinnedRulesLookTheAddressUpInTheSetAndQueueWithoutTheBypassFlag(t *testing.T) {
	for _, c := range []struct {
		name   string
		field  uint32
		offset [2]uint32
	}{
		{"the host's own connections", transportDestPort, [2]uint32{ipv4Destination, ipv6Destination}},
		{"the answers that come back", transportSourcePort, [2]uint32{ipv4Source, ipv6Source}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rules := pinnedRules(4201, pinnedPorts(), c.field)
			// IPv4 and IPv6, each with a rule for TCP and one for the QUIC handshake.
			if len(rules) != 4 {
				t.Fatalf("there are %d rules, want 4", len(rules))
			}
			for n, r := range rules {
				if q := queueOf(t, r); q.Num != 4201 || q.Flag&expr.QueueFlagBypass != 0 {
					t.Errorf("rule %d queues to %+v, want queue 4201 with no bypass flag", n, q)
				}
				var lookup *expr.Lookup
				var load *expr.Payload
				for _, e := range r.Exprs {
					switch e := e.(type) {
					case *expr.Lookup:
						lookup = e
					case *expr.Payload:
						if load == nil {
							load = e
						}
					}
				}
				want, family := pinned4SetName, 0
				if n >= 2 {
					want, family = pinned6SetName, 1
				}
				if lookup == nil || lookup.SetName != want || lookup.Invert {
					t.Errorf("rule %d looks up %+v, want the set %q", n, lookup, want)
				}
				if load == nil || load.Base != expr.PayloadBaseNetworkHeader || load.Offset != c.offset[family] {
					t.Errorf("rule %d reads %+v, want the address at offset %d of the IP header", n, load, c.offset[family])
				}
			}
		})
	}
}

func TestAZoneThatHoldsPinnedAddressesPutsTheSetsAndRulesInTheTable(t *testing.T) {
	conn, sent := testConn(t)
	pinned := []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8::9")}
	if err := install(conn, 4200, pinnedPorts(), pinned); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{pinned4SetName, pinned6SetName} {
		if !mentions(*sent, name) {
			t.Errorf("the set %s was not created", name)
		}
	}
	rules := sideRules(4200, pinnedPorts(), aliveSet(), transportDestPort, ipv4Destination, ipv6Destination)
	var queued int
	for _, r := range rules {
		if q, ok := r.Exprs[len(r.Exprs)-1].(*expr.Queue); ok && q.Num == strictQueueNumber(4200) {
			queued++
		}
	}
	if queued != 4 {
		t.Errorf("%d rules go to the queue of the zones that fail closed, want 4", queued)
	}
	if rules[0].Exprs[0].(*expr.Verdict).Chain != FastPathChain {
		t.Error("the fast path does not come first, so an address that was judged is asked about again")
	}
	plain := sideRules(4200, interceptor.Ports{TLS: []uint16{443}}, aliveSet(), transportDestPort, ipv4Destination, ipv6Destination)
	if len(plain) >= len(rules) {
		t.Error("a policy with no zone that fails closed has as many rules as one that has")
	}
}

func TestSettingThePinnedAddressesReplacesTheSetsInOneTransaction(t *testing.T) {
	fakeKernel(t)
	conn, sent := testConn(t)
	newNftConn = func() (*nftables.Conn, error) { return conn, nil }
	i := New(Options{})
	if err := i.SetPorts(pinnedPorts()); err != nil {
		t.Fatal(err)
	}
	a, b := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("::ffff:203.0.113.8")
	if err := i.SetPinned([]netip.Addr{a, b, a}); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 0 {
		t.Fatalf("%d messages were sent before the interceptor was attached", len(*sent))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := i.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	// Detaching waits for the goroutine that renews the rules, which reads the
	// fakes that the test puts back when it ends.
	defer func() { _ = i.Detach(ctx) }()
	if got := i.pinnedAddresses(); len(got) != 2 || got[0] != netip.MustParseAddr("203.0.113.8") || got[1] != a {
		t.Fatalf("the addresses are %v, want the two of them, each once and in IPv4 form", got)
	}
	*sent = nil
	if err := i.SetPinned([]netip.Addr{a}); err != nil {
		t.Fatal(err)
	}
	if !mentions(*sent, pinned4SetName) {
		t.Error("the set was not changed")
	}
	*sent = nil
	if err := i.SetPinned([]netip.Addr{a}); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 0 {
		t.Error("addresses that did not change were sent to the kernel again")
	}
}

func TestMoreAddressesThanTheSetsHoldAreReported(t *testing.T) {
	var addrs []netip.Addr
	for n := 0; n < maxPinnedAddresses+10; n++ {
		addrs = append(addrs, netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)}))
	}
	conn, _ := testConn(t)
	if err := replacePinned(conn, addrs); err == nil || !strings.Contains(err.Error(), "only 8192 can be held") {
		t.Errorf("the error is %v, want it to say how many can be held", err)
	}
}

func TestWhatIsLeftWhenTheDaemonStopsKeepsThePinnedSet(t *testing.T) {
	conn, sent := testConn(t)
	if err := installHeld(conn, 4200, pinnedPorts(), []netip.Addr{netip.MustParseAddr("203.0.113.9")}); err != nil {
		t.Fatal(err)
	}
	if !mentions(*sent, pinned4SetName) || mentions(*sent, aliveSetName) {
		t.Error("what is left is not the pinned sets alone")
	}
	rules, _ := nftMessages(*sent)
	// A jump to the fast path and four rules, on each of the two sides, and
	// the fast path's own rule.
	if want := 2*(1+4) + 1; rules != want {
		t.Errorf("%d rules were left, want %d", rules, want)
	}
}
