// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"bytes"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// ruleExprs returns the expression list of a rule, so that the tests can
// look at what the rule actually matches.
func ruleExprs(t *testing.T, r *nftables.Rule) []expr.Any {
	t.Helper()
	if r == nil {
		t.Fatal("the rule is missing")
	}
	return r.Exprs
}

// TestTable checks the table the daemon owns, because the watchdog and the
// doctor command both name it.
func TestTable(t *testing.T) {
	tbl := table()
	if tbl == nil {
		t.Fatal("the table is missing")
	}
	if tbl.Family != nftables.TableFamilyINet {
		t.Fatalf("family = %v, want %v", tbl.Family, nftables.TableFamilyINet)
	}
	if tbl.Name != TableName {
		t.Fatalf("name = %q, want %q", tbl.Name, TableName)
	}
	if tbl.Use != 0 || tbl.Flags != 0 {
		t.Fatalf("the table carries use = %d and flags = %d, want both to be empty, because the daemon creates the table itself",
			tbl.Use, tbl.Flags)
	}
}

// TestChainPolicyAccept checks that the chains the daemon installs let
// traffic that was not inspected through.
func TestChainPolicyAccept(t *testing.T) {
	policy := chainPolicyAccept()
	if policy == nil {
		t.Fatal("the policy is missing")
	}
	if *policy != nftables.ChainPolicyAccept {
		t.Fatalf("policy = %v, want %v", *policy, nftables.ChainPolicyAccept)
	}
}

// TestBigEndian16 checks that a port is written in network order, which is
// what the firewall compares against.
func TestBigEndian16(t *testing.T) {
	cases := []struct {
		value uint16
		want  []byte
	}{
		{value: 0, want: []byte{0x00, 0x00}},
		{value: 443, want: []byte{0x01, 0xbb}},
		{value: 8443, want: []byte{0x20, 0xfb}},
		{value: 65535, want: []byte{0xff, 0xff}},
	}
	for _, tc := range cases {
		got := bigEndian16(tc.value)
		if len(got) != 2 {
			t.Fatalf("bigEndian16(%d) has %d bytes, want 2", tc.value, len(got))
		}
		if got[0] != tc.want[0] || got[1] != tc.want[1] {
			t.Fatalf("bigEndian16(%d) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

// TestTLSQueueRules checks the rules that hand TLS traffic to the daemon:
// there must be one rule per inspected port, each matching TCP on that port
// alone, and each carrying the queue number the daemon listens on.
//
// One rule per port is not a style choice. A single rule that compared the
// destination port with every port would ask for a packet to be addressed to
// all of them at once, and would never match.
func TestTLSQueueRules(t *testing.T) {
	rules := tlsQueueRules(4200, []uint16{443, 8443}, transportDestPort)
	if len(rules) != 2 {
		t.Fatalf("there are %d rules, want one for each port", len(rules))
	}

	for i, port := range []uint16{443, 8443} {
		rule := rules[i]
		if rule.Table == nil || rule.Table.Name != TableName {
			t.Fatalf("the rule belongs to table %v, want %q", rule.Table, TableName)
		}
		if rule.Chain == nil || rule.Chain.Name != OutputChain {
			t.Fatalf("the rule belongs to chain %v, want %q", rule.Chain, OutputChain)
		}

		exprs := ruleExprs(t, rule)
		// The protocol check, one port check and the queue statement.
		if len(exprs) != 5 {
			t.Fatalf("the rule for port %d has %d expressions, want 5", port, len(exprs))
		}

		meta, ok := exprs[0].(*expr.Meta)
		if !ok {
			t.Fatalf("expression 0 is %T, want *expr.Meta", exprs[0])
		}
		if meta.Key != expr.MetaKeyL4PROTO || meta.Register != 1 {
			t.Fatalf("the protocol check is %+v, want the layer 4 protocol in register 1", meta)
		}

		proto, ok := exprs[1].(*expr.Cmp)
		if !ok {
			t.Fatalf("expression 1 is %T, want *expr.Cmp", exprs[1])
		}
		if proto.Op != expr.CmpOpEq || proto.Register != 1 || len(proto.Data) != 1 || proto.Data[0] != 6 {
			t.Fatalf("the protocol comparison is %+v, want a comparison with the TCP protocol", proto)
		}

		payload, ok := exprs[2].(*expr.Payload)
		if !ok {
			t.Fatalf("expression 2 is %T, want *expr.Payload", exprs[2])
		}
		if payload.DestRegister != 1 || payload.Base != expr.PayloadBaseTransportHeader {
			t.Fatalf("the port load is %+v, want the transport header in register 1", payload)
		}
		if payload.Offset != 2 || payload.Len != 2 {
			t.Fatalf("the port load is %+v, want the destination port", payload)
		}

		cmp, ok := exprs[3].(*expr.Cmp)
		if !ok {
			t.Fatalf("expression 3 is %T, want *expr.Cmp", exprs[3])
		}
		if cmp.Op != expr.CmpOpEq || cmp.Register != 1 {
			t.Fatalf("the port comparison is %+v, want an equality in register 1", cmp)
		}
		want := bigEndian16(port)
		if len(cmp.Data) != 2 || cmp.Data[0] != want[0] || cmp.Data[1] != want[1] {
			t.Fatalf("the port comparison is %v, want the port %d", cmp.Data, port)
		}

		queue, ok := exprs[4].(*expr.Queue)
		if !ok {
			t.Fatalf("expression 4 is %T, want *expr.Queue", exprs[4])
		}
		if queue.Num != 4200 {
			t.Fatalf("the queue number is %d, want 4200", queue.Num)
		}
		if queue.Total != 1 {
			t.Fatalf("the queue is spread over %d CPUs, want 1", queue.Total)
		}
		if queue.Flag != expr.QueueFlagBypass {
			t.Fatalf("the queue flag is %v, want %v", queue.Flag, expr.QueueFlagBypass)
		}
	}
}

// TestTLSQueueRulesMatchTheirOwnPort checks that no rule asks for more than
// one port, because a rule with two port comparisons can never match.
func TestTLSQueueRulesMatchTheirOwnPort(t *testing.T) {
	for _, rule := range tlsQueueRules(4200, []uint16{443, 8443, 8444}, transportDestPort) {
		ports := 0
		for _, e := range rule.Exprs {
			if cmp, ok := e.(*expr.Cmp); ok && len(cmp.Data) == 2 {
				ports++
			}
		}
		if ports != 1 {
			t.Fatalf("the rule compares the port %d times, want once", ports)
		}
	}
}

// TestTLSQueueRuleWithoutPorts checks that a rule without inspected ports
// still carries the queue statement, so that the daemon is always reachable.
func TestTLSQueueRuleWithoutPorts(t *testing.T) {
	rules := tlsQueueRules(4242, nil, transportDestPort)
	if len(rules) != 1 {
		t.Fatalf("there are %d rules, want one that queues every TCP packet", len(rules))
	}
	exprs := ruleExprs(t, rules[0])
	if len(exprs) != 3 {
		t.Fatalf("the rule has %d expressions, want 3", len(exprs))
	}
	queue, ok := exprs[2].(*expr.Queue)
	if !ok {
		t.Fatalf("expression 2 is %T, want *expr.Queue", exprs[2])
	}
	if queue.Num != 4242 {
		t.Fatalf("the queue number is %d, want 4242", queue.Num)
	}
}

// TestFastPathAccepts checks that the fast path ends in an accept. A rule
// that only matches lets the packet fall through to the queue.
func TestFastPathAccepts(t *testing.T) {
	exprs := fastPathExprs()
	verdict, ok := exprs[len(exprs)-1].(*expr.Verdict)
	if !ok || verdict.Kind != expr.VerdictAccept {
		t.Fatalf("the fast path ends in %#v, want an accept", exprs[len(exprs)-1])
	}
	if ct, ok := exprs[0].(*expr.Ct); !ok || ct.Key != expr.CtKeyMARK {
		t.Fatalf("the fast path starts with %#v, want the connection mark", exprs[0])
	}
}

// TestDoneExprs checks that only the daemon's own answer marks a connection,
// that the other bits of the connection mark survive, and that the packet's
// mark is taken off again.
func TestDoneExprs(t *testing.T) {
	exprs := doneExprs()
	cmp, ok := exprs[1].(*expr.Cmp)
	if !ok || cmp.Op != expr.CmpOpEq || !bytes.Equal(cmp.Data, nativeEndian32(doneMark)) {
		t.Fatalf("the rule does not compare with the done mark: %#v", exprs[1])
	}
	bitwise, ok := exprs[3].(*expr.Bitwise)
	if !ok || !bytes.Equal(bitwise.Mask, nativeEndian32(^doneBit)) || !bytes.Equal(bitwise.Xor, nativeEndian32(doneBit)) {
		t.Fatalf("the rule does not set exactly the done bit: %#v", exprs[3])
	}
	last, ok := exprs[len(exprs)-1].(*expr.Meta)
	if !ok || last.Key != expr.MetaKeyMARK || !last.SourceRegister {
		t.Fatalf("the rule does not clear the packet mark: %#v", exprs[len(exprs)-1])
	}
}

// testConn returns a firewall connection that answers in the process instead
// of talking to the kernel, together with the messages it was asked to send.
func testConn(t *testing.T) (*nftables.Conn, *[]netlink.Message) {
	t.Helper()
	var sent []netlink.Message
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		sent = append(sent, req...)
		acks := make([]netlink.Message, 0, len(req))
		for _, r := range req {
			acks = append(acks, netlink.Message{
				Header: netlink.Header{
					Type:     netlink.Error,
					Sequence: r.Header.Sequence,
					PID:      r.Header.PID,
				},
				Data: []byte{0x00, 0x00, 0x00, 0x00},
			})
		}
		if len(acks) == 0 {
			acks = append(acks, netlink.Message{
				Header: netlink.Header{Type: netlink.Error},
				Data:   []byte{0x00, 0x00, 0x00, 0x00},
			})
		}
		return acks, nil
	}))
	if err != nil {
		t.Fatalf("the test connection could not be built: %v", err)
	}
	return conn, &sent
}

// mentions reports whether one of the messages names the given chain or
// table.
func mentions(sent []netlink.Message, name string) bool {
	for _, m := range sent {
		if bytes.Contains(m.Data, []byte(name)) {
			return true
		}
	}
	return false
}

// TestInstall checks that the daemon asks the kernel for its own table, for
// the three chains it works with and for the rules that send TLS traffic to
// its queue.
func TestInstall(t *testing.T) {
	conn, sent := testConn(t)

	if err := install(conn, 4200, interceptor.Ports{TLS: []uint16{443, 8443}}, nil); err != nil {
		t.Fatalf("install returned %v", err)
	}

	// The table, the set with its entry, the two sets of the pinned addresses,
	// the fast path with its rule, the two
	// done chains with theirs, and the two queueing chains, each with the gate,
	// one jump to the fast path and one rule per inspected port for TCP and
	// one for QUIC, wrapped in a batch that marks its beginning and its end.
	if len(*sent) != 30 {
		t.Fatalf("the daemon sent %d messages, want 30", len(*sent))
	}

	var body []byte
	for _, m := range *sent {
		body = append(body, m.Data...)
	}
	for _, want := range []string{TableName, OutputChain, PreroutingChain, FastPathChain} {
		if !bytes.Contains(body, []byte(want)) {
			t.Fatalf("the messages do not mention %q: %v", want, body)
		}
	}

	// The queue number the rules send the traffic to.
	queue := []byte{0x10, 0x68}
	if !bytes.Contains(body, queue) {
		t.Fatalf("the rules do not carry the queue number: %v", body)
	}
}

// TestFlushChain checks that the daemon can empty one of its chains without
// touching the others.
func TestFlushChain(t *testing.T) {
	conn, sent := testConn(t)

	flushChain(conn, OutputChain)

	if len(*sent) != 0 {
		t.Fatalf("emptying a chain sent %d messages, want none", len(*sent))
	}
	if err := conn.Flush(); err != nil {
		t.Fatalf("flush returned %v", err)
	}
	if len(*sent) != 3 {
		t.Fatalf("emptying a chain sent %d messages, want 3", len(*sent))
	}
	if !mentions(*sent, OutputChain) {
		t.Fatalf("the messages do not name the chain: %v", *sent)
	}
}

// TestRemoveTable checks that the daemon can take its table away again.
func TestRemoveTable(t *testing.T) {
	conn, sent := testConn(t)

	removeTable(conn)

	if len(*sent) != 3 {
		t.Fatalf("removing the table sent %d messages, want 3", len(*sent))
	}
	if !mentions(*sent, TableName) {
		t.Fatalf("the messages do not name the table: %v", *sent)
	}
}

// TestChainHookNumbers checks the hooks the daemon listens on, because the
// wrong hook means the daemon never sees the traffic.
func TestChainHookNumbers(t *testing.T) {
	if nftables.ChainHookOutput == nil || nftables.ChainHookPrerouting == nil {
		t.Fatal("the hooks the daemon needs are missing")
	}
	if *nftables.ChainHookOutput == *nftables.ChainHookPrerouting {
		t.Fatal("the output and the prerouting hooks must differ")
	}
	if unix.NFNL_SUBSYS_NFTABLES == 0 {
		t.Fatal("the nftables subsystem number is missing")
	}
}
