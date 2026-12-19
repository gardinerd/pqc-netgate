// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// The table the daemon owns. Every rule it installs lives here, so that the
// watchdog can restore them and so that it never touches rules it does not
// own.
const (
	TableName       = "pqc_netgate"
	OutputChain     = "output"
	PreroutingChain = "prerouting"
	FastPathChain   = "fastpath"
	ResetChain      = "reset"
	DoneOutputChain = "done-output"
	DoneInputChain  = "done-prerouting"
)

// doneBit is the bit of the connection mark that says a connection was
// inspected and needs nothing more from the daemon. It belongs to the
// connection tracking entry, so it ends with the connection: a later
// connection from the same port is inspected like any other.
const doneBit uint32 = 0x04000000

// The daemon's rules apply only while the daemon says it is alive. It keeps
// one entry in a set, and the kernel removes the entry when it is not renewed
// in time. A daemon that hangs therefore stops being sent traffic without
// having to do anything, which the fail open flag on the queue does not do:
// that flag only applies once the queue is full.
const (
	aliveSetName = "alive"
	aliveFor     = 3 * time.Second
	renewEvery   = time.Second
)

// aliveSet is the set that holds the daemon's entry.
func aliveSet() *nftables.Set {
	return &nftables.Set{
		Table:      table(),
		Name:       aliveSetName,
		KeyType:    nftables.TypeInetProto,
		HasTimeout: true,
	}
}

// aliveElements are the entries themselves, one for each protocol the daemon
// inspects, so that the rules can look a packet up in the set.
func aliveElements() []nftables.SetElement {
	return []nftables.SetElement{
		{Key: []byte{unix.IPPROTO_TCP}, Timeout: aliveFor},
		{Key: []byte{unix.IPPROTO_UDP}, Timeout: aliveFor},
	}
}

// renewAlive replaces the entry with a fresh one, in one transaction, so that
// there is no moment at which the set is empty.
func renewAlive(c *nftables.Conn) error {
	set := aliveSet()
	c.FlushSet(set)
	if err := c.SetAddElements(set, aliveElements()); err != nil {
		return err
	}
	return c.Flush()
}

// aliveGate is the first rule of each chain: it lets every packet past the
// rest of the chain once the daemon's entry is gone.
func aliveGate(set *nftables.Set) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID, Invert: true},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// table is the daemon's own table.
func table() *nftables.Table {
	return &nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   TableName,
	}
}

// install creates the table, the chains and the rules that send TLS traffic
// to the daemon's queue.
func install(c *nftables.Conn, queue uint16, ports interceptor.Ports) error {
	t := table()
	c.AddTable(t)
	alive := aliveSet()
	if err := c.AddSet(alive, aliveElements()); err != nil {
		return err
	}

	output := &nftables.Chain{
		Table:    t,
		Name:     OutputChain,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(nftables.ChainPriority(-10)),
		Policy:   chainPolicyAccept(),
	}
	prerouting := &nftables.Chain{
		Table:    t,
		Name:     PreroutingChain,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRef(nftables.ChainPriority(-10)),
		Policy:   chainPolicyAccept(),
	}
	fastPath := &nftables.Chain{
		Table: t,
		Name:  FastPathChain,
		Type:  nftables.ChainTypeFilter,
	}
	c.AddChain(output)
	c.AddChain(prerouting)
	c.AddChain(fastPath)
	c.FlushChain(fastPath)
	c.AddRule(&nftables.Rule{Table: t, Chain: fastPath, Exprs: fastPathExprs()})
	// The done chains come straight after the two chains that queue packets,
	// which is where the queue hands an answered packet back.
	for _, done := range []*nftables.Chain{
		{Table: t, Name: DoneOutputChain, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput,
			Priority: nftables.ChainPriorityRef(nftables.ChainPriority(-9)), Policy: chainPolicyAccept()},
		{Table: t, Name: DoneInputChain, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookPrerouting,
			Priority: nftables.ChainPriorityRef(nftables.ChainPriority(-9)), Policy: chainPolicyAccept()},
	} {
		c.AddChain(done)
		c.FlushChain(done)
		c.AddRule(&nftables.Rule{Table: t, Chain: done, Exprs: doneExprs()})
	}

	// The host's own connections go out to a server port, so the outbound
	// chain matches the destination port. The server's answers come back
	// from that port, so the inbound chain matches the source port.
	for _, side := range []struct {
		chain *nftables.Chain
		field uint32
	}{{output, transportDestPort}, {prerouting, transportSourcePort}} {
		chain := side.chain
		c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: aliveGate(alive)})
		// Flows that were inspected already are let go without troubling the
		// daemon again.
		c.AddRule(&nftables.Rule{
			Table: t,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Verdict{Kind: expr.VerdictJump, Chain: FastPathChain},
			},
		})
		for _, rule := range tlsQueueRules(queue, ports.TCP(), side.field) {
			rule.Table = t
			rule.Chain = chain
			c.AddRule(rule)
		}
		for _, port := range ports.TLS {
			c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: quicQueueExprs(queue, port, side.field)})
		}
	}
	return c.Flush()
}

// installReset creates the chain that answers a refused hello with a TCP
// reset, so that the program that sent it fails at once. The chain comes
// straight after the output chain, which is where the queue hands a marked
// packet back.
func installReset(c *nftables.Conn) error {
	t := table()
	chain := &nftables.Chain{
		Table:    t,
		Name:     ResetChain,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(nftables.ChainPriority(-9)),
		Policy:   chainPolicyAccept(),
	}
	c.AddChain(chain)
	c.FlushChain(chain)
	c.AddRule(resetRule())
	return c.Flush()
}

// resetRule refuses the marked TCP packets with a reset.
func resetRule() *nftables.Rule {
	mark := make([]byte, 4)
	binary.NativeEndian.PutUint32(mark, rejectMark)
	return &nftables.Rule{
		Table: table(),
		Chain: &nftables.Chain{Table: table(), Name: ResetChain},
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: mark},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Reject{Type: unix.NFT_REJECT_TCP_RST},
		},
	}
}

// tlsQueueRules builds the rules that send TLS traffic to the daemon.
//
// There is one rule per inspected port. A rule that compared the destination
// port with every port at once would ask for a packet to be addressed to all
// of them at the same time, and would never match.
//
// With no port to inspect the daemon queues every TCP packet, so that it is
// reachable and the operator can see what it sees.
func tlsQueueRules(queue uint16, ports []uint16, field uint32) []*nftables.Rule {
	if len(ports) == 0 {
		return []*nftables.Rule{tlsQueueRule(queue, 0, field)}
	}
	rules := make([]*nftables.Rule, 0, len(ports))
	for _, port := range ports {
		rules = append(rules, tlsQueueRule(queue, port, field))
	}
	return rules
}

// quicQueueExprs matches the QUIC handshake packets on one port and sends them
// to the daemon. A QUIC packet with a long header has the top bit of its first
// byte set, and only the packets of the handshake have one, so the rest of a
// connection never leaves the kernel.
func quicQueueExprs(queue uint16, port uint16, field uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: field, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: bigEndian16(port)},
		// The first byte after the eight bytes of the UDP header.
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 8, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x80}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x80}},
		&expr.Queue{Num: queue, Total: 1, Flag: expr.QueueFlagBypass},
	}
}

// The offsets of the two ports in the TCP and UDP headers.
const (
	transportSourcePort = 0
	transportDestPort   = 2
)

// tlsQueueRule builds the rule that sends the traffic on one port to the
// daemon. A port of zero means every port. The field says which end of the
// segment the port is compared with.
func tlsQueueRule(queue uint16, port uint16, field uint32) *nftables.Rule {
	exprs := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
	}
	if port != 0 {
		exprs = append(exprs,
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: field, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: bigEndian16(port)},
		)
	}
	exprs = append(exprs, &expr.Queue{Num: queue, Total: 1, Flag: expr.QueueFlagBypass})
	return &nftables.Rule{
		Table: table(),
		Chain: &nftables.Chain{Table: table(), Name: OutputChain},
		Exprs: exprs,
	}
}

// fastPathExprs accepts the packets of a connection that was inspected
// already.
func fastPathExprs() []expr.Any {
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: nativeEndian32(doneBit), Xor: nativeEndian32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: nativeEndian32(0)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

// doneExprs moves the daemon's "done" answer from the packet to its
// connection, and takes the mark off the packet again. All other bits of the
// connection mark are left as they were.
func doneExprs() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nativeEndian32(doneMark)},
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: nativeEndian32(^doneBit), Xor: nativeEndian32(doneBit)},
		&expr.Ct{Key: expr.CtKeyMARK, SourceRegister: true, Register: 1},
		&expr.Immediate{Register: 1, Data: nativeEndian32(0)},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
	}
}

func nativeEndian32(v uint32) []byte {
	out := make([]byte, 4)
	binary.NativeEndian.PutUint32(out, v)
	return out
}

// flushChain empties one of the daemon's chains.
func flushChain(c *nftables.Conn, name string) {
	c.FlushChain(&nftables.Chain{Table: table(), Name: name})
}

// removeTable removes the daemon's table entirely.
func removeTable(c *nftables.Conn) {
	c.DelTable(table())
	c.Flush()
}

// chainPolicyAccept returns the policy that lets untouched traffic through.
func chainPolicyAccept() *nftables.ChainPolicy {
	policy := nftables.ChainPolicyAccept
	return &policy
}

func bigEndian16(v uint16) []byte {
	out := make([]byte, 2)
	binary.BigEndian.PutUint16(out, v)
	return out
}

var _ = fmt.Sprintf
