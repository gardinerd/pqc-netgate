// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"encoding/binary"
	"fmt"
	"net/netip"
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
func install(c *nftables.Conn, queue uint16, ports interceptor.Ports, pinned []netip.Addr) error {
	t := table()
	c.AddTable(t)
	alive := aliveSet()
	if err := c.AddSet(alive, aliveElements()); err != nil {
		return err
	}
	if err := addPinnedSets(c, pinned); err != nil {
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
		chain   *nftables.Chain
		field   uint32
		address uint32
		v6      uint32
	}{
		{output, transportDestPort, ipv4Destination, ipv6Destination},
		{prerouting, transportSourcePort, ipv4Source, ipv6Source},
	} {
		for _, rule := range sideRules(queue, ports, alive, side.field, side.address, side.v6) {
			rule.Table = t
			rule.Chain = side.chain
			c.AddRule(rule)
		}
	}
	return c.Flush()
}

// installHeld replaces the daemon's table with the rules of the zones that fail
// closed and nothing else. It is what is left when the daemon stops: the
// queue of those rules has no listener, so the kernel drops what it is given,
// and every other connection is as it was before the daemon ran.
func installHeld(c *nftables.Conn, queue uint16, ports interceptor.Ports, pinned []netip.Addr) error {
	t := table()
	// The old table goes in the same transaction as the new one comes, so that
	// the zone is never open in between.
	c.AddTable(t)
	c.DelTable(t)
	c.AddTable(t)
	if err := addPinnedSets(c, pinned); err != nil {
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
	fastPath := &nftables.Chain{Table: t, Name: FastPathChain, Type: nftables.ChainTypeFilter}
	c.AddChain(output)
	c.AddChain(prerouting)
	c.AddChain(fastPath)
	c.AddRule(&nftables.Rule{Table: t, Chain: fastPath, Exprs: fastPathExprs()})
	for _, side := range []struct {
		chain   *nftables.Chain
		field   uint32
		address uint32
		v6      uint32
	}{
		{output, transportDestPort, ipv4Destination, ipv6Destination},
		{prerouting, transportSourcePort, ipv4Source, ipv6Source},
	} {
		c.AddRule(&nftables.Rule{Table: t, Chain: side.chain, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictJump, Chain: FastPathChain}}})
		for _, rule := range strictRules(queue, ports, side.field, side.address, side.v6) {
			rule.Table = t
			rule.Chain = side.chain
			c.AddRule(rule)
		}
	}
	return c.Flush()
}

// sideRules are the rules of one of the two chains that queue packets, in
// the order they are evaluated.
//
// The ranges that fail closed come first, ahead of the alive gate, so that a
// daemon that has stopped answering does not release them, and without the
// bypass flag, so that a packet is dropped when nothing is bound to the queue.
// Flows that were inspected already are let go without troubling the daemon
// again, and the rest are queued with the bypass flag, which lets them pass
// when the daemon is not there.
func sideRules(queue uint16, ports interceptor.Ports, alive *nftables.Set, portField, v4Offset, v6Offset uint32) []*nftables.Rule {
	fastPath := func() *nftables.Rule {
		return &nftables.Rule{Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictJump, Chain: FastPathChain}}}
	}
	var rules []*nftables.Rule
	if holdsAddresses(ports) {
		rules = append(rules, fastPath())
		rules = append(rules, strictRules(queue, ports, portField, v4Offset, v6Offset)...)
	}
	rules = append(rules, &nftables.Rule{Exprs: aliveGate(alive)}, fastPath())
	rules = append(rules, tlsQueueRules(queue, ports.TCP(), portField)...)
	for _, port := range ports.TLS {
		rules = append(rules, &nftables.Rule{Exprs: quicQueueExprs(queue, port, portField)})
	}
	return rules
}

// The offsets of the two ends of a connection in the IP headers.
const (
	ipv4Source      = 12
	ipv4Destination = 16
	ipv6Source      = 8
	ipv6Destination = 24
)

// strictQueueNumber is the queue of the zones that fail closed. It is the one
// after the daemon's ordinary queue, which is why the two numbers must not be
// given to other programs.
func strictQueueNumber(queue uint16) uint16 { return queue + 1 }

// holdsAddresses says whether the policy has a zone that fails closed, for
// every address of its ranges or for the pinned ones.
func holdsAddresses(ports interceptor.Ports) bool {
	return len(ports.FailClosed) > 0 || len(ports.FailClosedPinned) > 0
}

// strictRules are all the rules that send a packet to the queue of the zones
// that fail closed.
func strictRules(queue uint16, ports interceptor.Ports, portField, v4Offset, v6Offset uint32) []*nftables.Rule {
	rules := failClosedRules(strictQueueNumber(queue), ports, portField, v4Offset, v6Offset)
	if len(ports.FailClosedPinned) > 0 {
		rules = append(rules, pinnedRules(strictQueueNumber(queue), ports, portField)...)
	}
	return rules
}

// The sets of the addresses that have a pin, one for each IP version. The
// daemon fills them, and the rules of the zones that fail closed for a pinned
// address look a packet up in them. They stay in the table when the daemon
// stops, so that the addresses stay held.
const (
	pinned4SetName = "pinned4"
	pinned6SetName = "pinned6"
)

// maxPinnedAddresses is how many addresses the sets hold. A zone that has more
// pinned addresses than this is not held for the rest.
const maxPinnedAddresses = 8192

// pinnedSetElements is how many elements go in one message to the kernel.
const pinnedSetElements = 512

func pinnedSet(v6 bool) *nftables.Set {
	set := &nftables.Set{Table: table(), Name: pinned4SetName, KeyType: nftables.TypeIPAddr}
	if v6 {
		set.Name, set.KeyType = pinned6SetName, nftables.TypeIP6Addr
	}
	return set
}

// splitPinned separates the addresses of the two IP versions, and drops those
// beyond the limit.
func splitPinned(addrs []netip.Addr) (v4, v6 []nftables.SetElement, err error) {
	for n, addr := range addrs {
		if n >= maxPinnedAddresses {
			err = fmt.Errorf("%d addresses have a pin and only %d can be held: the rest are not held", len(addrs), maxPinnedAddresses)
			break
		}
		addr = addr.Unmap()
		if addr.Is4() {
			v4 = append(v4, nftables.SetElement{Key: addr.AsSlice()})
		} else {
			v6 = append(v6, nftables.SetElement{Key: addr.AsSlice()})
		}
	}
	return v4, v6, err
}

// addPinnedSets creates the two sets with the addresses given, in the
// transaction that is being built. The sets are created whether or not a zone
// uses them, so that the daemon can fill them at any time.
func addPinnedSets(c *nftables.Conn, addrs []netip.Addr) error {
	v4, v6, limit := splitPinned(addrs)
	for _, s := range []struct {
		v6       bool
		elements []nftables.SetElement
	}{{false, v4}, {true, v6}} {
		set := pinnedSet(s.v6)
		if err := c.AddSet(set, nil); err != nil {
			return err
		}
		if err := addPinnedElements(c, set, s.elements); err != nil {
			return err
		}
	}
	return limit
}

func addPinnedElements(c *nftables.Conn, set *nftables.Set, elements []nftables.SetElement) error {
	for len(elements) > 0 {
		n := min(len(elements), pinnedSetElements)
		if err := c.SetAddElements(set, elements[:n]); err != nil {
			return err
		}
		elements = elements[n:]
	}
	return nil
}

// replacePinned makes the sets hold exactly these addresses, in one
// transaction, so that no address is released while the sets change.
func replacePinned(c *nftables.Conn, addrs []netip.Addr) error {
	v4, v6, limit := splitPinned(addrs)
	for _, s := range []struct {
		v6       bool
		elements []nftables.SetElement
	}{{false, v4}, {true, v6}} {
		set := pinnedSet(s.v6)
		c.FlushSet(set)
		if err := addPinnedElements(c, set, s.elements); err != nil {
			return err
		}
	}
	if err := c.Flush(); err != nil {
		return err
	}
	return limit
}

// pinnedRules send the handshake packets of the pinned addresses to the queue
// of the zones that fail closed. The daemon puts an address in the set only
// when it lies in the ranges of such a zone.
func pinnedRules(queue uint16, ports interceptor.Ports, portField uint32) []*nftables.Rule {
	var rules []*nftables.Rule
	for _, family := range []struct {
		v6     bool
		proto  byte
		offset uint32
		length uint32
	}{
		{false, unix.NFPROTO_IPV4, ipv4OffsetFor(portField), 4},
		{true, unix.NFPROTO_IPV6, ipv6OffsetFor(portField), 16},
	} {
		match := append(familyMatch(family.proto),
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: family.offset, Len: family.length},
			&expr.Lookup{SourceRegister: 1, SetName: pinnedSet(family.v6).Name},
		)
		rules = append(rules, protocolRules(match, queue, ports, portField)...)
	}
	return rules
}

// ipv4OffsetFor and ipv6OffsetFor give the offset of the server's address in the
// IP header for the side of the connection a chain looks at: the destination
// when the port compared is the destination port, and the source otherwise.
func ipv4OffsetFor(portField uint32) uint32 {
	if portField == transportDestPort {
		return ipv4Destination
	}
	return ipv4Source
}

func ipv6OffsetFor(portField uint32) uint32 {
	if portField == transportDestPort {
		return ipv6Destination
	}
	return ipv6Source
}

// failClosedRules sends the handshake packets of the ranges that fail closed
// to the daemon's queue, without the bypass flag. The kernel drops a packet
// that is queued to a queue nobody is listening on, so these connections stop
// when the daemon is not there to judge them.
//
// The address that is compared is the server's: the destination of what the
// host sends, and the source of what comes back.
func failClosedRules(queue uint16, ports interceptor.Ports, portField, v4Offset, v6Offset uint32) []*nftables.Rule {
	var rules []*nftables.Rule
	for _, prefix := range ports.FailClosed {
		rules = append(rules, protocolRules(addressMatch(prefix, v4Offset, v6Offset), queue, ports, portField)...)
	}
	return rules
}

// protocolRules are the rules for one way of choosing the addresses: one for
// each inspected TCP port, and one for the QUIC handshake on each port that
// carries TLS.
func protocolRules(match []expr.Any, queue uint16, ports interceptor.Ports, portField uint32) []*nftables.Rule {
	var rules []*nftables.Rule
	tcp := ports.TCP()
	if len(tcp) == 0 {
		tcp = []uint16{0}
	}
	for _, port := range tcp {
		exprs := append([]expr.Any{}, match...)
		exprs = append(exprs,
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		)
		if port != 0 {
			exprs = append(exprs,
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: portField, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: bigEndian16(port)},
			)
		}
		exprs = append(exprs, &expr.Queue{Num: queue, Total: 1})
		rules = append(rules, &nftables.Rule{Exprs: exprs})
	}
	for _, port := range ports.TLS {
		exprs := append([]expr.Any{}, match...)
		exprs = append(exprs, quicHandshakeExprs(port, portField)...)
		exprs = append(exprs, &expr.Queue{Num: queue, Total: 1})
		rules = append(rules, &nftables.Rule{Exprs: exprs})
	}
	return rules
}

// addressMatch compares one end of the IP header with a range.
func addressMatch(prefix netip.Prefix, v4Offset, v6Offset uint32) []expr.Any {
	addr := prefix.Addr().Unmap()
	if addr.Is4() {
		return append(familyMatch(unix.NFPROTO_IPV4), maskedCompare(addr.AsSlice(), min(prefix.Bits(), 32), v4Offset)...)
	}
	return append(familyMatch(unix.NFPROTO_IPV6), maskedCompare(addr.AsSlice(), prefix.Bits(), v6Offset)...)
}

func familyMatch(family byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
	}
}

// maskedCompare loads an address from the network header, keeps the leading
// bits that the range names and compares them.
func maskedCompare(addr []byte, bits int, offset uint32) []expr.Any {
	mask := make([]byte, len(addr))
	for i := range mask {
		switch {
		case bits >= 8:
			mask[i] = 0xff
			bits -= 8
		case bits > 0:
			mask[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	masked := make([]byte, len(addr))
	for i := range addr {
		masked[i] = addr[i] & mask[i]
	}
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: uint32(len(addr))},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(addr)), Mask: mask, Xor: make([]byte, len(addr))},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: masked},
	}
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
	return append(quicHandshakeExprs(port, field), &expr.Queue{Num: queue, Total: 1, Flag: expr.QueueFlagBypass})
}

// quicHandshakeExprs matches the QUIC packets that carry a handshake on one
// port.
func quicHandshakeExprs(port uint16, field uint32) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: field, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: bigEndian16(port)},
		// The first byte after the eight bytes of the UDP header.
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 8, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x80}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0x80}},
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
	_ = c.Flush()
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

// Release removes the daemon's table, which a daemon that was killed leaves
// behind. A table that is not there is not an error.
func Release() error {
	conn, err := newNftConn()
	if err != nil {
		return fmt.Errorf("cannot reach nftables: %w", err)
	}
	// The table is added first, so that deleting it cannot fail for want of it.
	conn.AddTable(table())
	conn.DelTable(table())
	return conn.Flush()
}
