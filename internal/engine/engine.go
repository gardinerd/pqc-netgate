// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package engine decides what happens to each handshake the daemon sees.
//
// The engine is deliberately built to fail open: a panic, a full queue or an
// unreadable packet results in the flow being allowed, never blocked.
package engine

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// Verdict is the decision for one packet.
type Verdict uint8

const (
	// VerdictAccept lets the packet through.
	VerdictAccept Verdict = iota
	// VerdictMark lets the packet through and asks the operating system to
	// remember the flow, so that later packets bypass the daemon.
	VerdictMark
	// VerdictDrop blocks the packet.
	VerdictDrop
)

// String returns the name of a verdict.
func (v Verdict) String() string {
	switch v {
	case VerdictAccept:
		return "accept"
	case VerdictMark:
		return "mark"
	case VerdictDrop:
		return "drop"
	default:
		return "unknown"
	}
}

// Packet is one handshake message taken off the network.
type Packet struct {
	Direction tlsinspect.Direction
	SrcIP     netip.Addr
	SrcPort   uint16
	DstIP     netip.Addr
	DstPort   uint16
	Payload   []byte
	// Transport is what carried the handshake: empty for TCP, or "quic".
	Transport string
	// Protocol is the protocol being inspected when it is not plain TLS or
	// QUIC, such as "smtp" for TLS that began with STARTTLS.
	Protocol string
	// Finding is set when the message comes from the unencrypted part of an
	// SSH or STARTTLS connection. Payload is then empty.
	Finding *protoinspect.Finding
	// Passive says the connection cannot be refused, so the decision is the
	// one audit mode would make whatever the policy says.
	Passive bool
	PID     int32
	Process string
	Unit    string
	// Result receives the decision. The caller supplies the channel so that
	// the daemon can wait for the answer without the engine allocating one
	// per packet.
	Result chan Decision
}

// Decision is the outcome for one packet.
type Decision struct {
	// Replay is what the message said, for the event log.
	Replay *telemetry.Replay
	// Software is what the peer said it is running, when the protocol says.
	Software string
	Verdict  Verdict
	// Failed says the decision path broke and the verdict is the fail open
	// default, not a judgement.
	Failed bool
	// Unreadable says the payload was not a handshake the parser could read,
	// and the verdict is the fail open default, not a judgement.
	Unreadable bool
	Posture    tlsinspect.Posture
	Action     policy.Action
	Zone       string
	SNI        string
	Group      string
	Reason     string
	// Version and CipherSuite are what was negotiated, so that the inventory
	// can say which protocol and which cipher the flow used.
	Version     uint16
	CipherSuite uint16
	// Score is what the rules made of the flow, and Rules are the ones that
	// matched. The score is what the policy's thresholds are compared with.
	Score int
	Rules []int
}

// flow remembers what one connection's client said, so that the server's
// answer can be judged against it.
type flow struct {
	ClientHello tlsinspect.ClientHello
	Seen        time.Time
}

type flowShard struct {
	mu    sync.Mutex
	flows map[string]*flow
	// counted is what the counters already say about a connection.
	counted map[string]*counted
	// When each of the two tables is next cleared of old entries.
	flowSweep, countedSweep sweeper
}

// sweeper decides when a table is worth clearing of its old entries. Looking
// at every entry is expensive, and during a burst none of them is old yet, so
// it is done when the table has doubled since the last time, or a minute has
// passed, and not on every insert.
type sweeper struct {
	at   int
	last time.Time
}

const sweepFrom = 4096

// idle reports whether a second has passed since the last sweep, which is how
// often a table that is at its limit is looked through for room.
func (s *sweeper) idle(now time.Time) bool {
	return now.Sub(s.last) >= time.Second
}

// take claims one place in a table, unless the table is at its limit.
func take(n *atomic.Int64, limit int64) bool {
	if n.Add(1) > limit {
		n.Add(-1)
		return false
	}
	return true
}

func (s *sweeper) due(size int, now time.Time) bool {
	if size <= sweepFrom {
		return false
	}
	return size > s.at || now.Sub(s.last) >= time.Minute
}

func (s *sweeper) swept(size int, now time.Time) {
	s.at, s.last = max(sweepFrom, 2*size), now
}

// counted is what has been added to the counters for one connection. A
// connection is judged more than once: at the client's hello, at the server's
// answer, and again whenever either is retransmitted.
type counted struct {
	blocked bool
	pqc     bool
	seen    time.Time
}

// countedFor is how long a connection is remembered for counting.
const countedFor = 2 * time.Minute

const flowShards = 16

// flowFor is how long what a client said is kept for judging the answer.
const flowFor = 5 * time.Minute

// DefaultMaxTracked is how many connections are tracked at once unless the
// options say otherwise. A tracked connection takes about 500 bytes.
const DefaultMaxTracked = 131072

// Engine is the daemon's decision core.
type Engine struct {
	policies *policy.Store
	ratchet  *ratchet.Store
	events   *telemetry.Writer
	counters *telemetry.Counters

	queue   chan Packet
	workers int
	timeout time.Duration
	stop    chan struct{}
	wg      sync.WaitGroup
	// rules is the rule set the flows are judged against. It is optional:
	// a daemon with no rules judges the flow the way it always did.
	rules *rules.Set
	// parser reads the handshake messages when it is set, in place of the
	// parser in this process.
	parser Parser

	shards [flowShards]*flowShard
	// tracked and countedNow are how many entries the two tables hold across
	// all shards. maxTracked is the limit for ordinary connections, and
	// maxReserved the limit including the connections that could be refused.
	tracked, countedNow     atomic.Int64
	maxTracked, maxReserved int64
	// fullAt is when a connection last went untracked, and warnedAt when that
	// was last reported. Both are in nanoseconds since the epoch.
	fullAt, warnedAt atomic.Int64

	// messages are the handshake messages the parser reuses. The parser
	// borrows the bytes of the packet and allocates its own slices once, so
	// a message that is put back is used again without allocating.
	messages sync.Pool
}

// newClientHello takes a message from the pool and empties it.
func (e *Engine) newClientHello() *tlsinspect.ClientHello {
	message, _ := e.messages.Get().(*tlsinspect.ClientHello)
	if message == nil {
		return &tlsinspect.ClientHello{}
	}
	message.Reset()
	return message
}

// newServerHello takes a message from the pool and empties it.
func (e *Engine) newServerHello() *tlsinspect.ServerHello {
	message, _ := e.messages.Get().(*tlsinspect.ServerHello)
	if message == nil {
		return &tlsinspect.ServerHello{}
	}
	message.Reset()
	return message
}

// Parser reads TLS handshake messages.
type Parser interface {
	ClientHello(message []byte, out *tlsinspect.ClientHello) error
	ServerHello(message []byte, out *tlsinspect.ServerHello) error
}

// Options configure an Engine.
type Options struct {
	// Parser, when set, reads the handshake messages, for example in a
	// process of its own. A message it cannot read is let through.
	Parser   Parser
	Policies *policy.Store
	Ratchet  *ratchet.Store
	Events   *telemetry.Writer
	Counters *telemetry.Counters
	// QueueCapacity is how many packets may wait for a worker.
	QueueCapacity int
	// Workers is how many workers read the queue.
	Workers int
	// Timeout is how long a caller waits for a decision before the packet is
	// let through.
	Timeout time.Duration
	// MaxTracked is how many connections are tracked at once. A quarter as
	// many again are held in reserve for connections that could be refused.
	MaxTracked int
	// Rules is the rule set the flows are judged against. When it is not
	// set, the engine judges the flow the way it did before the rules
	// existed.
	Rules *rules.Set
}

// New returns an engine that is not yet running.
func New(opts Options) *Engine {
	if opts.QueueCapacity <= 0 {
		opts.QueueCapacity = 4096
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	if opts.Counters == nil {
		opts.Counters = &telemetry.Counters{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	if opts.MaxTracked <= 0 {
		opts.MaxTracked = DefaultMaxTracked
	}
	e := &Engine{
		maxTracked:  int64(opts.MaxTracked),
		maxReserved: int64(opts.MaxTracked + max(1, opts.MaxTracked/4)),
		policies:    opts.Policies,
		rules:       opts.Rules,
		parser:      opts.Parser,
		ratchet:     opts.Ratchet,
		events:      opts.Events,
		counters:    opts.Counters,
		queue:       make(chan Packet, opts.QueueCapacity),
		workers:     opts.Workers,
		timeout:     opts.Timeout,
		stop:        make(chan struct{}),
	}
	for i := range e.shards {
		e.shards[i] = &flowShard{flows: map[string]*flow{}, counted: map[string]*counted{}}
	}
	return e
}

// Start launches the workers.
func (e *Engine) Start() {
	for i := 0; i < e.workers; i++ {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			for {
				select {
				case <-e.stop:
					return
				case p := <-e.queue:
					e.handleSafely(p)
				}
			}
		}()
	}
}

// Stop shuts the workers down.
func (e *Engine) Stop() {
	close(e.stop)
	e.wg.Wait()
}

// Submit hands a packet to the engine and waits for the decision.
//
// The engine fails open: when the queue is full, or when no answer arrives
// in time, the packet is allowed through.
func (e *Engine) Submit(p Packet) (Decision, bool) {
	if p.Result == nil {
		p.Result = make(chan Decision, 1)
	}
	select {
	case e.queue <- p:
	default:
		e.counters.FlowsShed.Add(1)
		return Decision{Verdict: VerdictAccept, Reason: "the queue was full"}, false
	}
	select {
	case d := <-p.Result:
		return d, true
	case <-time.After(e.timeout):
		e.counters.FlowsShed.Add(1)
		return Decision{Verdict: VerdictAccept, Reason: "no answer in time"}, false
	}
}

// handleSafely isolates a panic in one packet from the rest of the daemon.
func (e *Engine) handleSafely(p Packet) {
	defer func() {
		if r := recover(); r != nil {
			e.counters.FlowsAllowed.Add(1)
			e.counters.FlowsShed.Add(1)
			decision := Decision{
				Verdict: VerdictAccept,
				Failed:  true,
				Posture: tlsinspect.PostureUnknown,
				Reason:  "the decision path failed and the packet was let through",
			}
			// The packet is let through, and the trail says why.
			e.emit(p, decision)
			// The caller is answered at once. Waiting for the timeout would
			// hold the packet for nothing, and would count the flow as shed
			// twice.
			if p.Result != nil {
				select {
				case p.Result <- decision:
				default:
				}
			}
		}
	}()
	d := e.Decide(p)
	e.count(p, d)
	e.emit(p, d)
	if p.Result != nil {
		select {
		case p.Result <- d:
		default:
		}
	}
}

// count adds a decision to the counters, which count connections. A
// connection that was allowed at one message and refused at a later one moves
// from allowed to blocked.
func (e *Engine) count(p Packet, d Decision) {
	key := e.flowKey(p)
	shard := e.shardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	now := time.Now()
	drop := d.Verdict == VerdictDrop
	c, ok := shard.counted[key]
	if !ok || now.Sub(c.seen) > countedFor {
		if shard.countedSweep.due(len(shard.counted)+1, now) || e.countedNow.Load() >= e.maxReserved && shard.countedSweep.idle(now) {
			before := len(shard.counted)
			for k, old := range shard.counted {
				if now.Sub(old.seen) > countedFor {
					delete(shard.counted, k)
				}
			}
			e.countedNow.Add(int64(len(shard.counted) - before))
			shard.countedSweep.swept(len(shard.counted), now)
			_, ok = shard.counted[key]
		}
		// With the table full the connection is still counted. It is only not
		// remembered, so a later message from it counts again.
		c = &counted{blocked: drop}
		if ok || take(&e.countedNow, e.maxReserved) {
			shard.counted[key] = c
		}
		e.counters.FlowsSeen.Add(1)
		if drop {
			e.counters.FlowsBlocked.Add(1)
		} else {
			e.counters.FlowsAllowed.Add(1)
		}
	} else if drop && !c.blocked {
		c.blocked = true
		e.counters.FlowsAllowed.Add(^uint64(0))
		e.counters.FlowsBlocked.Add(1)
	}
	c.seen = now
	if d.Posture == tlsinspect.PosturePQCNegotiated && !c.pqc {
		c.pqc = true
		e.counters.PQCFlows.Add(1)
	}
}

func (e *Engine) emit(p Packet, d Decision) {
	if e.events == nil {
		return
	}
	ev := telemetry.Event{
		Time:        time.Now().UTC(),
		Direction:   directionName(p.Direction),
		SrcIP:       p.SrcIP.String(),
		SrcPort:     p.SrcPort,
		DstIP:       p.DstIP.String(),
		DstPort:     p.DstPort,
		Transport:   p.Transport,
		Protocol:    protocolLabel(p),
		Software:    d.Software,
		SNI:         d.SNI,
		Replay:      d.Replay,
		Posture:     d.Posture.String(),
		Group:       d.Group,
		Action:      string(d.Action),
		Zone:        d.Zone,
		Verdict:     d.Verdict.String(),
		Reason:      d.Reason,
		Version:     tlsinspect.VersionName(d.Version),
		CipherSuite: tlsinspect.CipherSuiteName(d.CipherSuite),
		Score:       d.Score,
		Rules:       d.Rules,
		PID:         p.PID,
		Process:     p.Process,
		Unit:        p.Unit,
	}
	if d.Verdict == VerdictDrop {
		ev.SecurityTool = policy.SecurityTool(d.SNI, p.Process)
	}
	e.events.Emit(ev)
}

func directionName(d tlsinspect.Direction) string {
	if d == tlsinspect.Inbound {
		return telemetry.DirectionInbound
	}
	return telemetry.DirectionOutbound
}

// Decide works out what should happen to a packet. It is exported so that
// the tests and the probe can exercise the decision without a queue.
func (e *Engine) Decide(p Packet) Decision {
	if p.Finding != nil {
		d := e.judgeFinding(p, p.Finding)
		d.Replay = findingReplay(p.Finding)
		return d
	}
	switch p.Direction {
	case tlsinspect.Outbound:
		return e.decideClientHello(p)
	default:
		return e.decideServerHello(p)
	}
}

// policyFlow builds what the policy is asked about.
func (e *Engine) policyFlow(p Packet, sni string) policy.Flow {
	peer := p.DstIP
	if p.Direction == tlsinspect.Inbound {
		peer = p.SrcIP
	}
	return policy.Flow{
		SrcIP:     p.SrcIP,
		DstIP:     p.DstIP,
		PeerIP:    peer,
		DstPort:   p.DstPort,
		SNI:       sni,
		Process:   p.Process,
		Direction: directionName(p.Direction),
	}
}

// rulesFlow builds what the rules are asked about. The zone is filled in
// after the zone is known, because the rules may look at it.
func (e *Engine) rulesFlow(p Packet, sni string) rules.Flow {
	out := rules.Flow{
		SNI:           sni,
		SNISuffix:     lastLabel(sni),
		RemoteAddress: p.DstIP.String(),
		RemotePort:    int(p.DstPort),
		LocalAddress:  p.SrcIP.String(),
		LocalPort:     int(p.SrcPort),
		Process:       p.Process,
		Unit:          p.Unit,
	}
	if p.Direction == tlsinspect.Inbound {
		out.RemoteAddress = p.SrcIP.String()
		out.RemotePort = int(p.SrcPort)
		out.LocalAddress = p.DstIP.String()
		out.LocalPort = int(p.DstPort)
	}
	return out
}

// describeClientHello fills in what the client's hello tells the rules. It is
// the same in both phases.
func describeClientHello(f *rules.Flow, ch *tlsinspect.ClientHello) {
	f.ClientGroups = groupNames(ch.SupportedGroups)
	f.ClientKeyShare = groupNames(ch.KeyShareGroups)
	f.LegacyVersion = tlsinspect.VersionName(ch.LegacyVersion)
	f.ClientVersion = tlsinspect.VersionName(offeredVersion(ch))
	for _, name := range ch.ALPN {
		f.ALPN = append(f.ALPN, string(name))
	}
}

// offeredVersion is the newest protocol version the client offered. A TLS 1.3
// client puts 1.2 in the legacy field and lists 1.3 in an extension.
func offeredVersion(ch *tlsinspect.ClientHello) uint16 {
	var newest uint16
	for _, v := range ch.SupportedVersions {
		if v >= 0x0300 && v <= 0x0304 && v > newest {
			newest = v
		}
	}
	if newest == 0 {
		return ch.LegacyVersion
	}
	return newest
}

// groupNames names a list of key exchange groups.
func groupNames(groups []uint16) []string {
	if len(groups) == 0 {
		return nil
	}
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		out = append(out, tlsinspect.GroupName(g))
	}
	return out
}

// isPinned says whether an endpoint has been pinned as post-quantum
// capable. A pin covers the server name at any address, so that a server
// which moves, as one behind a CDN does, keeps its protection. A connection
// with no server name, or a policy with pin_scope = "address", is matched on
// the address alone.
func (e *Engine) isPinned(sni, endpoint string) bool {
	if e.ratchet == nil {
		return false
	}
	if _, pinned := e.ratchet.Lookup(sni, endpoint); pinned {
		return true
	}
	if e.policies != nil && e.policy().PinByAddress {
		return false
	}
	_, pinned := e.ratchet.LookupName(sni)
	return pinned
}

// zoneFor returns the name of the zone a flow falls in, without the score.
// The rules may look at the zone, and the zone's action waits for the score,
// so the zone is found first.
func (e *Engine) zoneFor(flow policy.Flow) string {
	if e.policies == nil {
		return ""
	}
	_, zone := e.policy().ZoneFor(flow)
	return zone
}

// evaluate runs the rule set against a flow.
func (e *Engine) evaluate(f rules.Flow, phase rules.Phase, zone string, flow policy.Flow) rules.Result {
	if e.rules == nil {
		return rules.Result{}
	}
	f.Zone = zone
	if e.policies != nil {
		f.Mode = string(e.policy().Mode)
	}
	return e.rules.Evaluate(f, phase)
}

// lastLabel returns the last label of a server name.
func lastLabel(sni string) string {
	if sni == "" {
		return ""
	}
	if index := strings.LastIndex(sni, "."); index >= 0 && index+1 < len(sni) {
		return sni[index+1:]
	}
	return sni
}

func (e *Engine) decideClientHello(p Packet) Decision {
	ch := e.newClientHello()
	defer e.messages.Put(ch)
	if err := e.parseClientHello(ch, p.Payload); err != nil {
		e.counters.ParseErrors.Add(1)
		return Decision{Verdict: VerdictAccept, Unreadable: true, Posture: tlsinspect.PostureUnknown, Reason: "not a client hello"}
	}
	d := e.judgeClientHello(p, ch)
	d.Replay = clientReplay(ch)
	return d
}

func (e *Engine) judgeClientHello(p Packet, ch *tlsinspect.ClientHello) (decision Decision) {
	name := ch.Name()
	defer func() {
		// A hello that was refused gets no answer, so there is nothing to
		// remember it for.
		if decision.Verdict == VerdictDrop {
			return
		}
		e.rememberFlow(p, ch, func() bool {
			switch decision.Action {
			case policy.ActionEnforce:
				return true
			case policy.ActionRatchet:
				return e.isPinned(name, p.DstIP.String())
			}
			return false
		})
	}()

	flow := e.policyFlow(p, name)
	zone := e.zoneFor(flow)
	posture := tlsinspect.PostureClientClassicalOnly
	if ch.OffersPQC() {
		posture = tlsinspect.PosturePQCOffered
	}
	rulesFlow := e.rulesFlow(p, name)
	describeClientHello(&rulesFlow, ch)
	rulesFlow.Posture = posture.String()
	// A request to an endpoint that was pinned and that does not offer a
	// hybrid group is a downgrade, and the rules are told before they run.
	if !ch.OffersPQC() {
		if e.isPinned(name, p.DstIP.String()) {
			rulesFlow.Posture = rules.PosturePinnedDowngrade
		}
	}
	result := e.evaluate(rulesFlow, rules.PhaseClientHello, zone, flow)
	action, zone := e.actionFor(p, flow, result.Score)
	d := Decision{
		Posture: tlsinspect.PostureClientClassicalOnly,
		Action:  action,
		Zone:    zone,
		SNI:     name,
		Version: ch.LegacyVersion,
		Score:   result.Score,
		Rules:   result.Matched,
	}
	if ch.OffersPQC() {
		d.Posture = tlsinspect.PosturePQCOffered
		d.Group = tlsinspect.GroupName(firstPQCGroup(ch))
	}

	switch action {
	case policy.ActionEnforce:
		if !ch.OffersPQC() {
			d.Verdict = VerdictDrop
			d.Reason = "PQC_NOT_OFFERED"
			return d
		}
	case policy.ActionRatchet:
		if !ch.OffersPQC() {
			if e.isPinned(name, p.DstIP.String()) {
				d.Verdict = VerdictDrop
				d.Reason = "PQC_DOWNGRADE_BLOCKED"
				return d
			}
		}
	}
	// A client that offers a post-quantum group has not finished the
	// handshake: the server's answer decides whether the flow was
	// post-quantum at all. Marking the flow here would take the rest of the
	// connection, the server's answer included, past the daemon, and the
	// endpoint would never be pinned.
	d.Verdict = VerdictAccept
	return d
}

func (e *Engine) decideServerHello(p Packet) Decision {
	sh := e.newServerHello()
	defer e.messages.Put(sh)
	if err := e.parseServerHello(sh, p.Payload); err != nil {
		e.counters.ParseErrors.Add(1)
		return Decision{Verdict: VerdictAccept, Unreadable: true, Posture: tlsinspect.PostureUnknown, Reason: "not a server hello"}
	}
	d := e.judgeServerHello(p, sh)
	d.Replay = serverReplay(sh)
	// After an upgrade there is nothing more to judge once the server's answer
	// has been let through, and a database or mail session can be long.
	if p.Protocol != "" && d.Verdict == VerdictAccept {
		d.Verdict = VerdictMark
	}
	return d
}

func (e *Engine) judgeServerHello(p Packet, sh *tlsinspect.ServerHello) Decision {
	flow := e.recallFlow(p)
	if flow == nil {
		if e.recentlyFull() {
			return e.judgeUntracked(p, sh)
		}
		return Decision{Verdict: VerdictAccept, Posture: tlsinspect.PostureUnknown, Reason: "no client hello seen"}
	}
	ch := &flow.ClientHello
	sni := ch.Name()
	policyFlow := e.policyFlow(p, sni)
	zone := e.zoneFor(policyFlow)
	rulesFlow := e.rulesFlow(p, sni)
	describeClientHello(&rulesFlow, ch)
	rulesFlow.ServerVersion = tlsinspect.VersionName(sh.SupportedVersion)
	rulesFlow.ServerGroup = tlsinspect.GroupName(sh.KeyShareGroup)
	rulesFlow.CipherSuite = tlsinspect.CipherSuiteName(sh.CipherSuite)
	// The classification comes before the rules run, so that a rule may look
	// at the posture the handshake was given.
	posture := tlsinspect.Classify(ch, sh)
	rulesFlow.Posture = posture.String()
	// The two conditions the rules are told about: a server that named a
	// group the client never offered, and a pinned endpoint that answered
	// classically.
	if sh.KeyShareGroup != 0 && !offeredGroup(ch, sh.KeyShareGroup) {
		rulesFlow.Posture = rules.PostureGroupNotOffered
	} else if e.isPinned(sni, p.SrcIP.String()) && posture != tlsinspect.PosturePQCNegotiated {
		rulesFlow.Posture = rules.PosturePinnedDowngrade
	}
	result := e.evaluate(rulesFlow, rules.PhaseServerHello, zone, policyFlow)
	action, zone := e.actionFor(p, policyFlow, result.Score)

	// A server may only answer with a group the client offered. If it names
	// one the client never offered, the handshake is not the one the client
	// asked for, and the answer is not evidence of anything.
	if sh.KeyShareGroup != 0 && !offeredGroup(ch, sh.KeyShareGroup) {
		return Decision{
			Verdict: VerdictAccept,
			Posture: tlsinspect.PostureUnknown,
			Action:  action,
			Zone:    zone,
			SNI:     sni,
			Score:   result.Score,
			Rules:   result.Matched,
			Reason:  "SERVER_NAMED_A_GROUP_THE_CLIENT_DID_NOT_OFFER",
		}
	}

	version := sh.SupportedVersion
	if version == 0 {
		version = sh.LegacyVersion
	}
	d := Decision{
		Posture:     posture,
		Action:      action,
		Zone:        zone,
		SNI:         sni,
		Group:       tlsinspect.GroupName(sh.KeyShareGroup),
		Version:     version,
		CipherSuite: sh.CipherSuite,
		Score:       result.Score,
		Rules:       result.Matched,
	}

	if action != policy.ActionAudit && e.policies != nil && version != 0 {
		if min := e.policy().MinTLSFor(zone); version < min {
			d.Verdict = VerdictDrop
			d.Reason = "TLS_VERSION_BELOW_MINIMUM"
			return d
		}
	}

	// An inbound message comes from the server, so the server's address is
	// the endpoint.
	endpoint := p.SrcIP.String()
	if posture == tlsinspect.PosturePQCNegotiated {
		// The endpoint has shown that it can do post-quantum key exchange, so
		// it is pinned: a later classical handshake to it is a downgrade.
		e.ratchet.Pin(sni, endpoint, sh.KeyShareGroup, tlsinspect.GroupName(sh.KeyShareGroup))
		d.Verdict = VerdictMark
		return d
	}
	if posture == tlsinspect.PostureLegacyWeakTLS {
		d.Reason = "LEGACY_WEAK_TLS"
		d.Verdict = VerdictAccept
		switch {
		case action == policy.ActionEnforce:
			d.Verdict = VerdictDrop
		case action == policy.ActionRatchet && e.isPinned(sni, endpoint):
			// An old version or a weak cipher from a pinned endpoint is a
			// downgrade like any other.
			d.Verdict = VerdictDrop
			d.Reason = "PQC_DOWNGRADE_BLOCKED"
		}
		return d
	}
	switch action {
	case policy.ActionEnforce:
		d.Verdict = VerdictDrop
		d.Reason = "PQC_NOT_NEGOTIATED"
	case policy.ActionRatchet:
		if e.isPinned(sni, endpoint) {
			d.Verdict = VerdictDrop
			d.Reason = "PQC_DOWNGRADE_BLOCKED"
		} else {
			d.Verdict = VerdictAccept
		}
	default:
		d.Verdict = VerdictAccept
	}
	return d
}

// recentlyFull reports whether a connection has gone untracked recently
// enough that its answer may still arrive.
func (e *Engine) recentlyFull() bool {
	at := e.fullAt.Load()
	return at != 0 && time.Since(time.Unix(0, at)) < flowFor
}

// judgeUntracked judges a server's answer when there is no record of what the
// client said, because the connection table was full. Only what the answer
// and the server's address show can be checked: there is no server name.
func (e *Engine) judgeUntracked(p Packet, sh *tlsinspect.ServerHello) Decision {
	flow := e.policyFlow(p, "")
	action, zone := e.actionFor(p, flow, 0)
	version := sh.SupportedVersion
	if version == 0 {
		version = sh.LegacyVersion
	}
	d := Decision{
		Verdict:     VerdictAccept,
		Posture:     tlsinspect.PostureUnknown,
		Action:      action,
		Zone:        zone,
		Group:       tlsinspect.GroupName(sh.KeyShareGroup),
		Version:     version,
		CipherSuite: sh.CipherSuite,
		Reason:      "the connection table was full",
	}
	if action == policy.ActionAudit || e.policies == nil {
		return d
	}
	if version != 0 && version < e.policy().MinTLSFor(zone) {
		d.Verdict, d.Reason = VerdictDrop, "TLS_VERSION_BELOW_MINIMUM"
		return d
	}
	if version == tlsinspect.VersionTLS13 && tlsinspect.IsPQCGroup(sh.KeyShareGroup) {
		return d
	}
	switch {
	case action == policy.ActionEnforce:
		d.Verdict, d.Reason = VerdictDrop, "PQC_NOT_NEGOTIATED"
	case action == policy.ActionRatchet && e.ratchet != nil && e.ratchet.HasAddress(p.SrcIP.String()):
		d.Verdict, d.Reason = VerdictDrop, "PQC_DOWNGRADE_BLOCKED"
	}
	return d
}

func (e *Engine) decideAction(flow policy.Flow, score int) (policy.Action, string) {
	if e.policies == nil {
		return policy.ActionAudit, ""
	}
	return e.policy().DecideWithScore(flow, score)
}

// actionFor is decideAction for a packet. SSH and the STARTTLS protocols are
// only ever refused when the policy says so for that protocol, whatever the
// mode or the zone.
func (e *Engine) actionFor(p Packet, flow policy.Flow, score int) (policy.Action, string) {
	action, zone := e.decideAction(flow, score)
	if p.Passive || p.Protocol != "" && (e.policies == nil || !e.policy().Protocols[p.Protocol].Block) {
		action = policy.ActionAudit
	}
	return action, zone
}

// flowKey names a connection the same way whichever end it was seen from.
func (e *Engine) flowKey(p Packet) string {
	from := p.SrcIP.String() + ":" + itoa(p.SrcPort)
	to := p.DstIP.String() + ":" + itoa(p.DstPort)
	if from > to {
		from, to = to, from
	}
	// A TCP and a QUIC connection can share both addresses and both ports.
	return p.Transport + from + "-" + to
}

// rememberFlow keeps what a client said, for judging the server's answer.
//
// The table has a limit, and nothing is pushed out of it to make room, so a
// flood of new connections cannot make the daemon forget one it is already
// following. Past the limit a connection is only recorded if it could be
// refused, out of the reserve.
func (e *Engine) rememberFlow(p Packet, ch *tlsinspect.ClientHello, couldBeRefused func() bool) {
	key := e.flowKey(p)
	shard := e.shardFor(key)
	now := time.Now()
	shard.mu.Lock()
	if shard.flowSweep.due(len(shard.flows)+1, now) || e.tracked.Load() >= e.maxTracked && shard.flowSweep.idle(now) {
		before := len(shard.flows)
		cutoff := now.Add(-flowFor)
		for k, f := range shard.flows {
			if f.Seen.Before(cutoff) {
				delete(shard.flows, k)
			}
		}
		e.tracked.Add(int64(len(shard.flows) - before))
		shard.flowSweep.swept(len(shard.flows), now)
	}
	_, known := shard.flows[key]
	admitted := known || take(&e.tracked, e.maxTracked)
	if admitted {
		shard.flows[key] = &flow{ClientHello: cloneClientHello(ch), Seen: now}
	}
	shard.mu.Unlock()
	if admitted {
		return
	}

	// Deciding whether the reserve applies looks at the pins, so it is done
	// without holding the shard.
	if couldBeRefused() {
		shard.mu.Lock()
		_, known = shard.flows[key]
		admitted = known || take(&e.tracked, e.maxReserved)
		if admitted {
			shard.flows[key] = &flow{ClientHello: cloneClientHello(ch), Seen: now}
		}
		shard.mu.Unlock()
		if admitted {
			return
		}
	}
	e.counters.FlowsUntracked.Add(1)
	e.fullAt.Store(now.UnixNano())
	e.warnFull(now)
}

// warnFull records that the table is full, at most once a minute.
func (e *Engine) warnFull(now time.Time) {
	last := e.warnedAt.Load()
	if e.events == nil || last != 0 && now.Sub(time.Unix(0, last)) < time.Minute || !e.warnedAt.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	e.events.Emit(telemetry.Event{
		Verdict: "degraded",
		Reason:  "the connection table is full: new connections are judged without their server name until it has room",
	})
}

func (e *Engine) recallFlow(p Packet) *flow {
	shard := e.shardFor(e.flowKey(p))
	shard.mu.Lock()
	defer shard.mu.Unlock()
	return shard.flows[e.flowKey(p)]
}

func (e *Engine) shardFor(key string) *flowShard {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return e.shards[h%flowShards]
}

func firstPQCGroup(ch *tlsinspect.ClientHello) uint16 {
	for _, g := range ch.KeyShareGroups {
		if tlsinspect.IsPQCGroup(g) {
			return g
		}
	}
	for _, g := range ch.SupportedGroups {
		if tlsinspect.IsPQCGroup(g) {
			return g
		}
	}
	return 0
}

// offeredGroup reports whether the client offered the given key exchange
// group.
func offeredGroup(ch *tlsinspect.ClientHello, group uint16) bool {
	for _, g := range ch.KeyShareGroups {
		if g == group {
			return true
		}
	}
	for _, g := range ch.SupportedGroups {
		if g == group {
			return true
		}
	}
	return false
}

func itoa(v uint16) string {
	if v == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// DroppedCounters is a helper for the tests.
func (e *Engine) DroppedCounters() *atomic.Uint64 {
	return &e.counters.FlowsBlocked
}

// cloneClientHello copies a hello that is about to be kept. The one being
// judged borrows the packet's bytes and goes back to a pool.
func cloneClientHello(ch *tlsinspect.ClientHello) tlsinspect.ClientHello {
	out := tlsinspect.ClientHello{
		LegacyVersion:     ch.LegacyVersion,
		CipherSuites:      slices.Clone(ch.CipherSuites),
		SupportedGroups:   slices.Clone(ch.SupportedGroups),
		KeyShareGroups:    slices.Clone(ch.KeyShareGroups),
		SupportedVersions: slices.Clone(ch.SupportedVersions),
		SNI:               slices.Clone(ch.SNI),
		HasGREASE:         ch.HasGREASE,
	}
	for _, name := range ch.ALPN {
		out.ALPN = append(out.ALPN, slices.Clone(name))
	}
	return out
}

func (e *Engine) parseClientHello(out *tlsinspect.ClientHello, message []byte) error {
	if e.parser != nil {
		return e.parser.ClientHello(message, out)
	}
	return tlsinspect.ParseClientHelloInto(out, message)
}

func (e *Engine) parseServerHello(out *tlsinspect.ServerHello, message []byte) error {
	if e.parser != nil {
		return e.parser.ServerHello(message, out)
	}
	return tlsinspect.ParseServerHelloInto(out, message)
}

// policy returns the policy that is in force. A store that holds none is a
// failure of the decision path, which the engine survives by letting the
// packet through, so it is raised as an ordinary panic. A nil dereference
// would be a hardware fault instead, and not every platform's runtime
// recovers from one.
func (e *Engine) policy() *policy.Compiled {
	p := e.policies.Load()
	if p == nil {
		panic("the engine holds no policy")
	}
	return p
}
