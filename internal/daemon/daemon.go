// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package daemon wires the parts of pqc-netgate together: the interceptor,
// the policy engine, the ratchet, the telemetry and the control plane.
package daemon

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/cbom"
	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/engine"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/procinfo"
	"github.com/gardinerd/pqc-netgate/internal/ratchet"
	"github.com/gardinerd/pqc-netgate/internal/rules"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// Version is the version of the daemon.
const Version = "1.0.0"

// Options configure a daemon.
type Options struct {
	// Parser, when set, reads TLS handshake messages for the engine.
	Parser engine.Parser
	// ConfigPath is the policy file.
	ConfigPath string
	// StateDir holds the ratchet store and the event log.
	StateDir string
	// ControlPath is the control socket.
	ControlPath string
	// Interceptor receives the handshake messages.
	Interceptor interceptor.Interceptor
	// AfterAttach runs once, after the interceptor has opened what it needs
	// from the operating system. The daemon uses it to give up privileges it
	// has no further use for. A failure is recorded and does not stop the
	// daemon.
	AfterAttach func() error
	// Attributor says which local process opened a connection. When it is
	// not set, the daemon does not attribute the flows.
	Attributor Attributor
	// Rules is the rule set the flows are judged against. When it is not
	// set, the daemon judges the flow the way it did before the rules
	// existed.
	Rules *rules.Set
	// RulesStatus says where the operator's rules came from and whether
	// they were signed. It is recorded when the daemon starts.
	RulesStatus string
	// MaxTracked is how many connections are tracked at once. Zero is the
	// engine's default.
	MaxTracked int
	// Mode overrides the mode in the configuration file.
	Mode policy.Action
	// QueueCapacity and Workers size the engine.
	QueueCapacity int
	Workers       int
}

// Daemon is the running service.
type Daemon struct {
	opts     Options
	policies *policy.Store
	ratchet  *ratchet.Store
	// pinsSeen is the generation of the pins that the interceptor was last told
	// of.
	pinsSeen   atomic.Uint64
	events     *telemetry.Writer
	counters   *telemetry.Counters
	engine     *engine.Engine
	control    *control.Server
	history    *history
	seen       *firstSeen
	output     *output
	ring       *eventRing
	assets     *cbom.Collector
	started    time.Time
	attributor Attributor
	// policyMu guards policyLoadedAt, which changes when the policy is
	// reloaded.
	policyMu sync.Mutex
	// policyLoadedAt is when the policy now in force was loaded.
	policyLoadedAt time.Time
}

// eventRing keeps the most recent events in memory, so that the report
// command can answer without reading the event log from disk.
type eventRing struct {
	mu     sync.Mutex
	events []telemetry.Event
	limit  int
	// dropped counts the events the ring had to let go of.
	dropped *atomic.Uint64
	// added counts every event the ring has been given.
	added uint64
}

// after returns the events from the given cursor on, and the cursor for the
// events that will come next.
func (r *eventRing) after(cursor uint64) ([]telemetry.Event, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := r.added + 1
	if cursor >= next {
		return nil, next
	}
	first := next - uint64(len(r.events))
	if cursor < first {
		cursor = first
	}
	return append([]telemetry.Event{}, r.events[cursor-first:]...), next
}

func newEventRing(limit int, dropped *atomic.Uint64) *eventRing {
	return &eventRing{limit: limit, dropped: dropped}
}

func (r *eventRing) add(e telemetry.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	r.added++
	if len(r.events) > r.limit {
		// The oldest events are dropped, and the count is reported so that
		// a report that is missing events says so.
		dropped := len(r.events) - r.limit
		r.events = r.events[len(r.events)-r.limit:]
		if r.dropped != nil {
			r.dropped.Add(uint64(dropped))
		}
	}
}

func (r *eventRing) since(t time.Time) []telemetry.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]telemetry.Event, 0, len(r.events))
	for _, e := range r.events {
		if e.Time.After(t) {
			out = append(out, e)
		}
	}
	return out
}

// New returns a daemon that is ready to run.
func New(opts Options) (*Daemon, error) {
	if opts.Attributor == nil {
		opts.Attributor = procinfo.New()
	}
	if opts.StateDir == "" {
		opts.StateDir = "/var/lib/pqc-netgate"
	}
	if opts.ControlPath == "" {
		opts.ControlPath = control.DefaultPath()
	}
	if err := os.MkdirAll(opts.StateDir, 0o700); err != nil {
		return nil, err
	}

	compiled, err := policy.Compile(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	if opts.Mode != "" {
		compiled.Mode = opts.Mode
	}
	store := policy.NewStore(compiled)

	rs, err := ratchet.NewStore(filepath.Join(opts.StateDir, "ratchet.json"))
	if err != nil {
		return nil, err
	}
	counters := &telemetry.Counters{}
	events, err := telemetry.NewWriter(telemetry.Options{
		Path:     filepath.Join(opts.StateDir, "events.jsonl"),
		Capacity: 8192,
		Dropped:  &counters.EventsDropped,
		Written:  &counters.EventsWritten,
	})
	if err != nil {
		return nil, err
	}

	d := &Daemon{
		opts:           opts,
		policies:       store,
		ratchet:        rs,
		events:         events,
		counters:       counters,
		ring:           newEventRing(20000, &counters.EventsDropped),
		assets:         cbom.NewCollector(),
		started:        time.Now(),
		attributor:     opts.Attributor,
		policyLoadedAt: time.Now().UTC(),
	}
	if d.history, err = openHistory(filepath.Join(opts.StateDir, "history"), time.Now); err != nil {
		events.Close()
		return nil, err
	}
	// The bill of materials continues from what earlier runs saw.
	for _, r := range d.history.records(time.Time{}) {
		if r.Answered {
			for n := 0; n < r.Count; n++ {
				d.assets.ObserveProtocol(r.Protocol, transportName(r.Transport), r.Cipher, r.Group, r.Version, r.Process, r.SNI, r.AnswerPosture)
			}
		}
	}
	hostID, err := loadHostID(opts.StateDir)
	if err != nil {
		events.Close()
		return nil, err
	}
	rulesHash := ""
	if opts.Rules != nil {
		rulesHash, _ = rules.HashHex(opts.Rules)
	}
	d.seen = openFirstSeen(filepath.Join(opts.StateDir, "first-seen.json"), time.Now)
	d.output = newOutput(opts.StateDir, events)
	events.Stamp = func(e *telemetry.Event) {
		d.seen.mark(e, store.Load().Learning)
		e.HostID = hostID
		e.Policy = store.Load().Hash
		e.Rule = rulesHash
	}
	events.Observer = func(e telemetry.Event) {
		d.history.observe(e)
		d.output.observe(e)
		e.Replay = nil
		d.ring.add(e)
		// The inventory describes what was negotiated, and only the server's
		// answer says that. The client's request says what it hoped for.
		if e.Direction == telemetry.DirectionInbound {
			d.assets.ObserveProtocol(e.Protocol, e.Transport, e.CipherSuite, e.Group, e.Version, e.Process, e.SNI, e.Posture)
		}
	}
	d.engine = engine.New(engine.Options{
		Policies:      store,
		Parser:        opts.Parser,
		Rules:         opts.Rules,
		MaxTracked:    opts.MaxTracked,
		Ratchet:       rs,
		Events:        events,
		Counters:      counters,
		QueueCapacity: opts.QueueCapacity,
		Workers:       opts.Workers,
	})
	d.applyOutput()
	d.control = control.NewServer(opts.ControlPath, d)
	return d, nil
}

// Close releases what the daemon holds open.
//
// The daemon keeps the event log open while it runs, because a writer that
// opens the file for every event would be slow and would leave a trail of
// half written lines. A caller that builds a daemon and does not run it must
// still close it, or the file stays open and the operating system will not
// let the directory be removed.
func (d *Daemon) Close() error {
	d.output.close()
	err := d.events.Close()
	if closeErr := d.control.Close(); err == nil {
		err = closeErr
	}
	return err
}

// Run starts the daemon and blocks until the context is done.
func (d *Daemon) Run(ctx context.Context) error {
	// Every way out of the run closes the event log, so that the file is not
	// left open by a run that stopped early.
	defer d.events.Close()
	defer d.output.close()
	if err := d.control.Listen(); err != nil {
		return err
	}
	defer d.control.Close()
	defer d.openReadSocket()()

	if d.opts.Interceptor != nil {
		if err := d.applyMode(d.policies.Load()); err != nil {
			return err
		}
		if err := d.applyPorts(d.policies.Load()); err != nil {
			return err
		}
		if err := d.opts.Interceptor.Attach(ctx); err != nil {
			return fmt.Errorf("cannot attach the interceptor: %w", err)
		}
		defer func() { _ = interceptor.Leave(context.Background(), d.opts.Interceptor) }()
		followed := make(chan struct{})
		followCtx, stopFollowing := context.WithCancel(ctx)
		go func() {
			defer close(followed)
			d.followPins(followCtx)
		}()
		// The interceptor is left only after the pins have stopped being
		// followed, so that no address is given to it while it goes.
		defer func() {
			stopFollowing()
			<-followed
		}()
		if d.opts.AfterAttach != nil {
			if err := d.opts.AfterAttach(); err != nil {
				d.events.Emit(telemetry.Event{Verdict: verdictDegraded, Reason: "the daemon could not give up the privileges it does not use: " + err.Error()})
			}
		}
	}
	d.engine.Start()
	defer d.engine.Stop()

	// A policy can also be changed by editing the file and restarting, so
	// what the daemon starts with is recorded too.
	started := d.policies.Load()
	d.events.Emit(telemetry.Event{
		Time:      time.Now().UTC(),
		Direction: telemetry.DirectionOutbound,
		Posture:   tlsinspect.PostureUnknown.String(),
		Action:    string(started.Mode),
		Verdict:   "policy-loaded",
		Reason:    "the daemon started: " + d.describePolicy(started, d.opts.ConfigPath),
	})
	d.announceUnhonoured(started)
	if d.opts.RulesStatus != "" {
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Verdict:   "rules-loaded",
			Reason:    d.opts.RulesStatus,
		})
	}

	// The interceptor hands over its packets on one channel for the whole
	// run. Asking for them inside the loop would start a reader every time
	// round, and every reader would take packets from the same queue.
	packets := d.opts.Interceptor.Packets(ctx)

	// The pins are written every so often, so that a daemon that is killed
	// does not lose the endpoints it had gathered.
	stopSaving := make(chan struct{})
	defer close(stopSaving)
	go d.savePinsPeriodically(ctx, stopSaving)

	d.history.started()
	historyDone := make(chan struct{})
	stopHistory := make(chan struct{})
	go d.saveHistoryPeriodically(stopHistory, historyDone)
	defer func() {
		close(stopHistory)
		<-historyDone
	}()

	// Something else may rewrite the firewall rules under the daemon. When
	// the interceptor says so, the rules are put back.
	stopWatching := make(chan struct{})
	defer close(stopWatching)
	go d.watchDrift(ctx, stopWatching)

	for {
		select {
		case <-ctx.Done():
			// The event log is closed by the deferred call, after the engine
			// has stopped and can write nothing more.
			d.saveRatchet()
			return nil
		case packet, ok := <-packets:
			if !ok {
				// The interceptor stopped handing over packets. If it can say
				// why, the reason is worth having: a daemon that stops
				// quietly is a daemon an operator cannot trust.
				if notifier, isNotifier := d.opts.Interceptor.(interceptor.Notifier); isNotifier {
					select {
					case err := <-notifier.Drift():
						return fmt.Errorf("the interceptor stopped: %w", err)
					default:
					}
				}
				return fmt.Errorf("the interceptor stopped handing over packets")
			}
			decision, judged := d.engine.Submit(d.attribute(packet))
			verdict := interceptor.VerdictAccept
			switch decision.Verdict {
			case engine.VerdictDrop:
				verdict = interceptor.VerdictDrop
			case engine.VerdictMark:
				verdict = interceptor.VerdictMark
			}
			// A zone that refuses what the daemon cannot judge does so here as
			// well, for the daemon that is running but has no time to answer.
			refusedBy := ""
			if !judged || decision.Failed || decision.Unreadable {
				if zone, refuse := d.refusesUnjudged(packet); refuse {
					verdict, refusedBy = interceptor.VerdictDrop, zone
				}
			}
			_ = d.opts.Interceptor.Verdict(ctx, packet, verdict)

			if !judged || refusedBy != "" {
				// The daemon could not answer in time. The flow was let
				// through, and the trail says so, so that a report does not
				// leave it out.
				shed, reason := "shed", decision.Reason
				if refusedBy != "" {
					shed = engine.VerdictDrop.String()
					reason = "the daemon could not judge the connection, and the zone refuses what it cannot judge: " + decision.Reason
				}
				d.events.Emit(telemetry.Event{
					Time:      time.Now().UTC(),
					Direction: directionOf(packet.Direction),
					SrcIP:     packet.SrcIP.String(),
					SrcPort:   packet.SrcPort,
					DstIP:     packet.DstIP.String(),
					DstPort:   packet.DstPort,
					Transport: packet.Transport,
					Protocol:  packet.Protocol,
					Posture:   tlsinspect.PostureUnknown.String(),
					Verdict:   shed,
					Reason:    reason,
					Zone:      refusedBy,
					PID:       packet.PID,
					Process:   packet.Process,
					Unit:      packet.Unit,
				})
			}

			if decision.Verdict == engine.VerdictMark {
				d.rememberFlow(packet)
			}
		}
	}
}

// refusesUnjudged says whether the packet belongs to a zone that refuses a
// connection the daemon cannot judge, and which zone that is. It is only so
// when the interceptor holds packets back in the operating system as well:
// otherwise the refusal would last for as long as the daemon runs and no
// longer, which is not what the zone asked for.
func (d *Daemon) refusesUnjudged(p interceptor.Packet) (string, bool) {
	peer := p.DstIP
	if p.Direction == interceptor.Inbound {
		peer = p.SrcIP
	}
	zones := d.policies.Load()
	if d.canFailClose() {
		if zone, ok := zones.FailClosedZone(peer); ok {
			return zone, true
		}
	}
	// A zone that fails closed for its pinned addresses refuses only those:
	// the others it lets through, as any zone does.
	if d.canHoldPinned() {
		if zone, ok := zones.FailClosedPinnedZone(peer); ok && d.hasPin(peer) {
			return zone, true
		}
	}
	return "", false
}

// hasPin says whether any server name is pinned at the address.
func (d *Daemon) hasPin(addr netip.Addr) bool {
	return d.ratchet.HasAddress(addr.String()) || d.ratchet.HasAddress(addr.Unmap().String())
}

// directionOf names the direction of a packet for the event log.
func directionOf(direction interceptor.Direction) string {
	if direction == interceptor.Inbound {
		return telemetry.DirectionInbound
	}
	return telemetry.DirectionOutbound
}

// attribute says which local process opened the connection, when the
// operating system can tell.
//
// The local end of the connection is the source for a message the host sent
// and the destination for a message the host received.
func (d *Daemon) attribute(p interceptor.Packet) engine.Packet {
	out := engine.Packet{
		Direction: p.Direction,
		SrcIP:     p.SrcIP,
		SrcPort:   p.SrcPort,
		DstIP:     p.DstIP,
		DstPort:   p.DstPort,
		Payload:   p.Payload,
		Transport: p.Transport,
		Protocol:  p.Protocol,
		Finding:   p.Finding,
		Passive:   p.Passive,
		PID:       p.PID,
		Process:   p.Process,
		Unit:      p.Unit,
	}
	if p.Process != "" || d.attributor == nil {
		return out
	}
	local, port := p.SrcIP, p.SrcPort
	if p.Direction == interceptor.Inbound {
		local, port = p.DstIP, p.DstPort
	}
	lookup := d.attributor.Lookup
	if p.Transport == interceptor.TransportQUIC {
		udp, ok := d.attributor.(UDPAttributor)
		if !ok {
			return out
		}
		lookup = udp.LookupUDP
	}
	if info, ok := lookup(local, port); ok {
		out.PID = info.PID
		out.Process = info.Process
		out.Unit = info.Unit
	}
	return out
}

// rememberFlow puts a judged flow into the interceptor's fast path, so that
// the rest of the connection does not trouble the daemon again.
//
// The local end of the connection is the source for a message the host sent
// and the destination for a message the host received.
func (d *Daemon) rememberFlow(p interceptor.Packet) {
	rememberer, ok := d.opts.Interceptor.(interceptor.FlowRememberer)
	if !ok {
		return
	}
	local, localPort := p.SrcIP, p.SrcPort
	remote, remotePort := p.DstIP, p.DstPort
	if p.Direction == interceptor.Inbound {
		local, localPort = p.DstIP, p.DstPort
		remote, remotePort = p.SrcIP, p.SrcPort
	}
	if err := rememberer.RememberFlow(local, localPort, remote, remotePort); err != nil {
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Verdict:   "fast-path-failed",
			Reason:    err.Error(),
		})
	}
}

// savePinsPeriodically writes the pins as soon as a new endpoint is pinned,
// and every so often for the counters of the known ones. A daemon can be
// killed at any moment, and a pin that was only in memory would be an
// endpoint that can be downgraded after the restart.
func (d *Daemon) savePinsPeriodically(ctx context.Context, stop <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-ticker.C:
			d.savePins(ctx, stop)
		case <-d.ratchet.Changed():
			d.savePins(ctx, stop)
			// New pins often come in bursts. The ones that arrive during the
			// pause leave a signal behind and are saved together.
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-time.After(time.Second):
			}
		}
	}
}

// savePins writes the pins to disk. A save can fail for a moment, for example
// on Windows when a scanner or an indexer has the file open and the rename
// over it is refused, so a failed save is tried again a few times before the
// next change or tick tries it once more.
func (d *Daemon) savePins(ctx context.Context, stop <-chan struct{}) {
	for attempt := 0; attempt < 10; attempt++ {
		if d.ratchet.Save() == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// watchDrift puts the firewall rules back when something else has changed
// them.
func (d *Daemon) watchDrift(ctx context.Context, stop <-chan struct{}) {
	notifier, ok := d.opts.Interceptor.(interceptor.Notifier)
	if !ok {
		return
	}
	restorer, canRestore := d.opts.Interceptor.(interceptor.Restorer)
	drift := notifier.Drift()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case _, open := <-drift:
			if !open {
				return
			}
			d.events.Emit(telemetry.Event{
				Time:      time.Now().UTC(),
				Direction: telemetry.DirectionOutbound,
				Posture:   tlsinspect.PostureUnknown.String(),
				Verdict:   "restore",
				Reason:    "the firewall rules were changed underneath the daemon",
			})
			if !canRestore {
				continue
			}
			if err := restorer.Restore(); err != nil {
				d.events.Emit(telemetry.Event{
					Time:      time.Now().UTC(),
					Direction: telemetry.DirectionOutbound,
					Posture:   tlsinspect.PostureUnknown.String(),
					Verdict:   "restore-failed",
					Reason:    err.Error(),
				})
			}
		}
	}
}

// saveRatchet writes the pins to disk.
func (d *Daemon) saveRatchet() {
	_ = d.ratchet.Save()
}

// Handle answers a control plane command.
func (d *Daemon) Handle(req control.Request) control.Response {
	switch req.Command {
	case "status":
		data := map[string]any{
			"version":    Version,
			"mode":       d.policies.Load().Mode,
			"zones":      len(d.policies.Load().Zones),
			"uptime":     time.Since(d.started).Round(time.Second).String(),
			"inspecting": describeInspectionFor(d.policies.Load(), d.canRefuse()),
		}
		if host := hostName(); host != "" {
			data["host"] = host
		}
		if !d.canRefuse() {
			data["enforcement"] = "this platform's interceptor reads copies of the traffic, so the policy is applied to what is recorded and no connection is refused"
		}
		if complete, reason := d.attributionStatus(); !complete {
			data["attribution"] = reason
		}
		if held := d.failClosedStatus(); held != "" {
			data["fail_closed"] = held
		}
		return control.Response{OK: true, Data: data}
	case "stats":
		return control.Response{OK: true, Data: d.counters.Snapshot()}
	case "mode.get":
		return control.Response{OK: true, Data: map[string]any{"mode": d.policies.Load().Mode}}
	case "mode.set":
		action, err := policy.ParseAction(req.Mode)
		if err != nil {
			return control.Response{OK: false, Error: err.Error()}
		}
		current := d.policies.Load()
		previous := current.Mode
		changed := *current
		changed.Mode = action
		updated := &changed
		if err := d.applyMode(updated); err != nil {
			return control.Response{OK: false, Error: err.Error()}
		}
		d.policies.Set(updated)
		// A change to the enforcement is written down, so that the trail
		// says when the host started enforcing.
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Action:    string(action),
			Verdict:   "mode-set",
			Reason:    fmt.Sprintf("the enforcement mode was changed from %s to %s", previous, action) + d.warningText(updated),
		})
		d.announceUnhonoured(updated)
		return control.Response{OK: true, Data: d.withWarnings(map[string]any{"mode": action}, updated)}
	case "policy.reload":
		path := req.Path
		if path == "" {
			path = d.opts.ConfigPath
		}
		// The daemon enforces the policy it was started with. A caller who
		// could point it at another file could switch the enforcement off,
		// so only the configured file is accepted.
		if path != d.opts.ConfigPath {
			return control.Response{OK: false, Error: fmt.Sprintf("the daemon only reloads %s", d.opts.ConfigPath)}
		}
		previous := d.policies.Load()
		compiled, err := d.policies.Reload(path)
		if err != nil {
			return control.Response{OK: false, Error: err.Error()}
		}
		// A policy that names ports the interceptor cannot take is not left
		// half applied.
		if err := d.applyPorts(compiled); err != nil {
			d.policies.Set(previous)
			return control.Response{OK: false, Error: err.Error()}
		}
		if err := d.applyMode(compiled); err != nil {
			d.policies.Set(previous)
			_ = d.applyPorts(previous)
			return control.Response{OK: false, Error: err.Error()}
		}
		d.applyOutput()
		d.counters.PolicyReloads.Add(1)
		d.setPolicyLoaded(time.Now().UTC())
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Action:    string(compiled.Mode),
			Verdict:   "policy-reloaded",
			Reason:    "the policy was reloaded: " + d.describePolicy(compiled, path),
		})
		d.announceUnhonoured(compiled)
		return control.Response{OK: true, Data: d.withWarnings(map[string]any{"mode": compiled.Mode, "zones": len(compiled.Zones)}, compiled)}
	case "ratchet.list":
		return control.Response{OK: true, Data: d.ratchet.List()}
	case "ratchet.export":
		return control.Response{OK: true, Data: d.ratchet.List()}
	case "ratchet.clear":
		pins := d.ratchet.Len()
		d.ratchet.Clear()
		_ = d.ratchet.Save()
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Verdict:   "ratchet-cleared",
			Reason:    fmt.Sprintf("%d pinned endpoints were forgotten", pins),
		})
		return control.Response{OK: true}
	case "ratchet.forget":
		if req.Host == "" {
			return control.Response{OK: false, Error: "name the server or the address to forget"}
		}
		removed := d.ratchet.Forget(req.Host)
		if removed == 0 {
			return control.Response{OK: false, Error: fmt.Sprintf("nothing is pinned for %s", req.Host)}
		}
		_ = d.ratchet.Save()
		d.events.Emit(telemetry.Event{
			Time:      time.Now().UTC(),
			Direction: telemetry.DirectionOutbound,
			Posture:   tlsinspect.PostureUnknown.String(),
			Verdict:   "ratchet-forgot",
			Reason:    fmt.Sprintf("%d pins for %s were forgotten", removed, req.Host),
		})
		return control.Response{OK: true, Data: map[string]any{"forgotten": removed}}
	case "report":
		return control.Response{OK: true, Data: d.report(req.Since, req.GroupBy)}
	case "rules.list":
		return control.Response{OK: true, Data: d.listRules(req.Since)}
	case "report.new":
		return control.Response{OK: true, Data: d.seen.newSince(d.window(req.Since).Start)}
	case "events":
		return d.queryEvents(req)
	case "why":
		return d.why(req.Host)
	case "simulate":
		return d.simulate(req)
	case "report.summary":
		return control.Response{OK: true, Data: d.summary(req.Since)}
	case "cbom.export":
		doc := d.assets.Build(Version, time.Now())
		attachCoverage(doc, d.lifetimeCoverage())
		return control.Response{OK: true, Data: doc}
	default:
		return control.Response{OK: false, Error: fmt.Sprintf("unknown command %q", req.Command)}
	}
}

// ReportGroup is one line of a report.
type ReportGroup struct {
	Key       string `json:"key"`
	Flows     int    `json:"flows"`
	Blocked   int    `json:"blocked"`
	PQC       int    `json:"pqc"`
	Processes string `json:"processes,omitempty"`
	SNIs      string `json:"snis,omitempty"`
	// Names is how many different names the list of programs or servers was
	// drawn from, which is more than it shows when the list is shortened.
	Names int `json:"names,omitempty"`
}

// report summarises what the daemon saw.
func (d *Daemon) report(since string, groupBy string) []ReportGroup {
	connections := d.history.records(d.window(since).Start)
	if groupBy == "" {
		groupBy = "process"
	}
	type bucket struct {
		flows   int
		blocked int
		pqc     int
		values  map[string]bool
	}
	buckets := map[string]*bucket{}
	for _, c := range connections {
		posture, sni, process := c.Posture, c.SNI, c.Process
		var key string
		switch groupBy {
		case "sni":
			key = sni
		case "process":
			key = process
		case "transport":
			key = c.Transport
		default:
			key = posture
		}
		b, ok := buckets[key]
		if !ok {
			b = &bucket{values: map[string]bool{}}
			buckets[key] = b
		}
		b.flows += c.Count
		if c.Verdict == verdictDrop {
			b.blocked += c.Count
		}
		if posture == tlsinspect.PosturePQCNegotiated.String() {
			b.pqc += c.Count
		}
		if groupBy == "process" && sni != "" {
			b.values[sni] = true
		}
		if groupBy == "sni" && process != "unknown" {
			b.values[process] = true
		}
	}
	out := make([]ReportGroup, 0, len(buckets))
	for key, b := range buckets {
		group := ReportGroup{Key: key, Flows: b.flows, Blocked: b.blocked, PQC: b.pqc}
		names := make([]string, 0, len(b.values))
		for v := range b.values {
			names = append(names, v)
		}
		sort.Strings(names)
		group.Names = len(names)
		if len(names) > 5 {
			names = append(names[:5], "...")
		}
		if groupBy == "process" {
			group.SNIs = strings.Join(names, ", ")
		} else {
			group.Processes = strings.Join(names, ", ")
		}
		out = append(out, group)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Flows > out[j].Flows })
	return out
}

// Events returns the events the daemon kept in memory.
func (d *Daemon) Events() []telemetry.Event {
	return d.ring.since(time.Time{})
}

// policyLoaded is when the policy now in force was loaded.
func (d *Daemon) policyLoaded() time.Time {
	d.policyMu.Lock()
	defer d.policyMu.Unlock()
	return d.policyLoadedAt
}

// setPolicyLoaded records the time the policy in force was loaded.
func (d *Daemon) setPolicyLoaded(at time.Time) {
	d.policyMu.Lock()
	defer d.policyMu.Unlock()
	d.policyLoadedAt = at
}
