// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/policy"
	"github.com/gardinerd/pqc-netgate/internal/telemetry"
)

// failClosedStub is an interceptor that can hold packets back in the
// operating system.
type failClosedStub struct {
	*stubInterceptor
	closed bool
}

func (f failClosedStub) FailsClosed() bool { return f.closed }

const failClosedPolicy = `
mode = "audit"

[[zones]]
name = "vault"
action = "enforce"
cidrs = ["10.1.0.0/16"]
on_failure = "block"
`

func packetTo(direction interceptor.Direction, from, to string) interceptor.Packet {
	return interceptor.Packet{Direction: direction, SrcIP: netip.MustParseAddr(from), DstIP: netip.MustParseAddr(to)}
}

func TestAZoneRefusesWhatTheDaemonCannotJudge(t *testing.T) {
	d := newDaemon(t, failClosedPolicy)
	d.opts.Interceptor = failClosedStub{newStubInterceptor(), true}

	zone, refuse := d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "10.1.2.3"))
	if !refuse || zone != "vault" {
		t.Errorf("an outbound packet to the zone is refused = %v by %q", refuse, zone)
	}
	zone, refuse = d.refusesUnjudged(packetTo(interceptor.Inbound, "10.1.2.3", "192.168.1.5"))
	if !refuse || zone != "vault" {
		t.Errorf("an answer from the zone is refused = %v by %q", refuse, zone)
	}
	if _, refuse = d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "198.51.100.1")); refuse {
		t.Error("a packet to another address is refused")
	}
	if _, refuse = d.refusesUnjudged(packetTo(interceptor.Inbound, "192.168.1.5", "10.1.2.3")); refuse {
		t.Error("a packet from this host to the zone, seen as inbound, is judged by the wrong end")
	}
}

func TestAZoneDoesNotRefuseWhenTheInterceptorCannotHoldPackets(t *testing.T) {
	d := newDaemon(t, failClosedPolicy)
	for name, in := range map[string]interceptor.Interceptor{
		"an interceptor that cannot fail closed": failClosedStub{newStubInterceptor(), false},
		"an interceptor without the capability":  newStubInterceptor(),
	} {
		d.opts.Interceptor = in
		if _, refuse := d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "10.1.2.3")); refuse {
			t.Errorf("%s: the packet is refused, so the refusal would last only while the daemon runs", name)
		}
	}
}

func TestAWorkerThatFailedIsRefusedInAStrictZone(t *testing.T) {
	d := newDaemon(t, failClosedPolicy)
	d.opts.Interceptor = failClosedStub{newStubInterceptor(), true}
	// The engine answers a panic with a decision that says it failed. The
	// daemon asks the same question of it as of an answer that never came.
	if _, refuse := d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "10.1.9.9")); !refuse {
		t.Error("a packet to the zone is not refused after the decision path failed")
	}
}

func TestTheDaemonWarnsOfAStrictZoneItCannotHonour(t *testing.T) {
	d := newDaemon(t, failClosedPolicy)
	compiled := d.policies.Load()

	d.opts.Interceptor = failClosedStub{newStubInterceptor(), true}
	for _, w := range d.warnings(compiled) {
		if strings.Contains(w, "cannot honour") {
			t.Errorf("an interceptor that can fail closed was warned about: %s", w)
		}
	}

	for name, in := range map[string]interceptor.Interceptor{
		"an interceptor that cannot hold packets": failClosedStub{newStubInterceptor(), false},
		"an interceptor without the capability":   newStubInterceptor(),
	} {
		d.opts.Interceptor = in
		var found string
		for _, w := range d.warnings(compiled) {
			if strings.Contains(w, "cannot honour") {
				found = w
			}
		}
		if !strings.Contains(found, `"vault"`) || !strings.Contains(found, "10.1.0.0/16") {
			t.Errorf("%s: the warning is %q, want it to name the zone and its addresses", name, found)
		}
		if !strings.Contains(d.describePolicy(compiled, ""), "cannot honour") {
			t.Errorf("%s: the policy-loaded event does not carry the warning", name)
		}
	}
}

type reasoningStub struct{ failClosedStub }

func (reasoningStub) FailClosedReason() string {
	return "the filters could not be installed: access denied"
}

func TestTheWarningGivesTheInterceptorsOwnReason(t *testing.T) {
	d := newDaemon(t, failClosedPolicy)
	d.opts.Interceptor = reasoningStub{failClosedStub{newStubInterceptor(), false}}
	var found string
	for _, w := range d.warnings(d.policies.Load()) {
		if strings.Contains(w, "cannot honour") {
			found = w
		}
	}
	if !strings.Contains(found, "access denied") {
		t.Errorf("the warning is %q, want the interceptor's reason", found)
	}
}

func TestStatusSaysWhetherTheZonesThatFailClosedAreHeld(t *testing.T) {
	status := func(d *Daemon) string {
		resp := d.Handle(control.Request{Command: "status"})
		if !resp.OK {
			t.Fatalf("status failed: %s", resp.Error)
		}
		held, _ := resp.Data.(map[string]any)["fail_closed"].(string)
		return held
	}

	d := newDaemon(t, failClosedPolicy)
	d.opts.Interceptor = failClosedStub{newStubInterceptor(), true}
	if got := status(d); !strings.Contains(got, `held for "vault"`) || strings.Contains(got, "not held") {
		t.Errorf("a held zone is reported as %q", got)
	}

	d.opts.Interceptor = failClosedStub{newStubInterceptor(), false}
	if got := status(d); !strings.HasPrefix(got, `not held for "vault"`) || !strings.Contains(got, "no way to keep a connection closed") {
		t.Errorf("a zone that cannot be held is reported as %q", got)
	}

	d.opts.Interceptor = reasoningStub{failClosedStub{newStubInterceptor(), false}}
	if got := status(d); !strings.Contains(got, "access denied") {
		t.Errorf("the interceptor's reason is lost: %q", got)
	}

	plain := newDaemon(t, `mode = "audit"`)
	if got := status(plain); got != "" {
		t.Errorf("a policy with no such zone reports %q", got)
	}
}

// holdingSynthetic is the synthetic interceptor claiming to keep a connection
// closed while the daemon is gone, which is what a strict zone asks for.
type holdingSynthetic struct{ *synthetic.Interceptor }

func (holdingSynthetic) FailsClosed() bool { return true }

func TestAnUnreadablePayloadIsRefusedInAStrictZoneAndAllowedElsewhere(t *testing.T) {
	dir := t.TempDir()
	syn := synthetic.New()
	d, err := New(Options{
		ConfigPath:  writeConfig(t, dir, failClosedPolicy),
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: filepath.Join(dir, "control.sock"),
		Interceptor: holdingSynthetic{syn},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("the daemon stopped with %v", err)
		}
	})

	garbage := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0x00}
	push := func(to string) {
		syn.Push(interceptor.Packet{
			Direction: interceptor.Outbound,
			SrcIP:     netip.MustParseAddr("192.168.1.5"),
			SrcPort:   50000,
			DstIP:     netip.MustParseAddr(to),
			DstPort:   443,
			Payload:   garbage,
		})
	}
	push("10.1.2.3")
	push("198.51.100.1")
	waitFor(t, 5*time.Second, func() bool { return len(syn.Verdicts()) == 2 }, "the daemon did not answer both packets")

	verdicts := syn.Verdicts()
	if verdicts[0].Verdict != interceptor.VerdictDrop {
		t.Errorf("an unreadable payload to the zone got %v, want drop", verdicts[0].Verdict)
	}
	if verdicts[1].Verdict != interceptor.VerdictAccept {
		t.Errorf("an unreadable payload to another address got %v, want accept", verdicts[1].Verdict)
	}
	waitFor(t, 5*time.Second, func() bool {
		for _, e := range d.Events() {
			if e.Verdict == "drop" && e.Zone == "vault" && strings.Contains(e.Reason, "refuses what it cannot judge") {
				return true
			}
		}
		return false
	}, "the refusal was not written to the trail")
}

func TestAZoneThatCannotBeHeldIsRaisedAsADegradation(t *testing.T) {
	d := newDaemon(t, failClosedPolicy)
	compiled := d.policies.Load()
	degraded := func() (found []telemetry.Event) {
		for _, e := range d.Events() {
			if e.Verdict == verdictDegraded {
				found = append(found, e)
			}
		}
		return found
	}

	d.opts.Interceptor = failClosedStub{newStubInterceptor(), true}
	d.announceUnhonoured(compiled)
	if got := degraded(); len(got) != 0 {
		t.Fatalf("a daemon that can hold the zone raised %d degradations", len(got))
	}

	d.opts.Interceptor = failClosedStub{newStubInterceptor(), false}
	d.announceUnhonoured(compiled)
	waitFor(t, 5*time.Second, func() bool { return len(degraded()) == 1 }, "the zone that cannot be held was not recorded as a degradation")
	got := degraded()[0]
	if !strings.Contains(got.Reason, `"vault"`) || !strings.Contains(got.Reason, "cannot honour") {
		t.Errorf("the degradation says %q, want it to name the zone and say it cannot be honoured", got.Reason)
	}
	if kind := alertKind(got, []string{policy.AlertDegraded}); kind != policy.AlertDegraded {
		t.Errorf("the degradation raises the %q alert, want %q", kind, policy.AlertDegraded)
	}
}

// Each cause of a degradation is raised on its own: one that was raised a
// moment ago must not keep the next from reaching the people it is for.
func TestDegradationsAreLimitedByTheirCauseAndNotAsOne(t *testing.T) {
	// The output is built by hand, without the goroutine that empties the
	// queue, so that the test can count what was queued.
	o := &output{queue: make(chan alert, 16)}
	o.limiter.now = time.Now
	o.alerts.On = []string{policy.AlertDegraded}
	for _, reason := range []string{"the read-only socket is not available", `zone "vault" cannot be honoured`, `zone "vault" cannot be honoured`} {
		o.observe(telemetry.Event{Verdict: verdictDegraded, Reason: reason})
	}
	if got := len(o.queue); got != 2 {
		t.Errorf("%d alerts were queued, want one for each distinct cause", got)
	}
	o.observe(telemetry.Event{Verdict: verdictShed})
	o.observe(telemetry.Event{Verdict: verdictShed})
	if got := len(o.queue); got != 3 {
		t.Errorf("%d alerts were queued after two sheds, want the sheds to share one", got)
	}
}

const pinnedZonePolicy = failClosedPolicy + `
[[zones]]
name = "partners"
action = "ratchet"
cidrs = ["203.0.113.0/24"]
on_failure = "block"
`

// pinHolding is an interceptor that can hold individual addresses while the
// daemon is gone, and records the addresses it was given.
type pinHolding struct {
	failClosedStub
	mu   sync.Mutex
	sets [][]netip.Addr
	err  error
}

func (p *pinHolding) FailsClosedPinned() bool { return true }

func (p *pinHolding) SetPinned(addrs []netip.Addr) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sets = append(p.sets, append([]netip.Addr(nil), addrs...))
	return p.err
}

func (p *pinHolding) last() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sets) == 0 {
		return nil
	}
	return p.sets[len(p.sets)-1]
}

func newPinHolding() *pinHolding {
	return &pinHolding{failClosedStub: failClosedStub{newStubInterceptor(), true}}
}

func TestAPinnedAddressOfARatchetZoneIsRefusedAndAnUnpinnedOneIsNot(t *testing.T) {
	d := newDaemon(t, pinnedZonePolicy)
	d.opts.Interceptor = newPinHolding()
	d.ratchet.Pin("partner.example", "203.0.113.9", 0, "X25519MLKEM768")

	zone, refuse := d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "203.0.113.9"))
	if !refuse || zone != "partners" {
		t.Errorf("a packet to the pinned address is refused = %v by %q", refuse, zone)
	}
	if _, refuse = d.refusesUnjudged(packetTo(interceptor.Inbound, "203.0.113.9", "192.168.1.5")); !refuse {
		t.Error("an answer from the pinned address is not refused")
	}
	if _, refuse = d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "203.0.113.10")); refuse {
		t.Error("a packet to an address of the zone that has no pin is refused")
	}
	if _, refuse = d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "198.51.100.9")); refuse {
		t.Error("a packet outside the zone is refused")
	}
	// The enforce zone still refuses every address, pinned or not.
	if zone, refuse = d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "10.1.2.3")); !refuse || zone != "vault" {
		t.Errorf("the enforce zone refuses = %v by %q", refuse, zone)
	}

	// An interceptor that can hold ranges and not single addresses refuses
	// the enforce zone's addresses and none of the ratchet zone's.
	d.opts.Interceptor = failClosedStub{newStubInterceptor(), true}
	if _, refuse = d.refusesUnjudged(packetTo(interceptor.Outbound, "192.168.1.5", "203.0.113.9")); refuse {
		t.Error("the pinned address is refused by an interceptor that cannot keep it closed after the daemon is gone")
	}
}

func TestOnlyTheAddressesInTheRangesOfAPinnedZoneAreHeld(t *testing.T) {
	d := newDaemon(t, pinnedZonePolicy)
	held := newPinHolding()
	d.opts.Interceptor = held
	d.ratchet.Pin("partner.example", "203.0.113.9", 0, "X25519MLKEM768")
	d.ratchet.Pin("other.example", "198.51.100.9", 0, "X25519MLKEM768")
	d.ratchet.Pin("vault.example", "10.1.2.3", 0, "X25519MLKEM768")
	d.ratchet.Pin("ssh://partner", "203.0.113.20", 0, "mlkem768x25519-sha256")

	if err := d.applyPorts(d.policies.Load()); err != nil {
		t.Fatal(err)
	}
	got := held.last()
	if len(got) != 1 || got[0] != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("the held addresses are %v, want the TLS pin inside the zone only", got)
	}
	if ports := portsOf(d.policies.Load()); len(ports.FailClosedPinned) != 1 || len(ports.FailClosed) != 1 {
		t.Errorf("the ports are %+v, want one range of each kind", ports)
	}
}

func TestTheHeldAddressesFollowThePins(t *testing.T) {
	d := newDaemon(t, pinnedZonePolicy)
	held := newPinHolding()
	d.opts.Interceptor = held
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.followPins(ctx)

	d.ratchet.Pin("partner.example", "203.0.113.9", 0, "X25519MLKEM768")
	waitFor(t, 5*time.Second, func() bool { return len(held.last()) == 1 }, "a new pin was not given to the interceptor")
	d.ratchet.Forget("203.0.113.9")
	waitFor(t, 5*time.Second, func() bool { return len(held.last()) == 0 }, "a forgotten pin was not taken away from the interceptor")
}

func TestAddressesThatCannotAllBeHeldAreRaisedAsADegradation(t *testing.T) {
	d := newDaemon(t, pinnedZonePolicy)
	held := newPinHolding()
	held.err = errors.New("9000 addresses have a pin and only 8192 can be held")
	d.opts.Interceptor = held
	d.holdPinned(d.policies.Load())
	waitFor(t, 5*time.Second, func() bool {
		for _, e := range d.Events() {
			if e.Verdict == verdictDegraded && strings.Contains(e.Reason, "only 8192 can be held") {
				return true
			}
		}
		return false
	}, "the pins that could not be held were not recorded")
}

func TestAPinnedZoneNeedsAnInterceptorThatCanHoldASingleAddress(t *testing.T) {
	d := newDaemon(t, pinnedZonePolicy)
	compiled := d.policies.Load()
	cannot := func() []string {
		var out []string
		for _, w := range d.warnings(compiled) {
			if strings.Contains(w, "cannot honour") {
				out = append(out, w)
			}
		}
		return out
	}

	d.opts.Interceptor = newPinHolding()
	if got := cannot(); len(got) != 0 {
		t.Errorf("an interceptor that holds both kinds was warned about: %v", got)
	}

	// An interceptor that holds ranges and not single addresses honours the
	// enforce zone and not the ratchet zone.
	d.opts.Interceptor = failClosedStub{newStubInterceptor(), true}
	got := cannot()
	if len(got) != 1 || !strings.Contains(got[0], `"partners"`) || !strings.Contains(got[0], "pinned addresses alone") {
		t.Errorf("the warnings are %v, want one that names the ratchet zone and says why", got)
	}
	status := d.failClosedStatus()
	if !strings.Contains(status, `held for "vault"`) || !strings.Contains(status, `not held for "partners"`) {
		t.Errorf("the status is %q, want it to say which zone is held and which is not", status)
	}

	d.opts.Interceptor = newPinHolding()
	if status := d.failClosedStatus(); !strings.Contains(status, `held for the pinned addresses of "partners"`) {
		t.Errorf("the status is %q, want it to say the ratchet zone holds its pinned addresses", status)
	}
}
