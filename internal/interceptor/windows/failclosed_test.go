// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
)

func prefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestThePlanHoldsTheNewConnectionsOfEachFamilyAndTransport(t *testing.T) {
	ports := interceptor.Ports{
		TLS:        []uint16{443, 8443},
		Protocols:  map[string][]uint16{"ssh": {22}},
		FailClosed: prefixes("10.1.0.0/16", "2001:db8::/48", "192.0.2.7/32"),
	}
	plan := strictPlan(ports)
	if len(plan) != 4 {
		t.Fatalf("the plan has %d rules, want TCP and UDP for each of two families", len(plan))
	}
	want := []struct {
		v6, udp  bool
		prefixes []netip.Prefix
		ports    []uint16
	}{
		{false, false, prefixes("10.1.0.0/16", "192.0.2.7/32"), []uint16{22, 443, 8443}},
		{false, true, prefixes("10.1.0.0/16", "192.0.2.7/32"), []uint16{443, 8443}},
		{true, false, prefixes("2001:db8::/48"), []uint16{22, 443, 8443}},
		{true, true, prefixes("2001:db8::/48"), []uint16{443, 8443}},
	}
	for n, w := range want {
		got := plan[n]
		if got.V6 != w.v6 || got.UDP != w.udp {
			t.Errorf("rule %d is v6=%v udp=%v, want v6=%v udp=%v", n, got.V6, got.UDP, w.v6, w.udp)
		}
		if len(got.Prefixes) != len(w.prefixes) {
			t.Errorf("rule %d has the ranges %v, want %v", n, got.Prefixes, w.prefixes)
		}
		if len(got.Ports) != len(w.ports) {
			t.Errorf("rule %d has the ports %v, want %v", n, got.Ports, w.ports)
			continue
		}
		for k := range w.ports {
			if got.Ports[k] != w.ports[k] {
				t.Errorf("rule %d has the ports %v, want %v", n, got.Ports, w.ports)
			}
		}
	}
}

func TestThePlanIsEmptyWithoutRanges(t *testing.T) {
	if plan := strictPlan(interceptor.Ports{TLS: []uint16{443}}); len(plan) != 0 {
		t.Fatalf("the plan is %v for no ranges", plan)
	}
}

func TestThePlanWritesAMappedRangeAsIPv4(t *testing.T) {
	plan := strictPlan(interceptor.Ports{TLS: []uint16{443}, FailClosed: prefixes("::ffff:10.1.0.0/112")})
	if len(plan) != 2 || plan[0].V6 || plan[0].Prefixes[0] != netip.MustParsePrefix("10.1.0.0/16") {
		t.Fatalf("the plan is %+v, want the IPv4 range 10.1.0.0/16", plan)
	}
}

// fakeGuard records what the interceptor asks of the platform.
type fakeGuard struct {
	mu      sync.Mutex
	applied [][]strictRule
	closed  int
	left    int
	err     error
}

func (g *fakeGuard) Leave() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.left++
	return nil
}

func (g *fakeGuard) Apply(plan []strictRule) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.applied = append(g.applied, plan)
	return g.err
}

func (g *fakeGuard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed++
	return nil
}

func (g *fakeGuard) last() []strictRule {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.applied) == 0 {
		return nil
	}
	return g.applied[len(g.applied)-1]
}

func withGuard(t *testing.T, g *fakeGuard) {
	t.Helper()
	previous := newStrictGuard
	t.Cleanup(func() { newStrictGuard = previous })
	newStrictGuard = func() strictGuard { return g }
}

func strictOptions(observe bool) Options {
	return Options{Ports: []uint16{443}, ObserveOnly: observe}
}

func TestAHoldingDaemonInstallsTheFiltersAndRemovesThemWhenItStops(t *testing.T) {
	g := &fakeGuard{}
	withGuard(t, g)
	i := New(strictOptions(false))
	if err := i.SetPorts(interceptor.Ports{TLS: []uint16{443}, FailClosed: prefixes("10.1.0.0/16")}); err != nil {
		t.Fatal(err)
	}
	d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
	if err := i.start(d); err != nil {
		t.Fatal(err)
	}
	if got := g.last(); len(got) != 2 {
		t.Fatalf("the filters installed are %v, want the TCP and the UDP rule", got)
	}
	if !i.FailsClosed() || i.FailClosedReason() != "" {
		t.Errorf("a holding daemon with its filters in place does not fail closed: %q", i.FailClosedReason())
	}
	if !contains(joined(i.Describe()), "Windows Filtering Platform") {
		t.Errorf("the doctor command is not told of the filters: %v", i.Describe())
	}

	if err := i.SetPorts(interceptor.Ports{TLS: []uint16{443}, FailClosed: prefixes("10.1.0.0/16", "2001:db8::/48")}); err != nil {
		t.Fatal(err)
	}
	if got := g.last(); len(got) != 4 {
		t.Errorf("after the ranges changed the filters are %v, want four rules", got)
	}

	if err := i.Detach(t.Context()); err != nil {
		t.Fatal(err)
	}
	if g.closed != 1 {
		t.Errorf("the filters were removed %d times when the daemon stopped, want once", g.closed)
	}
	if i.FailsClosed() {
		t.Error("a daemon that has stopped says it fails closed")
	}
}

func joined(lines []string) string {
	out := ""
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}

func TestADaemonWithoutZonesStillRemovesWhatAnEarlierOneLeft(t *testing.T) {
	g := &fakeGuard{}
	withGuard(t, g)
	i := New(strictOptions(false))
	d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
	if err := i.start(d); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	if len(g.applied) != 1 || len(g.applied[0]) != 0 {
		t.Fatalf("the daemon asked for %v, want an empty plan that clears the filters of an earlier daemon", g.applied)
	}
}

func TestADaemonThatOnlyObservesNeverLeavesAFilterThatWaitsForIt(t *testing.T) {
	g := &fakeGuard{}
	withGuard(t, g)
	i := New(strictOptions(true))
	if err := i.SetPorts(interceptor.Ports{TLS: []uint16{443}, FailClosed: prefixes("10.1.0.0/16")}); err != nil {
		t.Fatal(err)
	}
	d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
	if err := i.start(d); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	if len(g.last()) != 0 {
		t.Errorf("an observing daemon installed %v, which would refuse the zone for good", g.last())
	}
	if i.FailsClosed() || i.FailClosedReason() == "" {
		t.Error("an observing daemon claims that it fails closed")
	}
}

func TestAFailureToInstallTheFiltersIsReportedAndNotHidden(t *testing.T) {
	g := &fakeGuard{err: errors.New("the base filtering engine is not running")}
	withGuard(t, g)
	i := New(strictOptions(false))
	_ = i.SetPorts(interceptor.Ports{TLS: []uint16{443}, FailClosed: prefixes("10.1.0.0/16")})
	d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
	if err := i.start(d); err != nil {
		t.Fatalf("the daemon did not start although only the filters failed: %v", err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	if i.FailsClosed() {
		t.Error("a daemon whose filters failed says it fails closed")
	}
	if got := i.FailClosedReason(); !contains(got, "base filtering engine") {
		t.Errorf("the reason is %q, want the cause", got)
	}
}

func TestWithoutAPlatformGuardTheDaemonSaysItCannotFailClosed(t *testing.T) {
	previous := newStrictGuard
	t.Cleanup(func() { newStrictGuard = previous })
	newStrictGuard = func() strictGuard { return nil }
	i := New(strictOptions(false))
	d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
	if err := i.start(d); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Detach(t.Context()) }()
	if i.FailsClosed() || !contains(i.FailClosedReason(), "not available") {
		t.Errorf("the reason is %q", i.FailClosedReason())
	}
}

func TestAStoppedDaemonLeavesTheBlocksOfItsZonesAndNothingElse(t *testing.T) {
	for _, c := range []struct {
		name      string
		failClose bool
		left      int
		closed    int
	}{
		{"with a zone that fails closed", true, 1, 0},
		{"with no such zone", false, 0, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := &fakeGuard{}
			withGuard(t, g)
			i := New(strictOptions(false))
			ports := interceptor.Ports{TLS: []uint16{443}}
			if c.failClose {
				ports.FailClosed = prefixes("10.1.0.0/16")
			}
			if err := i.SetPorts(ports); err != nil {
				t.Fatal(err)
			}
			d := &wiredDiverter{reads: [][][]byte{nil, nil}, hold: newHoldFake()}
			if err := i.start(d); err != nil {
				t.Fatal(err)
			}
			if err := i.Leave(t.Context()); err != nil {
				t.Fatal(err)
			}
			if g.left != c.left || g.closed != c.closed {
				t.Errorf("the guard was left %d times and closed %d times, want %d and %d", g.left, g.closed, c.left, c.closed)
			}
			if i.FailsClosed() {
				t.Error("a daemon that has stopped says it fails closed")
			}
		})
	}
}
