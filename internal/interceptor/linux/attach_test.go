// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package linux

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"
)

// fakeKernel replaces the ways into the kernel with ones that answer in the
// process, for the length of a test.
func fakeKernel(t *testing.T) {
	t.Helper()
	nft, queueFn, dial, socket := newNftConn, openQueue, dialNetfilter, openPacketSocket
	t.Cleanup(func() { newNftConn, openQueue, dialNetfilter, openPacketSocket = nft, queueFn, dial, socket })
	newNftConn = func() (*nftables.Conn, error) {
		return nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
			acks := make([]netlink.Message, 0, len(req)+1)
			for _, r := range req {
				acks = append(acks, netlink.Message{Header: netlink.Header{Type: netlink.Error, Sequence: r.Header.Sequence, PID: r.Header.PID}, Data: make([]byte, 4)})
			}
			if len(acks) == 0 {
				acks = append(acks, netlink.Message{Header: netlink.Header{Type: netlink.Error}, Data: make([]byte, 4)})
			}
			return acks, nil
		}))
	}
	dialNetfilter = func() (*netlink.Conn, error) {
		return nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
			if len(req) == 0 {
				return nil, errors.New("nothing to read")
			}
			return []netlink.Message{acknowledgement(req[0])}, nil
		}), nil
	}
}

func TestAttachAndDetach(t *testing.T) {
	fakeKernel(t)
	i := New(Options{})
	if i.Complete() || i.Reason() == "" {
		t.Fatal("an interceptor that is not attached says it sees everything")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := i.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	if !i.Complete() || i.Reason() != "" {
		t.Fatal("an attached interceptor says it is not intercepting")
	}
	renewed := i.renewed
	if err := i.Detach(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-renewed:
	default:
		t.Fatal("Detach returned while the rules were still being renewed")
	}
}

func TestAttachReportsWhatItCouldNotReach(t *testing.T) {
	fakeKernel(t)
	openQueue = func(uint16, uint16) (*queue, error) { return nil, errors.New("no queue") }
	if err := New(Options{}).Attach(context.Background()); err == nil {
		t.Error("attached without a queue")
	}
	newNftConn = func() (*nftables.Conn, error) { return nil, errors.New("no nftables") }
	if err := New(Options{}).Attach(context.Background()); err == nil || !strings.Contains(err.Error(), "no nftables") {
		t.Errorf("err = %v", err)
	}
}

func TestNewQueue(t *testing.T) {
	fakeKernel(t)
	if _, err := newQueue(familyAny, 4200); err != nil {
		t.Fatal(err)
	}
	dialNetfilter = func() (*netlink.Conn, error) {
		return nltest.Dial(func([]netlink.Message) ([]netlink.Message, error) { return nil, errors.New("refused") }), nil
	}
	if _, err := newQueue(familyAny, 4200); err == nil {
		t.Error("a queue the kernel would not bind was returned")
	}
	dialNetfilter = func() (*netlink.Conn, error) { return nil, errors.New("no socket") }
	if _, err := newQueue(familyAny, 4200); err == nil {
		t.Error("a queue with no socket was returned")
	}
}

func TestKeepAliveSaysWhenItCannotStart(t *testing.T) {
	fakeKernel(t)
	newNftConn = func() (*nftables.Conn, error) { return nil, errors.New("no nftables") }
	i := New(Options{})
	done := make(chan struct{})
	i.keepAlive(context.Background(), &queue{}, nil, done)
	<-done
	select {
	case err := <-i.Drift():
		if !strings.Contains(err.Error(), "cannot keep the firewall rules in force") {
			t.Fatalf("err = %v", err)
		}
	default:
		t.Fatal("nothing was reported")
	}
}

func TestRenewAlive(t *testing.T) {
	conn, sent := testConn(t)
	if err := renewAlive(conn); err != nil {
		t.Fatal(err)
	}
	if !mentions(*sent, aliveSetName) {
		t.Fatal("the renewal does not name the set")
	}
}

func TestInstallReset(t *testing.T) {
	conn, sent := testConn(t)
	if err := installReset(conn); err != nil {
		t.Fatal(err)
	}
	if !mentions(*sent, ResetChain) {
		t.Fatal("the reset chain was not installed")
	}
	if rule := resetRule(); rule.Chain.Name != ResetChain || len(rule.Exprs) != 5 {
		t.Fatalf("rule %+v", rule)
	}
}

func TestWatchForDriftStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { New(Options{}).watchForDrift(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch outlived its context")
	}
}

func TestRestore(t *testing.T) {
	fakeKernel(t)
	i := New(Options{})
	if err := i.Restore(); err == nil {
		t.Fatal("rules were restored by an interceptor that is not attached")
	}
	i.conn, _ = newNftConn()
	if err := i.Restore(); err != nil {
		t.Fatal(err)
	}
	if !i.resets.Load() {
		t.Fatal("the reset chain was not put back")
	}
}

func TestSetPortsReplacesTheRules(t *testing.T) {
	conn, sent := testConn(t)
	i := New(Options{})
	other := interceptor.Ports{TLS: []uint16{9443}}
	if err := i.SetPorts(other); err != nil || len(*sent) != 0 {
		t.Fatalf("before attaching: err %v, %d messages", err, len(*sent))
	}
	i.conn, i.attached = conn, true
	if err := i.SetPorts(other); err != nil || len(*sent) != 0 {
		t.Fatalf("the same ports again: err %v, %d messages", err, len(*sent))
	}
	if err := i.SetPorts(interceptor.Ports{TLS: []uint16{443, 853}}); err != nil {
		t.Fatal(err)
	}
	if len(*sent) == 0 || len(i.currentPorts().TLS) != 2 {
		t.Fatal("the rules were not replaced")
	}
}

func TestSetPortsKeepsTheOldPortsWhenTheKernelRefuses(t *testing.T) {
	conn, err := nftables.New(nftables.WithTestDial(func([]netlink.Message) ([]netlink.Message, error) {
		return nil, errors.New("refused")
	}))
	if err != nil {
		t.Fatal(err)
	}
	i := New(Options{Ports: []uint16{443}})
	i.conn, i.attached = conn, true
	if err := i.SetPorts(interceptor.Ports{TLS: []uint16{853}}); err == nil {
		t.Fatal("ports the kernel refused were accepted")
	}
	if got := i.currentPorts().TLS; len(got) != 1 || got[0] != 443 {
		t.Fatalf("the ports are %v, want the old ones", got)
	}
}

func TestMonitorLifecycle(t *testing.T) {
	fakeKernel(t)
	var peer int
	openPacketSocket = func() (int, error) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		peer = fds[1]
		return fds[0], nil
	}
	m := NewMonitor()
	if len(m.Describe()) != 2 {
		t.Fatal("the monitor does not describe itself")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(peer)
	if err := m.SetPorts(interceptor.Ports{TLS: []uint16{443, 853}}); err != nil {
		t.Fatal(err)
	}
	out := m.Packets(ctx)
	if err := m.Verdict(ctx, interceptor.Packet{}, interceptor.VerdictDrop); err != nil {
		t.Fatal(err)
	}
	if err := m.Detach(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case _, open := <-out:
		if open {
			t.Fatal("a packet came out of an empty socket")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the socket did not end the reader")
	}
	if err := m.Detach(ctx); err != nil {
		t.Fatal("detaching twice is an error")
	}
}

func TestMonitorAttachReportsAFailure(t *testing.T) {
	fakeKernel(t)
	openPacketSocket = func() (int, error) { return -1, unix.EPERM }
	if err := NewMonitor().Attach(context.Background()); !errors.Is(err, unix.EPERM) {
		t.Fatalf("err = %v", err)
	}
}

func TestMonitorExpireStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), helloHold/2)
	defer cancel()
	NewMonitor().expire(ctx)
}
