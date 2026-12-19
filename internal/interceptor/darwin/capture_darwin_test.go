// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build darwin

package darwin

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// These tests open the real capture devices. They need permission to read
// /dev/bpf, which the continuous integration runner is given, and they need a
// network path to a TLS server. A machine that has neither skips them.

func needCapture(t *testing.T) {
	t.Helper()
	if err := Available(); err != nil {
		t.Skipf("the capture devices cannot be opened here: %v", err)
	}
}

func needNetwork(t *testing.T) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "example.com:443", 5*time.Second)
	if err != nil {
		t.Skipf("there is no network path to a TLS server: %v", err)
	}
	conn.Close()
}

func TestARealHandshakeIsSeenOnTheWire(t *testing.T) {
	needCapture(t)
	needNetwork(t)
	m := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Attach(ctx); err != nil {
		t.Fatalf("the capture did not start: %v", err)
	}
	defer m.Detach(context.Background())
	packets := m.Packets(ctx)

	reading, failed := m.source.status()
	if len(reading) == 0 {
		t.Fatalf("no interface is being read; could not read: %v", failed)
	}
	t.Logf("reading %v, could not read %v", reading, failed)
	if lines := m.Describe(); len(lines) < 2 {
		t.Errorf("the description is too short: %v", lines)
	}

	go func() {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", "example.com:443", &tls.Config{ServerName: "example.com"})
		if err == nil {
			conn.Close()
		}
	}()

	deadline := time.After(20 * time.Second)
	for {
		select {
		case p := <-packets:
			if p.Direction != interceptor.Outbound || p.DstPort != 443 || p.Transport != "" || len(p.Payload) == 0 {
				continue
			}
			var hello tlsinspect.ClientHello
			if err := tlsinspect.ParseClientHelloInto(&hello, p.Payload); err != nil || hello.Name() != "example.com" {
				continue
			}
			if !p.Passive {
				t.Error("a message read from a copy was not marked passive")
			}
			return
		case <-deadline:
			t.Fatal("the ClientHello to example.com was not seen")
		}
	}
}

func TestThePortsCanBeChangedWhileCapturing(t *testing.T) {
	needCapture(t)
	m := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Attach(ctx); err != nil {
		t.Fatal(err)
	}
	defer m.Detach(context.Background())
	ports := interceptor.Ports{TLS: []uint16{443, 9443}, Protocols: map[string][]uint16{interceptor.ProtocolSSH: {22}}}
	if err := m.SetPorts(ports); err != nil {
		t.Fatalf("the ports could not be changed: %v", err)
	}
}

func TestTheCaptureStopsWhenAskedTo(t *testing.T) {
	needCapture(t)
	c := newCapturer()
	if _, err := c.start(context.Background(), []uint16{443}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the capture did not stop")
	}
	if reading, _ := c.status(); len(reading) != 0 {
		t.Errorf("the devices are still open: %v", reading)
	}
}

func TestAnInterfaceThatIsNotThereCannotBeBound(t *testing.T) {
	needCapture(t)
	if _, err := bind("nosuch0", []uint16{443}); err == nil {
		t.Error("a device was bound to an interface that does not exist")
	}
}

func TestTheInterfacesToReadAreListed(t *testing.T) {
	for _, name := range wanted() {
		if name == "lo0" {
			t.Error("the loopback is read, where both ends of a connection are local")
		}
	}
}
