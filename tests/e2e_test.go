// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build e2e

// Package e2e drives the whole daemon with a real TLS handshake: a local
// server that offers a hybrid post-quantum key exchange, a client that
// connects to it, and the daemon that watches the handshake and reports what
// it saw.
package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
	"github.com/gardinerd/pqc-netgate/internal/daemon"
	"github.com/gardinerd/pqc-netgate/internal/interceptor"
	"github.com/gardinerd/pqc-netgate/internal/interceptor/synthetic"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// server starts a TLS server that offers a hybrid post-quantum key exchange.
func server(t *testing.T, hybrid bool) (string, func()) {
	t.Helper()
	cert := selfSigned(t)
	config := &tls.Config{Certificates: []tls.Certificate{cert}}
	if hybrid {
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	} else {
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn := c.(*tls.Conn)
				tlsConn.Handshake()
				time.Sleep(50 * time.Millisecond)
			}(conn)
		}
	}()
	return listener.Addr().String(), func() { listener.Close() }
}

// selfSigned makes a certificate for the test server.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake connects to a server and returns the handshake bytes.
func handshake(t *testing.T, address string, hybrid bool) (*wire.Recorder, error) {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return nil, err
	}
	recorder := wire.NewRecorder(conn)
	curves := []tls.CurveID{tls.X25519}
	if hybrid {
		curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	}
	client := tls.Client(recorder, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "localhost",
		CurvePreferences:   curves,
		MinVersion:         tls.VersionTLS12,
	})
	if err := client.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	return recorder, nil
}

// startDaemon starts a daemon with an in-memory interceptor.
func startDaemon(t *testing.T, config string) (*daemon.Daemon, *synthetic.Interceptor, string) {
	t.Helper()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(policyPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	controlPath := filepath.Join(dir, "control.sock")
	syn := synthetic.New()
	d, err := daemon.New(daemon.Options{
		ConfigPath:  policyPath,
		StateDir:    filepath.Join(dir, "state"),
		ControlPath: controlPath,
		Interceptor: syn,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
	return d, syn, controlPath
}

func TestEndToEndHybridHandshakeIsSeen(t *testing.T) {
	address, stop := server(t, true)
	defer stop()

	recorder, err := handshake(t, address, true)
	if err != nil {
		t.Fatalf("the handshake failed: %v", err)
	}
	clientHello := recorder.ClientHelloBytes()
	serverHello := recorder.ServerHelloBytes()
	if clientHello == nil || serverHello == nil {
		t.Fatal("the handshake bytes were not captured")
	}

	_, syn, controlPath := startDaemon(t, "mode = \"audit\"\n")
	syn.Push(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     netipMust("127.0.0.1"),
		SrcPort:   44444,
		DstIP:     netipMust("127.0.0.1"),
		DstPort:   443,
		Payload:   clientHello,
	})
	syn.Push(interceptor.Packet{
		Direction: interceptor.Inbound,
		SrcIP:     netipMust("127.0.0.1"),
		SrcPort:   443,
		DstIP:     netipMust("127.0.0.1"),
		DstPort:   44444,
		Payload:   serverHello,
	})

	waitFor(t, 3*time.Second, func() bool {
		resp, err := control.Call(controlPath, control.Request{Command: "ratchet.list"})
		if err != nil {
			return false
		}
		entries, ok := resp.Data.([]any)
		return ok && len(entries) == 1
	}, "the endpoint should be pinned after a post-quantum handshake")

	resp, err := control.Call(controlPath, control.Request{Command: "stats"})
	if err != nil {
		t.Fatal(err)
	}
	stats, ok := resp.Data.(map[string]any)
	if !ok {
		t.Fatalf("the stats are not readable: %v", resp.Data)
	}
	if stats["pqc_flows"].(float64) < 1 {
		t.Errorf("the post-quantum handshake was not counted: %v", stats)
	}
}

func TestEndToEndClassicalHandshakeIsBlockedInAnEnforcedZone(t *testing.T) {
	address, stop := server(t, false)
	defer stop()

	recorder, err := handshake(t, address, false)
	if err != nil {
		t.Fatalf("the handshake failed: %v", err)
	}
	clientHello := recorder.ClientHelloBytes()

	_, syn, controlPath := startDaemon(t, `
mode = "audit"

[[zones]]
name = "crown-jewels"
action = "enforce"
sni = ["localhost"]
`)
	syn.Push(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     netipMust("127.0.0.1"),
		SrcPort:   44445,
		DstIP:     netipMust("127.0.0.1"),
		DstPort:   443,
		Payload:   clientHello,
	})

	waitFor(t, 3*time.Second, func() bool {
		resp, err := control.Call(controlPath, control.Request{Command: "stats"})
		if err != nil {
			return false
		}
		stats, ok := resp.Data.(map[string]any)
		return ok && stats["flows_blocked"].(float64) >= 1
	}, "the classical handshake should have been blocked")
}

func TestEndToEndCBOMDescribesWhatWasSeen(t *testing.T) {
	address, stop := server(t, true)
	defer stop()

	recorder, err := handshake(t, address, true)
	if err != nil {
		t.Fatalf("the handshake failed: %v", err)
	}
	_, syn, controlPath := startDaemon(t, "mode = \"audit\"\n")
	syn.Push(interceptor.Packet{
		Direction: interceptor.Outbound,
		SrcIP:     netipMust("127.0.0.1"),
		SrcPort:   44446,
		DstIP:     netipMust("127.0.0.1"),
		DstPort:   443,
		Payload:   recorder.ClientHelloBytes(),
	})
	syn.Push(interceptor.Packet{
		Direction: interceptor.Inbound,
		SrcIP:     netipMust("127.0.0.1"),
		SrcPort:   443,
		DstIP:     netipMust("127.0.0.1"),
		DstPort:   44446,
		Payload:   recorder.ServerHelloBytes(),
	})

	waitFor(t, 3*time.Second, func() bool {
		resp, err := control.Call(controlPath, control.Request{Command: "cbom.export"})
		if err != nil {
			return false
		}
		doc, ok := resp.Data.(map[string]any)
		if !ok {
			return false
		}
		components, _ := doc["components"].([]any)
		return len(components) > 0
	}, "the bill of materials should describe the handshake")

	resp, err := control.Call(controlPath, control.Request{Command: "cbom.export"})
	if err != nil {
		t.Fatal(err)
	}
	doc := resp.Data.(map[string]any)
	if doc["bomFormat"] != "CycloneDX" {
		t.Errorf("the bill of materials is not a CycloneDX document: %v", doc["bomFormat"])
	}
	if doc["specVersion"] != "1.6" {
		t.Errorf("the bill of materials is not version 1.6: %v", doc["specVersion"])
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) == 0 {
		t.Error("the bill of materials is empty")
	}
}

// waitFor waits until a condition holds.
func waitFor(t *testing.T, limit time.Duration, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s", message)
}
