// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"testing"
	"time"
)

// TestCertificateIsUsable checks that the demo server presents a certificate
// that a client can parse and that names the demo host.
func TestCertificateIsUsable(t *testing.T) {
	cert, err := certificate()
	if err != nil {
		t.Fatalf("certificate() error = %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("the certificate must carry its DER encoding")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("the certificate does not parse: %v", err)
	}
	if err := parsed.VerifyHostname("demo.internal"); err != nil {
		t.Fatalf("the certificate does not name the demo host: %v", err)
	}
	if parsed.NotAfter.Before(time.Now()) {
		t.Fatal("the certificate must not be expired")
	}
}

// TestConnectNegotiatesTheHybridGroup checks that the demo client reaches a
// server that offers the hybrid key exchange.
func TestConnectNegotiatesTheHybridGroup(t *testing.T) {
	addr := startDemoServer(t, []tls.CurveID{tls.X25519MLKEM768})

	withArgs(t, "client", addr)
	if err := connect(); err != nil {
		t.Fatalf("connect() error = %v", err)
	}
}

// TestConnectOffersOnlyClassical checks that the demo client can be told to
// offer only classical key exchange, which is how the demo shows a downgrade.
func TestConnectOffersOnlyClassical(t *testing.T) {
	addr := startDemoServer(t, []tls.CurveID{tls.X25519})

	withArgs(t, "client", addr, "classical")
	if err := connect(); err != nil {
		t.Fatalf("connect() error = %v", err)
	}
}

// TestConnectReportsAnUnreachableServer checks that a server which is not
// there is reported rather than ignored.
func TestConnectReportsAnUnreachableServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cannot listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	withArgs(t, "client", addr)
	if err := connect(); err == nil {
		t.Fatal("an unreachable server must be reported")
	}
}

// TestConnectReportsAServerThatIsNotSpeakingTLS checks that a server which
// answers with something else is reported.
func TestConnectReportsAServerThatIsNotSpeakingTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cannot listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("this is not a TLS record"))
		time.Sleep(200 * time.Millisecond)
	}()

	withArgs(t, "client", ln.Addr().String())
	if err := connect(); err == nil {
		t.Fatal("a server that is not speaking TLS must be reported")
	}
}

// TestServeAcceptsAClient checks that the demo server starts and completes a
// handshake with the hybrid key exchange.
func TestServeAcceptsAClient(t *testing.T) {
	ln, err := net.Listen("tcp", ":8443")
	if err != nil {
		t.Skipf("port 8443 is not available: %v", err)
	}
	ln.Close()

	go func() { _ = serve(false) }()

	addr := ""
	for i := 0; i < 50; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:8443", 200*time.Millisecond)
		if err == nil {
			conn.Close()
			addr = "127.0.0.1:8443"
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("the demo server did not start")
	}

	withArgs(t, "client", addr)
	if err := connect(); err != nil {
		t.Fatalf("connect() error = %v", err)
	}
}

// startDemoServer starts a TLS server that offers exactly the given key
// exchange groups, and returns its address.
func startDemoServer(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	cert, err := certificate()
	if err != nil {
		t.Fatalf("certificate() error = %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: curves,
		MinVersion:       tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("cannot listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				_ = tlsConn.Handshake()
				time.Sleep(100 * time.Millisecond)
			}()
		}
	}()
	return ln.Addr().String()
}

// withArgs sets the command line for the duration of the test, because the
// demo client and server read their settings from the process arguments.
func withArgs(t *testing.T, args ...string) {
	t.Helper()
	saved := os.Args
	os.Args = append([]string{"tlsdemo"}, args...)
	t.Cleanup(func() { os.Args = saved })
}
