// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// selfSigned returns a certificate for the loopback address, so that the
// probe can be pointed at a server the test controls.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("cannot generate a key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cannot create a certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsServer starts a TLS server that offers exactly the given key exchange
// groups, and returns the address to probe.
func tlsServer(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{selfSigned(t)},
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
				// The connection is held open briefly so that the client can
				// finish reading the server's flight.
				time.Sleep(200 * time.Millisecond)
			}()
		}
	}()
	return ln.Addr().String()
}

// TestProbeClassicalEndpoint checks that an endpoint which answers with a
// classical key exchange is reported as classical.
func TestProbeClassicalEndpoint(t *testing.T) {
	addr := tlsServer(t, []tls.CurveID{tls.X25519})

	res := Probe(addr, Options{InsecureSkipVerify: true, ServerName: "localhost", Timeout: 5 * time.Second})

	if res.Error != "" {
		t.Fatalf("Probe() error = %q", res.Error)
	}
	if res.PQC {
		t.Fatal("a classical endpoint must not be reported as post-quantum")
	}
	if res.Posture != tlsinspect.PosturePQCOfferedServerClassical {
		t.Fatalf("posture = %s, want %s", res.Posture, tlsinspect.PosturePQCOfferedServerClassical)
	}
	if res.GroupID != tlsinspect.GroupX25519 {
		t.Fatalf("group = %s, want %s", tlsinspect.GroupName(res.GroupID), tlsinspect.GroupName(tlsinspect.GroupX25519))
	}
	if res.TLSVersion == "" {
		t.Fatal("the negotiated protocol version must be reported")
	}
	if res.Address == "" {
		t.Fatal("the address that was reached must be reported")
	}
	if res.Duration <= 0 {
		t.Fatal("the duration of the probe must be reported")
	}
}

// TestProbePostQuantumEndpoint checks that an endpoint which answers with the
// hybrid key exchange is recognised.
func TestProbePostQuantumEndpoint(t *testing.T) {
	addr := tlsServer(t, []tls.CurveID{tls.X25519MLKEM768})

	res := Probe(addr, Options{InsecureSkipVerify: true, ServerName: "localhost", Timeout: 5 * time.Second})

	if res.Error != "" {
		t.Fatalf("Probe() error = %q", res.Error)
	}
	if !res.PQC {
		t.Fatalf("a hybrid endpoint must be reported as post-quantum, posture was %s", res.Posture)
	}
	if res.Posture != tlsinspect.PosturePQCNegotiated {
		t.Fatalf("posture = %s, want %s", res.Posture, tlsinspect.PosturePQCNegotiated)
	}
	if res.GroupID != tlsinspect.GroupX25519MLKEM768 {
		t.Fatalf("group = %s, want %s", tlsinspect.GroupName(res.GroupID), tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768))
	}
	if res.Group != tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768) {
		t.Fatalf("group name = %q, want %q", res.Group, tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768))
	}
}

// TestProbeExpectPostQuantumFails checks that a caller who expects a
// post-quantum handshake is told when the endpoint does not offer one.
func TestProbeExpectPostQuantumFails(t *testing.T) {
	addr := tlsServer(t, []tls.CurveID{tls.X25519})

	res := Probe(addr, Options{InsecureSkipVerify: true, ServerName: "localhost", ExpectPQC: true})

	if res.Error != ErrNotPQC.Error() {
		t.Fatalf("error = %q, want %q", res.Error, ErrNotPQC.Error())
	}
}

// TestProbeExpectPostQuantumPasses checks that a post-quantum endpoint does
// not raise the expectation error.
func TestProbeExpectPostQuantumPasses(t *testing.T) {
	addr := tlsServer(t, []tls.CurveID{tls.X25519MLKEM768})

	res := Probe(addr, Options{InsecureSkipVerify: true, ServerName: "localhost", ExpectPQC: true})

	if res.Error != "" {
		t.Fatalf("Probe() error = %q", res.Error)
	}
}

// TestProbeOffersTheHybridGroup checks that the probe reports the groups it
// offered, so that an operator can see that the client side was ready.
func TestProbeOffersTheHybridGroup(t *testing.T) {
	addr := tlsServer(t, []tls.CurveID{tls.X25519MLKEM768})

	res := Probe(addr, Options{InsecureSkipVerify: true, ServerName: "localhost"})

	if len(res.Offered) == 0 {
		t.Fatal("the offered groups must be reported")
	}
	found := false
	for _, g := range res.Offered {
		if g == tlsinspect.GroupName(tlsinspect.GroupX25519MLKEM768) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the hybrid group was not offered, offered groups were %v", res.Offered)
	}
}

// TestProbeMalformedTarget checks that a target without a port is reported
// rather than attempted.
func TestProbeMalformedTarget(t *testing.T) {
	res := Probe("example.invalid", Options{})

	if res.Error == "" {
		t.Fatal("a malformed target must be reported")
	}
	if !strings.Contains(res.Error, "cannot read the address") {
		t.Fatalf("error = %q, want it to mention the address", res.Error)
	}
}

// TestProbeUnreachableTarget checks that an endpoint that cannot be reached is
// reported with the reason.
func TestProbeUnreachableTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cannot listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	res := Probe(addr, Options{Timeout: 2 * time.Second})

	if res.Error == "" {
		t.Fatal("an unreachable endpoint must be reported")
	}
	if res.PQC {
		t.Fatal("an unreachable endpoint must not be reported as post-quantum")
	}
}

// TestProbeGarbledServer checks that a server which is not speaking TLS is
// reported as an error.
func TestProbeGarbledServer(t *testing.T) {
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
		_, _ = conn.Write([]byte("this is not a TLS record at all"))
		time.Sleep(200 * time.Millisecond)
	}()

	res := Probe(ln.Addr().String(), Options{InsecureSkipVerify: true, Timeout: 2 * time.Second})

	if res.Error == "" {
		t.Fatal("a server that is not speaking TLS must be reported")
	}
}

// TestVersionName checks that the protocol versions are named the way an
// operator expects.
func TestVersionName(t *testing.T) {
	cases := []struct {
		version uint16
		want    string
	}{
		{version: tls.VersionTLS13, want: "TLS1.3"},
		{version: tls.VersionTLS12, want: "TLS1.2"},
		{version: tls.VersionTLS11, want: "TLS1.1"},
		{version: tls.VersionTLS10, want: "TLS1.0"},
		{version: 0x0300, want: "0x0300"},
	}
	for _, tc := range cases {
		if got := versionName(tc.version); got != tc.want {
			t.Fatalf("versionName(%d) = %q, want %q", tc.version, got, tc.want)
		}
	}
}
