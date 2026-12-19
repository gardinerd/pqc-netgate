// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

// Command quicdemo is the QUIC peer the demo uses. It is a module of its own,
// so that the product does not depend on a QUIC implementation.
//
//	quicdemo server [port]
//	quicdemo client host:port [classical]
//
// The client takes the server name from the address. QUICDEMO_SERVER_NAME
// overrides it, for connecting to one address of a name by its IP. On port 853
// both sides speak DNS over QUIC's ALPN, and h3 otherwise.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/quic-go/quic-go"
)

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "server":
		err = serve("8443")
	case len(os.Args) == 3 && os.Args[1] == "server":
		err = serve(os.Args[2])
	case len(os.Args) >= 3 && os.Args[1] == "client":
		err = connect(os.Args[2], len(os.Args) > 3 && os.Args[3] == "classical")
	default:
		err = fmt.Errorf("usage: quicdemo server [port] | quicdemo client host:port [classical]")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "quicdemo:", err)
		os.Exit(2)
	}
}

func alpn(port string) []string {
	if port == "853" {
		return []string{"doq"}
	}
	return []string{"h3"}
}

func serve(port string) error {
	cert, err := certificate()
	if err != nil {
		return err
	}
	listener, err := quic.ListenAddr("0.0.0.0:"+port, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		NextProtos:       alpn(port),
	}, nil)
	if err != nil {
		return err
	}
	fmt.Println("quicdemo: listening on udp", port)
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return err
		}
		go func() {
			select {
			case <-conn.Context().Done():
			case <-time.After(10 * time.Second):
				conn.CloseWithError(0, "")
			}
		}()
	}
}

func connect(address string, classical bool) error {
	curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if classical {
		curves = []tls.CurveID{tls.X25519}
	}
	name := "demo.internal"
	_, port, _ := net.SplitHostPort(address)
	if host, _, err := net.SplitHostPort(address); err == nil && host != "tls" {
		name = host
	}
	if override := os.Getenv("QUICDEMO_SERVER_NAME"); override != "" {
		name = override
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, address, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         name,
		CurvePreferences:   curves,
		NextProtos:         alpn(port),
	}, &quic.Config{HandshakeIdleTimeout: 4 * time.Second})
	if err != nil {
		return err
	}
	state := conn.ConnectionState().TLS
	fmt.Printf("quicdemo: the handshake finished, the cipher suite is 0x%04x\n", state.CipherSuite)
	return conn.CloseWithError(0, "")
}

func certificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "demo.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"demo.internal", "tls"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
