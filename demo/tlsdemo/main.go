// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Command tlsdemo is the TLS peer the demo uses.
//
// In server mode it offers a hybrid post-quantum key exchange, or only a
// classical one when it is run as "tlsdemo server classical"; in client
// mode it connects to a server and prints what was negotiated. The client
// can also be told to offer only classical key exchange, which is how the
// demo shows a downgrade.
package main

import (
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
)

func main() {
	mode := "server"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "server":
		if err := serve(len(os.Args) > 2 && os.Args[2] == "classical"); err != nil {
			fmt.Fprintln(os.Stderr, "tlsdemo:", err)
			os.Exit(1)
		}
	case "client":
		if err := connect(); err != nil {
			fmt.Fprintln(os.Stderr, "tlsdemo:", err)
			os.Exit(2)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: tlsdemo server|client [address]")
		os.Exit(1)
	}
}

func serve(classical bool) error {
	cert, err := certificate()
	if err != nil {
		return err
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
		},
		MinVersion: tls.VersionTLS12,
	}
	offering := "X25519MLKEM768"
	if classical {
		config.CurvePreferences = []tls.CurveID{tls.X25519}
		offering = "X25519 only"
	}
	listener, err := tls.Listen("tcp", "0.0.0.0:8443", config)
	if err != nil {
		return err
	}
	fmt.Println("tlsdemo: listening on 8443 with", offering)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			tlsConn := c.(*tls.Conn)
			if err := tlsConn.Handshake(); err != nil {
				fmt.Printf("tlsdemo: the handshake failed: %v\n", err)
				return
			}
			state := tlsConn.ConnectionState()
			fmt.Printf("tlsdemo: a client connected, the cipher suite is 0x%04x\n", state.CipherSuite)
		}(conn)
	}
}

func connect() error {
	address := "tls:8443"
	if len(os.Args) > 2 {
		address = os.Args[2]
	}
	classical := len(os.Args) > 3 && os.Args[3] == "classical"
	curves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	if classical {
		curves = []tls.CurveID{tls.X25519}
	}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	// A handshake that is refused in the network never completes and never
	// fails by itself, so the client gives up after a few seconds.
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	// The demonstration peer answers to a made up name. Any other address
	// is a real server, and it is asked for by its own name.
	serverName := "demo.internal"
	if host, _, err := net.SplitHostPort(address); err == nil && host != "tls" && host != "" {
		serverName = host
	}
	client := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
		CurvePreferences:   curves,
		MinVersion:         tls.VersionTLS12,
	})
	if err := client.Handshake(); err != nil {
		return err
	}
	state := client.ConnectionState()
	fmt.Printf("tlsdemo: the handshake finished, the cipher suite is 0x%04x\n", state.CipherSuite)
	return nil
}

// certificate makes a self signed certificate for the demo server.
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
