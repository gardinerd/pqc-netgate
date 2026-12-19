// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Command protodemo is a minimal SMTP, IMAP and PostgreSQL peer for the demo.
// It speaks just enough of each protocol to upgrade to TLS, or to send a
// password in plaintext when the server does not offer the upgrade.
//
//	protodemo server
//	protodemo client smtp|imap|postgres|dot <host> hybrid|classical|plain
//
// The server stops offering the upgrade while /tmp/strip exists, and prints
// every plaintext line it receives. Each protocol's client uses a server name
// of its own, so that a pin made by one protocol says nothing about another.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

var ports = map[string]string{"smtp": "25", "imap": "143", "postgres": "5432", "dot": "853"}

const password = "hunter2"

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "server":
		err = serve()
	case len(os.Args) == 2 && os.Args[1] == "webhook":
		err = http.ListenAndServe("127.0.0.1:9999", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			f, err := os.OpenFile("/tmp/alerts", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err == nil {
				f.Write(append(body, '\n'))
				f.Close()
			}
		}))
	case len(os.Args) == 5 && os.Args[1] == "client":
		err = client(os.Args[2], os.Args[3], os.Args[4])
	default:
		err = fmt.Errorf("usage: protodemo server | protodemo client smtp|imap|postgres <host> hybrid|classical|plain")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "protodemo:", err)
		os.Exit(2)
	}
}

func stripped() bool {
	_, err := os.Stat("/tmp/strip")
	return err == nil
}

func serve() error {
	cert, err := certificate()
	if err != nil {
		return err
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}}
	for protocol, port := range ports {
		listener, err := net.Listen("tcp", ":"+port)
		if err != nil {
			return err
		}
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go handle(protocol, conn, config)
			}
		}()
	}
	fmt.Println("protodemo: listening")
	select {}
}

func handle(protocol string, conn net.Conn, config *tls.Config) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReader(conn)
	say := func(line string) { io.WriteString(conn, line+"\r\n") }
	upgrade := func() {
		t := tls.Server(conn, config)
		if t.Handshake() == nil {
			io.WriteString(t, "done\n")
		}
	}
	read := func() (string, bool) {
		line, err := r.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line != "" {
			fmt.Printf("%s plaintext: %s\n", protocol, line)
		}
		return line, err == nil
	}
	switch protocol {
	case "dot":
		upgrade()
	case "smtp":
		say("220 protodemo ESMTP")
		for {
			line, ok := read()
			if !ok {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				if stripped() {
					say("250 protodemo")
				} else {
					say("250-protodemo\r\n250 STARTTLS")
				}
			case line == "STARTTLS":
				say("220 go ahead")
				upgrade()
				return
			default:
				say("235 ok")
				return
			}
		}
	case "imap":
		if stripped() {
			say("* OK [CAPABILITY IMAP4rev1] protodemo")
		} else {
			say("* OK [CAPABILITY IMAP4rev1 STARTTLS] protodemo")
		}
		line, ok := read()
		if !ok {
			return
		}
		if line == "a1 STARTTLS" {
			say("a1 OK go ahead")
			upgrade()
			return
		}
		say("a1 OK logged in")
	case "postgres":
		first := make([]byte, 8)
		if _, err := io.ReadFull(r, first); err != nil {
			return
		}
		if stripped() {
			conn.Write([]byte("N"))
			rest := make([]byte, 512)
			n, _ := r.Read(rest)
			if n > 0 {
				fmt.Printf("postgres plaintext: %q\n", rest[:n])
				conn.Write([]byte("R"))
			}
			return
		}
		conn.Write([]byte("S"))
		upgrade()
	}
}

func client(protocol, host, how string) error {
	port, ok := ports[protocol]
	if !ok {
		return fmt.Errorf("unknown protocol %q", protocol)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	r := bufio.NewReader(conn)
	line := func() (string, error) { return r.ReadString('\n') }
	send := func(text string) error {
		_, err := io.WriteString(conn, text)
		return err
	}
	// The pauses keep each command in a segment of its own, after the answer
	// to the one before it.
	pause := func() { time.Sleep(300 * time.Millisecond) }

	switch protocol {
	case "smtp":
		if _, err := line(); err != nil {
			return err
		}
		if err := send("EHLO demo\r\n"); err != nil {
			return err
		}
		for {
			answer, err := line()
			if err != nil {
				return err
			}
			if strings.HasPrefix(answer, "250 ") {
				break
			}
		}
		pause()
		if how == "plain" {
			if err := send("AUTH PLAIN " + password + "\r\n"); err != nil {
				return err
			}
			answer, err := line()
			if err != nil {
				return err
			}
			fmt.Println("protodemo: sent the password in plaintext:", strings.TrimSpace(answer))
			return nil
		}
		if err := send("STARTTLS\r\n"); err != nil {
			return err
		}
		if _, err := line(); err != nil {
			return err
		}
	case "imap":
		if _, err := line(); err != nil {
			return err
		}
		pause()
		if how == "plain" {
			if err := send("a1 LOGIN demo " + password + "\r\n"); err != nil {
				return err
			}
			answer, err := line()
			if err != nil {
				return err
			}
			fmt.Println("protodemo: sent the password in plaintext:", strings.TrimSpace(answer))
			return nil
		}
		if err := send("a1 STARTTLS\r\n"); err != nil {
			return err
		}
		if _, err := line(); err != nil {
			return err
		}
	case "postgres":
		if err := send("\x00\x00\x00\x08\x04\xd2\x16\x2f"); err != nil {
			return err
		}
		answer, err := r.ReadByte()
		if err != nil {
			return err
		}
		pause()
		if how == "plain" {
			body := binary.BigEndian.AppendUint32(nil, 196608)
			body = append(body, "user\x00"+password+"\x00\x00"...)
			if err := send(string(append(binary.BigEndian.AppendUint32(nil, uint32(4+len(body))), body...))); err != nil {
				return err
			}
			if _, err := r.ReadByte(); err != nil {
				return err
			}
			fmt.Println("protodemo: carried on in plaintext")
			return nil
		}
		if answer != 'S' {
			return fmt.Errorf("the server answered %q to the SSL request", answer)
		}
	}
	config := &tls.Config{InsecureSkipVerify: true, ServerName: protocol + ".demo.internal", MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	if how == "classical" {
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	t := tls.Client(conn, config)
	if err := t.Handshake(); err != nil {
		return err
	}
	if _, err := bufio.NewReader(t).ReadString('\n'); err != nil {
		return err
	}
	fmt.Printf("protodemo: upgraded to TLS (%s)\n", how)
	return nil
}

func certificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "demo.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"demo.internal"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
