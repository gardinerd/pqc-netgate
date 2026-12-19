// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/tls"
	"os"
	"testing"
)

func TestMainAsAClient(t *testing.T) {
	cert, err := certificate()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		done <- conn.(*tls.Conn).Handshake()
	}()
	args := os.Args
	defer func() { os.Args = args }()
	os.Args = []string{"tlsdemo", "client", listener.Addr().String()}
	main()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
