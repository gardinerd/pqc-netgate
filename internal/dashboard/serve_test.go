// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package dashboard

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/control"
)

func TestServeAnswersUntilClosed(t *testing.T) {
	s, err := Listen(func(control.Request) (control.Response, error) { return control.Response{OK: true}, nil })
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	address, _, _ := strings.Cut(s.URL(), "#")
	resp, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status %d", resp.StatusCode)
	}
	s.Close()
	if err := <-done; err == nil {
		t.Error("Serve returned no error after Close")
	}
}
