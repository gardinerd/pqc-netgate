// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package dashboard

import (
	"bytes"
	"io"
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

// TestThePageCarriesItsIcon checks that the page names an icon and that the
// icon is served, so the dashboard has the same mark as the tray in the
// browser tab and beside its title.
func TestThePageCarriesItsIcon(t *testing.T) {
	s, err := Listen(func(control.Request) (control.Response, error) { return control.Response{OK: true}, nil })
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	defer s.Close()
	address, _, _ := strings.Cut(s.URL(), "#")

	page, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(page.Body)
	page.Body.Close()
	for _, icon := range []string{"icon-32.png", "icon-64.png"} {
		if !strings.Contains(string(body), icon) {
			t.Errorf("the page does not name %s", icon)
		}
		resp, err := http.Get(address + icon)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" {
			t.Errorf("%s: status %d, type %q", icon, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if !bytes.HasPrefix(data, []byte("\x89PNG")) {
			t.Errorf("%s is not a PNG", icon)
		}
	}
}
