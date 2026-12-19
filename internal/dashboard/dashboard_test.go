// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/control"
)

func TestDashboard(t *testing.T) {
	var asked []control.Request
	s, err := Listen(func(req control.Request) (control.Response, error) {
		asked = append(asked, req)
		return control.Response{OK: true, Data: "yes"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	url, token, ok := strings.Cut(s.URL(), "/#")
	if !ok || len(token) != 64 || !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatalf("the address is %q", s.URL())
	}
	host := strings.TrimPrefix(url, "http://")
	get := func(method, path, host, auth string) int {
		r := httptest.NewRequest(method, path, nil)
		r.Host = host
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		s.handler.ServeHTTP(w, r)
		return w.Code
	}
	good := "Bearer " + token
	for _, c := range []struct {
		name, method, path, host, auth string
		want                           int
	}{
		{"with the token", "GET", "/api/status", host, good, 200},
		{"without a token", "GET", "/api/status", host, "", 401},
		{"with another token", "GET", "/api/status", host, "Bearer nope", 401},
		{"under another name", "GET", "/api/status", "attacker.example", good, 403},
		{"a POST", "POST", "/api/status", host, good, 405},
		{"a command that changes things", "GET", "/api/mode.set", host, good, 404},
		{"simulate", "GET", "/api/simulate", host, good, 404},
	} {
		if got := get(c.method, c.path, c.host, c.auth); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if len(asked) != 1 || asked[0].Command != "status" {
		t.Fatalf("the daemon was asked %+v", asked)
	}
	if got := get("GET", "/", host, ""); got != http.StatusOK {
		t.Fatalf("the page itself: %d", got)
	}
}
