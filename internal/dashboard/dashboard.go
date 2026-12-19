// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package dashboard serves a read-only web view of a running daemon to the
// person at the keyboard.
package dashboard

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strconv"

	"github.com/gardinerd/pqc-netgate/internal/control"
)

//go:embed dist
var assets embed.FS

// Ask sends one question to the daemon.
type Ask func(control.Request) (control.Response, error)

// endpoints maps the paths of the API to the daemon commands behind them.
// There is no way through the dashboard to any other command.
var endpoints = map[string]string{
	"status":  "status",
	"summary": "report.summary",
	"report":  "report",
	"new":     "report.new",
	"events":  "events",
	"why":     "why",
	"cbom":    "cbom.export",
	"rules":   "rules.list",
	"pins":    "ratchet.list",
}

// Server is a dashboard that is listening.
type Server struct {
	listener net.Listener
	token    string
	handler  http.Handler
}

// Listen opens the dashboard on a loopback port chosen by the operating
// system, with a token that is new every time.
func Listen(ask Ask) (*Server, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{listener: listener, token: hex.EncodeToString(raw)}
	static, err := fs.Sub(assets, "dist")
	if err != nil {
		listener.Close()
		return nil, err
	}
	s.handler = s.routes(ask, http.FileServer(http.FS(static)))
	return s, nil
}

// URL is the address to open. The token is in the fragment, which a browser
// does not send to the server or put in a Referer header.
func (s *Server) URL() string {
	return "http://" + s.listener.Addr().String() + "/#" + s.token // NOSONAR the dashboard listens on the loopback address only, so the traffic never leaves the machine
}

// Serve answers requests until Close is called.
func (s *Server) Serve() error {
	return (&http.Server{Handler: s.handler}).Serve(s.listener)
}

// Close stops the dashboard.
func (s *Server) Close() error { return s.listener.Close() }

func (s *Server) routes(ask Ask, static http.Handler) http.Handler {
	host := s.listener.Addr().String()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A web page on another site can make a browser send requests here,
		// including under a name it has pointed at this address.
		if r.Host != host {
			http.Error(w, "unexpected host", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "the dashboard is read-only", http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")

		const prefix = "/api/"
		if len(r.URL.Path) < len(prefix) || r.URL.Path[:len(prefix)] != prefix {
			static.ServeHTTP(w, r)
			return
		}
		given := r.Header.Get("Authorization")
		if subtle.ConstantTimeCompare([]byte(given), []byte("Bearer "+s.token)) != 1 {
			http.Error(w, "the link to the dashboard has expired: run pqc-netgate dashboard again", http.StatusUnauthorized)
			return
		}
		command, ok := endpoints[r.URL.Path[len(prefix):]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		req := control.Request{Command: command, Since: q.Get("since"), GroupBy: q.Get("group_by"), Host: q.Get("host")}
		if command == "events" {
			req.Cursor, _ = strconv.ParseUint(q.Get("cursor"), 10, 64)
			filter, err := json.Marshal(map[string]any{"blocked": q.Get("blocked") == "true"})
			if err == nil {
				req.Filter = filter
			}
		}
		resp, err := ask(req)
		if err != nil {
			resp = control.Response{OK: false, Error: err.Error()}
		}
		h.Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}
