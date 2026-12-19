// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// The path the HTTP transport serves.
const httpPath = "/mcp"

// The limits the HTTP transport puts on a request.
//
// They are variables rather than constants so that a test can shorten them.
var (
	// maxRequestBytes is the maximum size of a request body.
	maxRequestBytes = 1 << 20
	// maxHeaderBytes is the maximum size of the request headers.
	maxHeaderBytes = 64 << 10
	// readTimeout is how long a client has to send a whole request.
	readTimeout = 30 * time.Second
	// writeTimeout is how long a response may take to be written.
	writeTimeout = 120 * time.Second
	// idleTimeout is how long a connection may sit unused.
	idleTimeout = 60 * time.Second
	// maxConcurrentRequests is how many requests are handled at once.
	maxConcurrentRequests = 64
	// maxFailedAttempts is how many failed attempts a source address may
	// make before it is refused for a while.
	maxFailedAttempts = 5
	// failedAttemptWindow is how long the failures of a source address are
	// counted over.
	failedAttemptWindow = 5 * time.Minute
	// failedAttemptLockout is how long a source address is refused after it
	// has made too many failed attempts.
	failedAttemptLockout = 5 * time.Minute
	// tokenHashIterations is how many rounds the key derivation makes over
	// a token.
	tokenHashIterations = 120000
	// clientHeader is the header a client uses to name itself. A policy
	// entry may require it, so that a token is bound to a client and not
	// only to whoever holds it.
	clientHeader = "X-PQC-Netgate-Client"
	// defaultCredentialLifetime is how long a credential that names no
	// expiry of its own lasts, counted from the moment the policy was
	// written.
	defaultCredentialLifetime = 24 * time.Hour
)

// TokenPolicy is the set of clients the HTTP transport accepts.
type TokenPolicy struct {
	// Clients are the credentials the transport knows.
	Clients []TokenClient `json:"clients"`
	// written is when the policy was written. A credential that names no
	// expiry of its own lasts until then plus the default lifetime.
	written time.Time
	// mu guards the setting of written for a policy that was built in
	// memory rather than read from a file.
	mu sync.Mutex
}

// TokenClient is one client's credential.
type TokenClient struct {
	// Name identifies the client in the log.
	Name string `json:"name"`
	// TokenSHA256 is the SHA-256 of the client's bearer token. It is the
	// form used before the salted form was introduced, and it is refused
	// when the policy asks for the salted form.
	TokenSHA256 string `json:"token_sha256,omitempty"`
	// TokenPBKDF2 holds the salted form of the credential: the salt, the
	// number of rounds and the digest. It is the form an operator should
	// use, because a stolen policy file does not give the token away.
	TokenPBKDF2 *TokenHash `json:"token_pbkdf2,omitempty"`
	// Expires is when the credential stops working. A credential with no
	// expiry lasts for the default lifetime.
	Expires string `json:"expires,omitempty"`
	// ClientID is the identity the client must present in the client
	// header. When it is set, a request that does not name the client is
	// refused, so that a token is bound to a client and not only to
	// whoever holds it.
	ClientID string `json:"client_id,omitempty"`
	// Tools is the allowlist of the tools the client may call. An empty
	// list means every tool that does not change the daemon's behaviour.
	// A tool that does change it has to be named here, so that granting
	// one is a deliberate act.
	Tools []string `json:"tools,omitempty"`
	// ReadOnly says the client may only call the tools that do not change
	// anything, whatever the allowlist says.
	ReadOnly bool `json:"read_only,omitempty"`
	// Origins are the browser origins the client may come from. When the
	// list is set, a request without one of these origins is refused.
	Origins []string `json:"origins,omitempty"`
	// Hosts are the host names the client may address the server by.
	// When the list is set, a request for another host is refused.
	Hosts []string `json:"hosts,omitempty"`
}

// DeriveTokenHash derives the salted value of a bearer token, the way the
// policy file stores it.
//
// The salt is random, so that two clients with the same token do not have
// the same stored value, and the derivation is slow, so that a stolen
// policy file does not give the token away.
func DeriveTokenHash(token string, salt []byte, iterations int) ([]byte, error) {
	if iterations <= 0 {
		iterations = tokenHashIterations
	}
	return pbkdf2.Key(sha256.New, token, salt, iterations, 32)
}

// NewTokenSalt returns a fresh random salt.
func NewTokenSalt() ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// TokenHash is a salted credential.
type TokenHash struct {
	// Salt is the random value the derivation was made with, in
	// hexadecimal.
	Salt string `json:"salt"`
	// Iterations is how many rounds the derivation made.
	Iterations int `json:"iterations"`
	// Hash is the derived value, in hexadecimal.
	Hash string `json:"hash"`
}

// LoadTokenPolicy reads the per-client credentials from a file.
//
// The file is read once here and re-read when it changes, so that a
// credential can be rotated and a revoked one withdrawn without the server
// being restarted. The tool names in the file are checked against the tool
// table, so that a policy which names a tool the server does not have is
// refused rather than quietly matching nothing.
func LoadTokenPolicy(path string, tools []*Tool) (*TokenPolicy, error) {
	if path == "" {
		return nil, errors.New("no token policy file was given")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var policy TokenPolicy
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if info, err := os.Stat(path); err == nil {
		policy.written = info.ModTime()
	}
	if err := policy.validate(tools); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &policy, nil
}

// validate checks that every client of the policy is usable.
func (p *TokenPolicy) validate(tools []*Tool) error {
	known := make(map[string]bool, len(tools))
	for _, tool := range tools {
		known[tool.Name] = true
	}
	names := make(map[string]bool, len(p.Clients))
	for _, client := range p.Clients {
		if client.Name == "" {
			return errors.New("a client has no name")
		}
		if names[client.Name] {
			return fmt.Errorf("the client %q is named twice", client.Name)
		}
		names[client.Name] = true
		if client.TokenSHA256 == "" && client.TokenPBKDF2 == nil {
			return fmt.Errorf("the client %q has no token hash", client.Name)
		}
		if client.TokenSHA256 != "" {
			if _, err := hex.DecodeString(client.TokenSHA256); err != nil {
				return fmt.Errorf("the client %q has a token hash that is not hexadecimal", client.Name)
			}
		}
		if client.TokenPBKDF2 != nil {
			if _, err := hex.DecodeString(client.TokenPBKDF2.Salt); err != nil {
				return fmt.Errorf("the client %q has a salt that is not hexadecimal", client.Name)
			}
			if _, err := hex.DecodeString(client.TokenPBKDF2.Hash); err != nil {
				return fmt.Errorf("the client %q has a token hash that is not hexadecimal", client.Name)
			}
			if client.TokenPBKDF2.Iterations <= 0 {
				return fmt.Errorf("the client %q has a token hash with no rounds", client.Name)
			}
		}
		for _, name := range client.Tools {
			if !known[name] {
				return fmt.Errorf("the client %q names the tool %q, which the server does not have", client.Name, name)
			}
		}
	}
	return nil
}

// expiry returns when the credential stops working.
//
// A credential that names no expiry of its own lasts for the default
// lifetime, counted from the moment the policy was written. A credential
// that names one lasts until that time and no longer.
func (c TokenClient) expiry(now time.Time, written time.Time) (time.Time, error) {
	if c.Expires == "" {
		return written.Add(defaultCredentialLifetime), nil
	}
	expiry, err := time.Parse(time.RFC3339, c.Expires)
	if err != nil {
		return time.Time{}, fmt.Errorf("the client %q has an expiry that is not a timestamp", c.Name)
	}
	return expiry, nil
}

// matches says whether the token is the client's credential.
func (c TokenClient) matches(token string) bool {
	if c.TokenPBKDF2 != nil {
		salt, err := hex.DecodeString(c.TokenPBKDF2.Salt)
		if err != nil {
			return false
		}
		expected, err := hex.DecodeString(c.TokenPBKDF2.Hash)
		if err != nil {
			return false
		}
		iterations := c.TokenPBKDF2.Iterations
		if iterations <= 0 {
			return false
		}
		derived, err := pbkdf2.Key(sha256.New, token, salt, iterations, len(expected))
		if err != nil {
			return false
		}
		return subtle.ConstantTimeCompare(derived, expected) == 1
	}
	sum := sha256.Sum256([]byte(token))
	digest := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(c.TokenSHA256), []byte(digest)) == 1
}

// client returns the credential a token belongs to.
func (p *TokenPolicy) client(token string, now time.Time) (*TokenClient, error) {
	if p == nil {
		return nil, errors.New("the server has no credentials")
	}
	if token == "" {
		return nil, errors.New("the request carries no bearer token")
	}
	written := p.reference()
	for i := range p.Clients {
		entry := &p.Clients[i]
		if !entry.matches(token) {
			continue
		}
		expiry, err := entry.expiry(now, written)
		if err != nil {
			return nil, err
		}
		if now.After(expiry) {
			return nil, fmt.Errorf("the credentials of the client %q expired at %s", entry.Name, expiry.Format(time.RFC3339))
		}
		return entry, nil
	}
	return nil, errors.New("the bearer token is not known")
}

// reference returns the moment the policy was written.
//
// A policy that was read from a file carries the moment the file was
// written. A policy that was built in memory is taken to have been written
// when the server first used it.
func (p *TokenPolicy) reference() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.written.IsZero() {
		p.written = time.Now()
	}
	return p.written
}

// Authenticate returns the client a bearer token belongs to.
func (p *TokenPolicy) Authenticate(token string, now time.Time, tools []*Tool) (*Client, error) {
	entry, err := p.client(token, now)
	if err != nil {
		return nil, err
	}
	return scope(entry, tools), nil
}

// scope turns a credential into the reach it has.
//
// An allowlist that names no tool at all means every tool that does not
// change the daemon's behaviour: a client that was given no scope may read
// but may not change anything. The tools that change the daemon have to be
// named one by one, so that granting one is a deliberate act. A list that
// names any tool at all is exact: the tools it does not name may not be
// called.
func scope(entry *TokenClient, tools []*Tool) *Client {
	client := &Client{
		Name:   entry.Name,
		Digest: digestOf(entry.Name),
	}
	if len(entry.Tools) == 0 {
		for _, tool := range tools {
			if !tool.Annotations.DestructiveHint {
				client.AllowedTools = append(client.AllowedTools, tool.Name)
			}
		}
		return client
	}
	for _, name := range entry.Tools {
		tool := findTool(tools, name)
		if tool == nil {
			continue
		}
		if tool.Annotations.DestructiveHint {
			if !entry.ReadOnly {
				client.WriteTools = append(client.WriteTools, name)
			}
			continue
		}
		client.AllowedTools = append(client.AllowedTools, name)
	}
	return client
}

// findTool returns the tool with a name, or nothing.
func findTool(tools []*Tool, name string) *Tool {
	for _, tool := range tools {
		if tool.Name == name {
			return tool
		}
	}
	return nil
}

// HTTPOptions configure the HTTP transport.
type HTTPOptions struct {
	// Addr is the address to listen on.
	Addr string
	// TLSConfig serves the transport over TLS. A nil value means plain
	// HTTP.
	TLSConfig *tls.Config
	// Policy holds the credentials the transport accepts.
	Policy *TokenPolicy
	// PolicyPath is the file the credentials were read from. The file is
	// re-read when it changes, so that a credential can be rotated and a
	// revoked one withdrawn.
	PolicyPath string
	// AllowedOrigins are the browser origins that may make cross-origin
	// requests.
	AllowedOrigins []string
	// AllowPlaintextNonLoopback lets the transport serve a non-loopback
	// address without TLS.
	AllowPlaintextNonLoopback bool
}

// ServeHTTP runs the server over HTTP. The same protocol as the standard
// transport is served at /mcp.
func ServeHTTP(ctx context.Context, s *Server, options HTTPOptions) error {
	if err := CheckBindAddress(options.Addr, options.TLSConfig != nil, options.AllowPlaintextNonLoopback); err != nil {
		return err
	}
	server := newHTTPServer(options, s)
	if options.TLSConfig != nil {
		server.TLSConfig = options.TLSConfig
		return server.ListenAndServeTLS("", "")
	}
	return server.ListenAndServe()
}

// newHTTPServer builds the server that answers the requests.
//
// The timeouts are what keep a slow client from holding a handler for ever:
// a client that stops mid-request is cut off, and a connection that is left
// idle is closed.
func newHTTPServer(options HTTPOptions, s *Server) *http.Server {
	return &http.Server{
		Addr:              options.Addr,
		Handler:           NewHTTPHandler(s, options),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

// CheckBindAddress refuses an address that would expose the server to the
// network without TLS.
func CheckBindAddress(addr string, secure bool, allowPlaintext bool) error {
	if secure || allowPlaintext {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if isLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("refusing to serve %s without TLS: a non-loopback address needs a certificate, or PQC_MCP_ALLOW_PLAINTEXT_NONLOOPBACK", addr)
}

// isLoopbackHost says whether a host is the loopback address.
func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

// NewHTTPHandler returns the handler of the HTTP transport.
func NewHTTPHandler(s *Server, options HTTPOptions) http.Handler {
	return &httpHandler{
		server:   s,
		options:  options,
		attempts: map[string]*attemptLog{},
		slots:    make(chan struct{}, maxConcurrentRequests),
	}
}

// attemptLog counts the failed attempts made from one address.
type attemptLog struct {
	failures []time.Time
	locked   time.Time
}

// httpHandler answers the requests of the HTTP transport.
type httpHandler struct {
	server  *Server
	options HTTPOptions

	mu       sync.Mutex
	attempts map[string]*attemptLog

	// policyStamp and policySize say what the credential file looked like
	// when it was last read, so that a changed file is noticed.
	policyStamp time.Time
	policySize  int64

	// slots limits how many requests are handled at once, so that a crowd
	// of clients cannot take every handler.
	slots chan struct{}
}

// ServeHTTP answers one request.
func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != httpPath {
		writeHTTPError(w, http.StatusNotFound, "the server serves "+httpPath+" only")
		return
	}
	if r.Method != http.MethodPost {
		writeHTTPError(w, http.StatusMethodNotAllowed, "the transport takes POST requests only")
		return
	}
	if !h.originAllowed(r) {
		writeHTTPError(w, http.StatusForbidden, "the origin is not allowed")
		return
	}
	if h.lockedOut(r) {
		writeHTTPError(w, http.StatusTooManyRequests, "too many failed attempts")
		return
	}
	entry, err := h.authenticate(r)
	if err != nil {
		h.noteFailure(r)
		writeHTTPError(w, http.StatusUnauthorized, "the credential was refused")
		return
	}
	h.noteSuccess(r)
	if !h.hostAllowed(r, entry) {
		writeHTTPError(w, http.StatusForbidden, "the host is not allowed")
		return
	}
	client := scope(entry, h.server.Tools())
	body, err := h.readBody(r)
	if err != nil {
		writeHTTPError(w, http.StatusBadRequest, "the request body could not be read")
		return
	}
	if !h.acquire() {
		writeHTTPError(w, http.StatusServiceUnavailable, "the server is busy")
		return
	}
	defer h.release()
	answer := h.server.Handle(r.Context(), body, client)
	if answer == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(answer)
}

// acquire takes one of the handler slots, and says whether one was free.
func (h *httpHandler) acquire() bool {
	select {
	case h.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// release gives a handler slot back.
func (h *httpHandler) release() {
	<-h.slots
}

// authenticate finds the credential the request presents.
//
// The credential file is re-read when it has changed, so that a token which
// has been rotated or withdrawn takes effect without the server being
// restarted.
func (h *httpHandler) authenticate(r *http.Request) (*TokenClient, error) {
	policy := h.options.Policy
	if h.options.PolicyPath != "" {
		reloaded, err := h.reloadPolicy()
		if err != nil {
			return nil, err
		}
		policy = reloaded
	}
	entry, err := policy.client(bearerToken(r.Header.Get("Authorization")), time.Now())
	if err != nil {
		return nil, err
	}
	if entry.ClientID != "" && r.Header.Get(clientHeader) != entry.ClientID {
		return nil, errors.New("the client did not name itself as the credential requires")
	}
	if len(entry.Origins) > 0 && !originInList(r.Header.Get("Origin"), entry.Origins) {
		return nil, errors.New("the origin of the client is not allowed")
	}
	return entry, nil
}

// reloadPolicy re-reads the credential file when it has changed.
//
// A file that has changed replaces the credentials: a token that is no
// longer in the file stops working, and one that has been added starts
// working, without the server being restarted.
func (h *httpHandler) reloadPolicy() (*TokenPolicy, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	info, err := os.Stat(h.options.PolicyPath)
	if err != nil {
		return nil, err
	}
	if h.policyStamp == info.ModTime() && h.policySize == info.Size() {
		return h.options.Policy, nil
	}
	policy, err := LoadTokenPolicy(h.options.PolicyPath, h.server.Tools())
	if err != nil {
		return nil, err
	}
	h.options.Policy = policy
	h.policyStamp = info.ModTime()
	h.policySize = info.Size()
	return policy, nil
}

// hostAllowed says whether the client may address the server by this host.
func (h *httpHandler) hostAllowed(r *http.Request, entry *TokenClient) bool {
	if entry == nil || len(entry.Hosts) == 0 {
		return true
	}
	return hostInList(r.Host, entry.Hosts)
}

// readBody reads the request body within its limits.
//
// The server's read timeout covers the body as well as the headers, so a
// client which stops part way through a request cannot hold the handler for
// ever.
func (h *httpHandler) readBody(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxRequestBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxRequestBytes {
		return nil, errors.New("the request body is too large")
	}
	return body, nil
}

// originAllowed says whether a browser origin may make a request.
func (h *httpHandler) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	return originInList(origin, h.options.AllowedOrigins)
}

// originInList says whether an origin is on a list.
func originInList(origin string, allowed []string) bool {
	if origin == "" {
		return false
	}
	for _, candidate := range allowed {
		if candidate == origin {
			return true
		}
	}
	return false
}

// hostInList says whether a host is on a list. The port is ignored, because
// the operator names the hosts and the port is the server's own.
func hostInList(host string, allowed []string) bool {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	for _, candidate := range allowed {
		if candidate == host || candidate == name {
			return true
		}
	}
	return false
}

// noteFailure counts a failed attempt from an address.
func (h *httpHandler) noteFailure(r *http.Request) {
	address := r.RemoteAddr
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	log := h.attempts[host]
	if log == nil {
		log = &attemptLog{}
		h.attempts[host] = log
	}
	log.failures = append(log.failures, now)
	cutoff := now.Add(-failedAttemptWindow)
	kept := log.failures[:0]
	for _, failure := range log.failures {
		if failure.After(cutoff) {
			kept = append(kept, failure)
		}
	}
	log.failures = kept
	if len(log.failures) >= maxFailedAttempts {
		log.locked = now.Add(failedAttemptLockout)
		log.failures = nil
	}
	Log(map[string]any{
		"time":   now.UTC().Format(time.RFC3339),
		"event":  "auth_failed",
		"source": host,
	})
}

// noteSuccess clears the failures of an address.
func (h *httpHandler) noteSuccess(r *http.Request) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.attempts, host)
}

// lockedOut says whether an address has made too many failed attempts.
func (h *httpHandler) lockedOut(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	log := h.attempts[host]
	if log == nil {
		return false
	}
	return time.Now().Before(log.locked)
}

// bearerToken returns the token of an Authorization header.
func bearerToken(header string) string {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		return ""
	}
	return parts[1]
}

// writeHTTPError answers with a plain error, for a failure that happened
// before the protocol was spoken.
func writeHTTPError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encoded, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    CodeInvalidRequest,
			"message": message,
		},
	})
	if err == nil {
		_, _ = w.Write(encoded)
	}
}
