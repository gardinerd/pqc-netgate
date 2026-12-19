// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

// Package mcp is the Model Context Protocol server for pqc-netgate. It is a
// second front end for the daemon's control plane: it answers an agent's
// questions about the host's post-quantum posture without handing the agent
// a shell, and it can ask the daemon to change its behaviour.
//
// The package sits behind the "mcp" build tag, so a build without the tag
// does not carry the server at all.
package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/control"
)

// The protocol versions the server speaks.
const (
	// ProtocolVersionModern is the current protocol version.
	ProtocolVersionModern = "2025-06-18"
	// ProtocolVersionLegacy is the previous protocol version, served in the
	// dual era.
	ProtocolVersionLegacy = "2024-11-05"
)

// The protocol eras the server can run in.
const (
	// EraDual serves both protocol versions.
	EraDual = "dual"
	// EraModern serves the modern protocol version only.
	EraModern = "modern"
)

// The names of the environment variables that configure the server.
const (
	envControlSocket       = "PQC_MCP_CONTROL_SOCKET"
	envReadOnly            = "PQC_MCP_READ_ONLY"
	envAllowMissingLocks   = "PQC_MCP_ALLOW_MISSING_LOCKS"
	envRequireLocks        = "PQC_MCP_REQUIRE_LOCKS"
	envStrictSchemaHash    = "PQC_MCP_STRICT_SCHEMA_HASH"
	envAllowPlaintext      = "PQC_MCP_ALLOW_PLAINTEXT_NONLOOPBACK"
	envTokenPolicyFile     = "PQC_MCP_TOKEN_POLICY_FILE"
	envAllowedOrigins      = "PQC_MCP_ALLOWED_ORIGINS"
	envSessionTTL          = "PQC_MCP_SESSION_TTL_SECS"
	envMaxSessions         = "PQC_MCP_MAX_SESSIONS"
	envProtocolEra         = "PQC_MCP_PROTOCOL_ERA"
	envPolicyFile          = "PQC_MCP_POLICY_FILE"
	envStateDir            = "PQC_MCP_STATE_DIR"
	envAllowPrivateProbe   = "PQC_MCP_ALLOW_PRIVATE_PROBE"
	envDestructiveConfirm  = "PQC_MCP_DESTRUCTIVE_CONFIRMATION"
	defaultSessionTTLSecs  = 3600
	defaultMaxSessions     = 128
	defaultTotalSessions   = 512
	defaultPolicyFilePath  = "/etc/pqc-netgate/policy.toml"
	defaultStateDirPath    = "/var/lib/pqc-netgate"
	toolNamespaceSeparator = "/"
)

// Config is the configuration of the server. Every field comes from the
// environment, so that the same binary is configured the same way on every
// platform.
type Config struct {
	// ControlSocket is where the daemon's control socket lives.
	ControlSocket string
	// ReadOnly refuses every tool that changes state. It is on unless the
	// operator says otherwise: a server that can change the enforcement
	// should be one the operator asked for.
	ReadOnly bool
	// AllowMissingLocks lets the server start without the lock files.
	AllowMissingLocks bool
	// StrictSchemaHash makes a stale lock file a startup failure.
	StrictSchemaHash bool
	// AllowPlaintextNonLoopback lets the HTTP transport serve a
	// non-loopback address without TLS.
	AllowPlaintextNonLoopback bool
	// TokenPolicyFile names the file with the per-client credentials the
	// HTTP transport checks.
	TokenPolicyFile string
	// AllowedOrigins are the browser origins that may make cross-origin
	// requests.
	AllowedOrigins []string
	// PolicyFile is the policy file the daemon runs. The policy check tool
	// may read this file and nothing else outside the state directory.
	PolicyFile string
	// StateDir is the daemon's state directory. The policy check tool may
	// read files under it.
	StateDir string
	// AllowPrivateProbe lets the probe tool reach the addresses of the
	// host's own network. It is off, so that a poisoned document cannot
	// turn the host into a scanner of its own network.
	AllowPrivateProbe bool
	// DestructiveConfirmation is the phrase a client has to send with a
	// call that changes the daemon's behaviour. It is empty, so that the
	// read-only switch alone decides, unless the operator asks for a
	// second factor as well.
	DestructiveConfirmation string
	// SessionTTL is how long an idle session handle survives.
	SessionTTL time.Duration
	// MaxSessions is how many handles one client may hold at once.
	MaxSessions int
	// MaxTotalSessions is how many handles every client together may hold.
	MaxTotalSessions int
	// ProtocolEra is "dual" or "modern".
	ProtocolEra string
}

// LoadConfig reads the configuration from the environment.
func LoadConfig() Config {
	cfg := Config{
		ControlSocket:             control.DefaultPath(),
		AllowMissingLocks:         false,
		StrictSchemaHash:          true,
		AllowPlaintextNonLoopback: false,
		PolicyFile:                defaultPolicyFilePath,
		StateDir:                  defaultStateDirPath,
		SessionTTL:                defaultSessionTTLSecs * time.Second,
		MaxSessions:               defaultMaxSessions,
		MaxTotalSessions:          defaultTotalSessions,
		ProtocolEra:               EraDual,
	}
	if value := strings.TrimSpace(os.Getenv(envControlSocket)); value != "" {
		cfg.ControlSocket = value
	}
	cfg.ReadOnly = envBool(envReadOnly, true)
	cfg.AllowMissingLocks = envBool(envAllowMissingLocks, false) || !envBool(envRequireLocks, true)
	cfg.StrictSchemaHash = envBool(envStrictSchemaHash, true)
	cfg.AllowPlaintextNonLoopback = envBool(envAllowPlaintext, false)
	cfg.TokenPolicyFile = strings.TrimSpace(os.Getenv(envTokenPolicyFile))
	if value := strings.TrimSpace(os.Getenv(envPolicyFile)); value != "" {
		cfg.PolicyFile = value
	}
	if value := strings.TrimSpace(os.Getenv(envStateDir)); value != "" {
		cfg.StateDir = value
	}
	cfg.AllowPrivateProbe = envBool(envAllowPrivateProbe, false)
	cfg.DestructiveConfirmation = strings.TrimSpace(os.Getenv(envDestructiveConfirm))
	for _, origin := range strings.Split(os.Getenv(envAllowedOrigins), ",") {
		origin = strings.TrimSpace(origin)
		if origin != "" {
			cfg.AllowedOrigins = append(cfg.AllowedOrigins, origin)
		}
	}
	if seconds, err := strconv.Atoi(strings.TrimSpace(os.Getenv(envSessionTTL))); err == nil && seconds > 0 {
		cfg.SessionTTL = time.Duration(seconds) * time.Second
	}
	if count, err := strconv.Atoi(strings.TrimSpace(os.Getenv(envMaxSessions))); err == nil && count > 0 {
		cfg.MaxSessions = count
	}
	switch era := strings.ToLower(strings.TrimSpace(os.Getenv(envProtocolEra))); era {
	case EraModern:
		cfg.ProtocolEra = EraModern
	case EraDual, "":
		cfg.ProtocolEra = EraDual
	default:
		cfg.ProtocolEra = EraDual
	}
	return cfg
}

// envBool reads a boolean from the environment.
func envBool(name string, fallback bool) bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	switch value {
	case "":
		return fallback
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

// Client identifies the caller of a request: the session that made it, or the
// token it presented.
type Client struct {
	// Name is the name of the client, when the transport knows one.
	Name string
	// Digest is a short identifier for the caller, safe to write to a log.
	Digest string
	// AllowedTools lists the tools the caller may call. An empty list means
	// the caller may call no tool at all.
	AllowedTools []string
	// WriteTools lists the tools that change the daemon's behaviour which
	// the caller may call. An empty list means the caller may not change
	// anything.
	WriteTools []string
	// Unrestricted says the caller is the operator's own local client,
	// which the server's read-only switch alone decides what may change.
	Unrestricted bool
}

// AllowsTool says whether the client may call a tool that only reads.
func (c *Client) AllowsTool(name string) bool {
	if c == nil {
		return false
	}
	if c.Unrestricted {
		return true
	}
	for _, allowed := range c.AllowedTools {
		if allowed == name {
			return true
		}
	}
	return false
}

// AllowsWriteTool says whether the client may call a tool that changes the
// daemon's behaviour.
func (c *Client) AllowsWriteTool(name string) bool {
	if c == nil {
		return false
	}
	if c.Unrestricted {
		return true
	}
	for _, allowed := range c.WriteTools {
		if allowed == name {
			return true
		}
	}
	return false
}

// AllowsCall says whether the client may call the tool at all.
//
// A tool that changes the daemon's behaviour needs the client's own
// permission, so that a credential which may only read cannot turn the
// enforcement off.
func (c *Client) AllowsCall(tool *Tool) bool {
	if c == nil || tool == nil {
		return false
	}
	if tool.Annotations.DestructiveHint {
		return c.AllowsWriteTool(tool.Name)
	}
	return c.AllowsTool(tool.Name)
}

// Request is one JSON-RPC request.
type Request struct {
	// JSONRPC must be "2.0".
	JSONRPC string `json:"jsonrpc"`
	// ID is the identifier of the request. It is kept as it was written so
	// that it can be echoed back unchanged.
	ID json.RawMessage `json:"id,omitempty"`
	// Method is the method the caller wants.
	Method string `json:"method"`
	// Params are the arguments of the call.
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is one JSON-RPC response.
type Response struct {
	// JSONRPC is always "2.0".
	JSONRPC string `json:"jsonrpc"`
	// ID is the identifier of the request being answered.
	ID json.RawMessage `json:"id,omitempty"`
	// Result holds the answer of a call that worked.
	Result any `json:"result,omitempty"`
	// Error holds the reason a call failed.
	Error *Error `json:"error,omitempty"`
}

// session is one handle the server keeps for a caller.
type session struct {
	id       string
	client   string
	lastUsed time.Time
}

// Server is the Model Context Protocol server.
type Server struct {
	cfg       Config
	tools     []*Tool
	resources []*Resource
	prompts   []*Prompt

	mu sync.Mutex
	// sessions holds the handles of every client, each in a bucket of its
	// own, so that one client cannot take the handles of another.
	sessions map[string]map[string]*session
	calls    map[string]int
}

// NewServer returns a server with the whole tool table, the resources and
// the prompts.
func NewServer(cfg Config) *Server {
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	if cfg.MaxTotalSessions <= 0 {
		cfg.MaxTotalSessions = defaultTotalSessions
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTLSecs * time.Second
	}
	s := &Server{
		cfg:      cfg,
		sessions: map[string]map[string]*session{},
		calls:    map[string]int{},
	}
	s.tools = buildTools(s)
	s.resources = buildResources(s)
	s.prompts = buildPrompts(s)
	return s
}

// Config returns the configuration the server runs with.
func (s *Server) Config() Config { return s.cfg }

// Tools returns the tool table.
func (s *Server) Tools() []*Tool { return s.tools }

// Resources returns the resource table.
func (s *Server) Resources() []*Resource { return s.resources }

// Prompts returns the prompt table.
func (s *Server) Prompts() []*Prompt { return s.prompts }

// Surface returns everything the server shows a client: the tool table, the
// prompt table and the resource table. The integrity lock covers all of it.
func (s *Server) Surface() Surface {
	return Surface{Tools: s.tools, Prompts: s.prompts, Resources: s.resources}
}

// newSession returns a session handle for the caller and remembers it.
//
// The handles of one client live in a bucket of their own, so that a client
// which opens a great many sessions cannot take the handles of another
// client away from it.
func (s *Server) newSession(client *Client) (string, error) {
	key := clientKey(client)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireSessionsLocked()
	if len(s.sessions[key]) >= s.cfg.MaxSessions {
		return "", refused("the client already has %d sessions", s.cfg.MaxSessions)
	}
	if s.sessionCountLocked() >= s.cfg.MaxTotalSessions {
		return "", refused("the server already has %d sessions", s.cfg.MaxTotalSessions)
	}
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return "", internalError("cannot make a session handle: %s", err.Error())
	}
	id := hex.EncodeToString(buffer)
	if s.sessions[key] == nil {
		s.sessions[key] = map[string]*session{}
	}
	s.sessions[key][id] = &session{id: id, client: key, lastUsed: time.Now()}
	return id, nil
}

// sessionCountLocked returns how many handles the server holds.
func (s *Server) sessionCountLocked() int {
	total := 0
	for _, bucket := range s.sessions {
		total += len(bucket)
	}
	return total
}

// expireSessionsLocked drops the handles that have been idle for too long.
func (s *Server) expireSessionsLocked() {
	cutoff := time.Now().Add(-s.cfg.SessionTTL)
	for key, bucket := range s.sessions {
		for id, handle := range bucket {
			if handle.lastUsed.Before(cutoff) {
				delete(bucket, id)
			}
		}
		if len(bucket) == 0 {
			delete(s.sessions, key)
		}
	}
}

// touchSession marks a handle as used and returns the caller it names.
//
// A handle belongs to the client that opened it, so a handle taken from one
// client does not open the door for another.
func (s *Server) touchSession(client *Client, id string) *Client {
	if id == "" {
		return nil
	}
	key := clientKey(client)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireSessionsLocked()
	handle, ok := s.sessions[key][id]
	if !ok {
		return nil
	}
	handle.lastUsed = time.Now()
	return &Client{Name: "session", Digest: digestOf(id)}
}

// clientKey returns the key a client's sessions are held under.
func clientKey(client *Client) string {
	if client == nil {
		return "unknown"
	}
	if client.Digest != "" {
		return client.Digest
	}
	if client.Name != "" {
		return client.Name
	}
	return "unknown"
}

// digestOf returns a short identifier for a secret.
func digestOf(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:12]
}

// digestHex returns the full hexadecimal SHA-256 of a string.
func digestHex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// countCall remembers that a tool was called.
func (s *Server) countCall(tool string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls[tool]++
}

// callCounts returns how often each tool was called.
func (s *Server) callCounts() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := make(map[string]int, len(s.calls))
	for tool, count := range s.calls {
		counts[tool] = count
	}
	return counts
}

// Handle answers one request line. It returns the response line, or no line
// at all when the request was a notification.
func (s *Server) Handle(ctx context.Context, line []byte, client *Client) []byte {
	response := s.dispatch(ctx, line, client)
	if response == nil {
		return nil
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(response); err != nil {
		encoded, _ := json.Marshal(&Response{
			JSONRPC: "2.0",
			Error:   internalError("the answer could not be encoded: %s", err.Error()),
		})
		return encoded
	}
	return bytes.TrimRight(buffer.Bytes(), "\n")
}

// dispatch reads a request line and answers it.
func (s *Server) dispatch(ctx context.Context, line []byte, client *Client) (result *Response) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = &Response{
				JSONRPC: "2.0",
				Error:   internalError("the server failed: %v", recovered),
			}
		}
	}()

	var request Request
	if err := json.Unmarshal(line, &request); err != nil {
		return &Response{JSONRPC: "2.0", Error: parseError("the message is not JSON: %s", err.Error())}
	}
	if request.JSONRPC != "2.0" {
		return &Response{JSONRPC: "2.0", Error: invalidRequest("the protocol version must be 2.0")}
	}
	notification := len(request.ID) == 0
	if len(request.ID) > 0 && !validID(request.ID) {
		return &Response{JSONRPC: "2.0", Error: invalidRequest("the identifier must be a string or a number")}
	}
	if request.Method == "" {
		if notification {
			return nil
		}
		return &Response{JSONRPC: "2.0", ID: request.ID, Error: invalidRequest("the request has no method")}
	}

	answer, err := s.call(ctx, &request, client)
	if err != nil {
		if notification {
			return nil
		}
		return &Response{JSONRPC: "2.0", ID: request.ID, Error: asError(err)}
	}
	if notification {
		return nil
	}
	return &Response{JSONRPC: "2.0", ID: request.ID, Result: answer}
}

// validID says whether an identifier is a string or a number.
func validID(id json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(id))
	if trimmed == "" {
		return false
	}
	if trimmed == "null" {
		return true
	}
	if trimmed[0] == '"' {
		var text string
		return json.Unmarshal(id, &text) == nil
	}
	var number json.Number
	return json.Unmarshal(id, &number) == nil
}

// call runs the method a request names.
func (s *Server) call(ctx context.Context, request *Request, client *Client) (any, error) {
	switch request.Method {
	case "initialize":
		return s.initialize(request, client)
	case "tools/list":
		return s.listTools(client)
	case "tools/call":
		return s.callTool(ctx, request, client)
	case "resources/list":
		return s.listResources(client)
	case "resources/read":
		return s.readResource(ctx, request, client)
	case "prompts/list":
		return s.listPrompts()
	case "prompts/get":
		return s.getPrompt(request)
	case "ping":
		return map[string]any{}, nil
	default:
		if strings.HasPrefix(request.Method, "notifications/") {
			return nil, nil
		}
		return nil, methodNotFound(request.Method)
	}
}

// initialize answers the handshake.
//
// The session handle the answer carries belongs to the client that asked for
// it, so that one client cannot take the handles of another away from it.
func (s *Server) initialize(request *Request, client *Client) (any, error) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(request.Params) > 0 {
		if err := json.Unmarshal(request.Params, &params); err != nil {
			return nil, invalidParams("the parameters could not be read: %s", err.Error())
		}
	}
	version := ProtocolVersionModern
	switch params.ProtocolVersion {
	case ProtocolVersionModern:
		version = ProtocolVersionModern
	case ProtocolVersionLegacy:
		if s.cfg.ProtocolEra == EraModern {
			return nil, invalidParams("the server serves the modern protocol era only")
		}
		version = ProtocolVersionLegacy
	}
	handle, err := s.newSession(client)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities": map[string]any{
			"tools":     map[string]any{"listChanged": false},
			"resources": map[string]any{"subscribe": false},
			"prompts":   map[string]any{"listChanged": false},
		},
		"serverInfo": map[string]any{
			"name":    ServerName,
			"version": ServerVersion,
		},
		"sessionId": handle,
	}, nil
}

// listTools answers the tool table.
func (s *Server) listTools(client *Client) (any, error) {
	tools := make([]map[string]any, 0, len(s.tools))
	for _, tool := range s.tools {
		if !client.AllowsCall(tool) {
			continue
		}
		tools = append(tools, tool.describe())
	}
	return map[string]any{"tools": tools}, nil
}

// callTool runs one tool.
func (s *Server) callTool(ctx context.Context, request *Request, client *Client) (any, error) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
		Confirm   string         `json:"confirm"`
	}
	if len(request.Params) == 0 {
		return nil, invalidParams("the call has no arguments")
	}
	if err := json.Unmarshal(request.Params, &params); err != nil {
		return nil, invalidParams("the arguments could not be read: %s", err.Error())
	}
	if params.Name == "" {
		return nil, invalidParams("the call has no tool name")
	}
	tool := s.tool(params.Name)
	if tool == nil {
		return nil, invalidParams("there is no tool named %q", params.Name)
	}
	if !client.AllowsCall(tool) {
		return nil, unauthorized("the client may not call %q", tool.Name)
	}
	if tool.Annotations.DestructiveHint {
		if s.cfg.ReadOnly {
			return nil, refused("the server is in read-only mode, so %q is refused", tool.Name)
		}
		if err := s.checkDestructiveConfirmation(params.Confirm); err != nil {
			return nil, err
		}
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}
	if err := tool.validate(params.Arguments); err != nil {
		return nil, err
	}

	started := time.Now()
	payload, err := tool.handler(ctx, s, params.Arguments)
	elapsed := time.Since(started)
	s.countCall(tool.Name)
	s.logToolCall(client, tool, params.Arguments, payload, err, elapsed)
	if err != nil {
		return nil, err
	}
	return toolResult(payload), nil
}

// checkDestructiveConfirmation says whether a call that changes the daemon
// carries the confirmation the operator asked for.
//
// The operator sets the phrase in PQC_MCP_DESTRUCTIVE_CONFIRMATION. A call
// that does not carry it is refused, so that a tool call which turns the
// enforcement off has to be confirmed on purpose.
func (s *Server) checkDestructiveConfirmation(confirm string) error {
	if s.cfg.DestructiveConfirmation == "" {
		return nil
	}
	if confirm == s.cfg.DestructiveConfirmation {
		return nil
	}
	return refused("the call changes the daemon's behaviour and needs the confirmation the operator set")
}

// logToolCall writes one line about a tool call to the log.
//
// The line carries the arguments as well as the name, because a record that
// says which tool ran and not what it was asked to do cannot say what
// happened. The arguments of these tools are an address, a mode, a path and
// a window, and nothing that is a secret.
//
// The arguments come from the caller, so they are kept apart from the
// wording the server wrote: they sit in their own field, so that an
// operator can filter on them and tell them from the operator's own text.
//
// A call that changes the daemon's behaviour carries what it changed as
// well, so that the trail says what the enforcement was set to.
func (s *Server) logToolCall(client *Client, tool *Tool, arguments map[string]any, payload any, err error, elapsed time.Duration) {
	digest := "unknown"
	name := ""
	if client != nil {
		if client.Digest != "" {
			digest = client.Digest
		}
		if client.Name != "" {
			name = client.Name
		}
	}
	entry := map[string]any{
		"time":      time.Now().UTC().Format(time.RFC3339),
		"event":     "tool_call",
		"tool":      tool.Name,
		"client":    digest,
		"duration":  elapsed.Round(time.Millisecond).String(),
		"succeeded": err == nil,
	}
	if name != "" {
		entry["client_name"] = name
	}
	if tool.Annotations.DestructiveHint {
		entry["changes_the_daemon"] = true
	}
	if len(arguments) > 0 {
		entry["caller_arguments"] = logArguments(arguments)
	}
	if err != nil {
		if coded, ok := err.(*Error); ok && coded.Origin == OriginCaller {
			entry["caller_error"] = "caller: " + logText(coded.Message)
		} else {
			entry["error"] = logText(err.Error())
		}
	}
	if tool.Annotations.DestructiveHint && err == nil {
		entry["outcome"] = logOutcome(payload)
	}
	Log(entry)
}

// logOutcome renders what a call that changes the daemon's behaviour
// changed, so that the trail says what was set.
func logOutcome(payload any) string {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "the daemon accepted the change"
	}
	return logText(string(encoded))
}

// logArguments renders the arguments of a call for the log. The values
// come from the caller, so they are bounded and their control characters
// are removed.
func logArguments(arguments map[string]any) map[string]any {
	out := make(map[string]any, len(arguments))
	for name, value := range arguments {
		switch typed := value.(type) {
		case string:
			out[name] = logText(typed)
		case []any:
			items := make([]any, 0, len(typed))
			for _, item := range typed {
				if text, ok := item.(string); ok {
					items = append(items, logText(text))
					continue
				}
				items = append(items, item)
			}
			out[name] = items
		default:
			out[name] = value
		}
	}
	return out
}

// Log writes one JSON line to the log. The log never carries the wire.
func Log(entry map[string]any) {
	encoded, err := json.Marshal(entry)
	if err != nil {
		return
	}
	logMutex.Lock()
	defer logMutex.Unlock()
	fmt.Fprintln(os.Stderr, string(encoded))
}

var logMutex sync.Mutex
