// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
// Package probe checks whether an endpoint offers post-quantum key exchange,
// without needing the daemon, root or a firewall rule.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// Result describes what a probe found.
type Result struct {
	Host        string
	Port        string
	Address     string
	PQC         bool
	Group       string
	GroupID     uint16
	Offered     []string
	TLSVersion  string
	CipherSuite uint16
	ALPN        string
	Posture     tlsinspect.Posture
	Error       string
	Duration    time.Duration
	// Reachable says that the endpoint answered the connection. An endpoint
	// that could not be reached is a different thing from one that answered
	// with classical cryptography.
	Reachable bool
}

// Options configure a probe.
type Options struct {
	// Timeout bounds the whole handshake.
	Timeout time.Duration
	// ServerName is the name sent in the server name indication.
	ServerName string
	// InsecureSkipVerify lets the probe test endpoints with certificates it
	// cannot verify, which is what a developer usually wants.
	InsecureSkipVerify bool
	// ExpectPQC turns a classical result into an error, so that a CI job can
	// fail on it.
	ExpectPQC bool
}

// Probe dials an endpoint and reports what was negotiated.
//
// The timeout bounds the whole thing: the dial, the handshake and the read of
// the answer. An endpoint that accepts the connection and then says nothing
// must not hold the caller for ever.
func Probe(target string, opts Options) Result {
	return ProbeContext(context.Background(), target, opts)
}

// ProbeContext is Probe with a context, so that a caller can give up on a
// handshake that is taking too long.
func ProbeContext(ctx context.Context, target string, opts Options) Result {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	res := Result{Host: target}

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		res.Error = fmt.Sprintf("cannot read the address: %v", err)
		return res
	}
	res.Host = host
	res.Port = port

	dialer := &net.Dialer{Timeout: opts.Timeout}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	// The deadline covers the handshake as well as the dial. Without it a
	// server that accepts the connection and then stops talking holds the
	// caller until the process gives up.
	deadline := time.Now().Add(opts.Timeout)
	if fromContext, ok := ctx.Deadline(); ok && fromContext.Before(deadline) {
		deadline = fromContext
	}
	conn.SetDeadline(deadline)
	res.Address = conn.RemoteAddr().String()
	res.Reachable = true

	// The connection is recorded so that the handshake can be read back and
	// judged the same way the daemon judges it.
	recorder := wire.NewRecorder(conn)

	// The curves list names the hybrid group explicitly, so that the probe
	// does not depend on a default that can change between releases.
	config := &tls.Config{
		ServerName:         opts.ServerName,
		InsecureSkipVerify: opts.InsecureSkipVerify,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		MinVersion:         tls.VersionTLS12,
	}
	if config.ServerName == "" {
		config.ServerName = host
	}

	tlsConn := tls.Client(recorder, config)
	if err := tlsConn.Handshake(); err != nil {
		res.Error = err.Error()
		res.Duration = time.Since(start)
		return res
	}
	state := tlsConn.ConnectionState()
	res.TLSVersion = versionName(state.Version)
	res.CipherSuite = state.CipherSuite
	res.ALPN = state.NegotiatedProtocol

	var ch tlsinspect.ClientHello
	var sh tlsinspect.ServerHello
	if raw := recorder.ClientHelloBytes(); raw != nil {
		if err := tlsinspect.ParseClientHelloInto(&ch, raw); err == nil {
			for _, g := range ch.SupportedGroups {
				res.Offered = append(res.Offered, tlsinspect.GroupName(g))
			}
		}
	}
	if raw := recorder.ServerHelloBytes(); raw != nil {
		if err := tlsinspect.ParseServerHelloInto(&sh, raw); err == nil {
			res.GroupID = sh.KeyShareGroup
			res.Group = tlsinspect.GroupName(sh.KeyShareGroup)
			if sh.SupportedVersion != 0 {
				res.TLSVersion = versionName(sh.SupportedVersion)
			}
		}
	}
	res.Posture = tlsinspect.Classify(&ch, &sh)
	res.PQC = res.Posture == tlsinspect.PosturePQCNegotiated
	res.Duration = time.Since(start)
	if res.Error == "" && opts.ExpectPQC && !res.PQC {
		res.Error = ErrNotPQC.Error()
	}
	return res
}

// ErrNotPQC is returned when a probe expected post-quantum key exchange.
var ErrNotPQC = errors.New("the endpoint did not negotiate a post-quantum key exchange")

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}
