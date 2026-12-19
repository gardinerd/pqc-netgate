// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

// Package sandbox parses what remote hosts send in a child process that has
// no privileges and cannot open files or sockets: TLS handshake messages,
// QUIC Initial packets, and the unencrypted start of SSH and STARTTLS
// connections.
package sandbox

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/quic"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"golang.org/x/sys/unix"
)

// Command is the hidden subcommand that runs the child.
const Command = "parser-worker"

const (
	kindClientHello = 1
	kindServerHello = 2
	kindThread      = 3
	kindSegment     = 4
	kindInitials    = 5
	kindResolve     = 6

	statusOK         = 0
	statusUnparsable = 1

	maxRequest = 20 * 1024
	// A segment or a datagram can be as large as an IP packet, and travels
	// with a small header. Answers can carry it back, base64 encoded.
	maxPacketRequest = 96 * 1024
	maxResponse      = 256 * 1024

	answerWithin = 200 * time.Millisecond
)

// ErrUnparsable says the child read the message and could not parse it.
var ErrUnparsable = errors.New("the message could not be parsed")

// Parser is a handle on the child process. It is safe for concurrent use.
type Parser struct {
	command func() *exec.Cmd

	mu          sync.Mutex
	cmd         *exec.Cmd
	in          *os.File
	out         *os.File
	infd, outfd int
	pin         pinner
	closed      bool
}

// Start starts the child. command builds the process to run; when it is nil
// the running binary is started with the Command subcommand.
func Start(command func() *exec.Cmd) (*Parser, error) {
	if command == nil {
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		command = func() *exec.Cmd { return exec.Command(self, Command) } // #nosec G204 -- the program is this daemon, re-run with a fixed argument
	}
	p := &Parser{command: command}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.spawnLocked(); err != nil {
		return nil, err
	}
	// One exchange up front, so that a child which cannot sandbox itself is
	// an error at startup and not on the first connection.
	if _, err := p.exchangeLocked(kindClientHello, nil, 2*time.Second); err != nil && !errors.Is(err, ErrUnparsable) {
		p.killLocked()
		return nil, fmt.Errorf("the parser process did not come up: %w", err)
	}
	return p, nil
}

func (p *Parser) spawnLocked() error {
	cmd := p.command()
	defer func() {
		if cmd.Process == nil || p.cmd != cmd {
			return
		}
		p.pin = pinner{}
		if body, err := p.exchangeLocked(kindThread, nil, 2*time.Second); err == nil && len(body) == 4 {
			p.pin = newPinner(cmd.Process.Pid, int(binary.BigEndian.Uint32(body)))
		}
	}()
	if cmd.Env == nil {
		cmd.Env = []string{}
	}
	if os.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		cmd.Dir = "/"
	}
	childIn, in, err := os.Pipe()
	if err != nil {
		return err
	}
	out, childOut, err := os.Pipe()
	if err != nil {
		childIn.Close()
		in.Close()
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = childIn, childOut, os.Stderr
	err = cmd.Start()
	childIn.Close()
	childOut.Close()
	if err != nil {
		in.Close()
		out.Close()
		return err
	}
	p.cmd, p.in, p.out = cmd, in, out
	p.infd, p.outfd = int(in.Fd()), int(out.Fd())
	_ = unix.SetNonblock(p.infd, true)
	_ = unix.SetNonblock(p.outfd, true)
	return nil
}

func (p *Parser) killLocked() {
	if p.cmd == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	_ = p.cmd.Wait()
	p.in.Close()
	p.out.Close()
	p.cmd = nil
}

// PID is the process id of the child that is running, or zero.
func (p *Parser) PID() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Close stops the child.
func (p *Parser) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.killLocked()
}

func (p *Parser) exchangeLocked(kind byte, message []byte, within time.Duration) ([]byte, error) {
	deadline := time.Now().Add(within)
	if err := writeFrame(fdIO{p.infd, deadline}, kind, message); err != nil {
		return nil, err
	}
	status, body, err := readFrame(fdIO{p.outfd, deadline}, maxResponse)
	if err != nil {
		return nil, err
	}
	switch status {
	case statusOK:
		return body, nil
	case statusUnparsable:
		return nil, ErrUnparsable
	}
	return nil, fmt.Errorf("unexpected status %d", status)
}

func (p *Parser) parse(kind byte, message []byte, into any) error {
	limit := maxRequest
	if kind == kindSegment || kind == kindInitials {
		limit = maxPacketRequest
	}
	if len(message) > limit {
		return ErrUnparsable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("the parser is closed")
	}
	if p.cmd == nil {
		if err := p.spawnLocked(); err != nil {
			return err
		}
	}
	var body []byte
	var err error
	p.pin.around(func() { body, err = p.exchangeLocked(kind, message, answerWithin) })
	if err == nil {
		if err = json.Unmarshal(body, into); err == nil {
			return nil
		}
	}
	if errors.Is(err, ErrUnparsable) {
		return err
	}
	// The child crashed, hung or answered with something that makes no
	// sense. It is replaced, and this message goes unjudged.
	p.killLocked()
	fmt.Fprintf(os.Stderr, "pqc-netgate: the parser process failed and is being replaced, a message goes unjudged (request %d): %v\n", kind, err)
	if spawnErr := p.spawnLocked(); spawnErr != nil {
		return spawnErr
	}
	return fmt.Errorf("the parser process failed and was replaced: %w", err)
}

// ClientHello parses a TLS record holding a ClientHello.
func (p *Parser) ClientHello(message []byte, out *tlsinspect.ClientHello) error {
	*out = tlsinspect.ClientHello{}
	return p.parse(kindClientHello, message, out)
}

// ServerHello parses a TLS record holding a ServerHello.
func (p *Parser) ServerHello(message []byte, out *tlsinspect.ServerHello) error {
	*out = tlsinspect.ServerHello{}
	return p.parse(kindServerHello, message, out)
}

type segmentRequest struct {
	Protocol string
	Now      int64
	Segment  protoinspect.Segment
}

type segmentResponse struct {
	Action  protoinspect.Action
	Finding protoinspect.Finding
}

// Segment follows an SSH or STARTTLS connection, with the tracker in the
// child. A segment the child gives no usable answer for is let through. A
// child that is replaced has forgotten the connections it was following.
func (p *Parser) Segment(protocol string, s protoinspect.Segment, now time.Time) (protoinspect.Action, protoinspect.Finding) {
	if len(s.Payload) == 0 {
		return protoinspect.Pass, protoinspect.Finding{}
	}
	request, err := json.Marshal(segmentRequest{protocol, now.UnixNano(), s})
	if err != nil {
		return protoinspect.Pass, protoinspect.Finding{}
	}
	var answer segmentResponse
	if p.parse(kindSegment, request, &answer) != nil || answer.Action > protoinspect.Drop {
		return protoinspect.Pass, protoinspect.Finding{}
	}
	// Which protocol this is was decided here, by the port.
	answer.Finding.Protocol = protocol
	return answer.Action, answer.Finding
}

type resolveRequest struct {
	Protocol         string
	Client, Server   netip.AddrPort
	FromClient, Drop bool
}

// Resolve passes a verdict to the tracker in the child.
func (p *Parser) Resolve(protocol string, client, server netip.AddrPort, fromClient, drop bool) {
	request, err := json.Marshal(resolveRequest{protocol, client, server, fromClient, drop})
	if err != nil {
		return
	}
	var answer struct{}
	_ = p.parse(kindResolve, request, &answer)
}

type initialsRequest struct {
	Datagram, Known []byte
	FromClient      bool
}

type initialsResponse struct {
	Chunks []quic.Chunk
	Fresh  []byte
}

// Decode reads the QUIC Initial packets in a datagram, in the child.
func (p *Parser) Decode(datagram, known []byte, fromClient bool) ([]quic.Chunk, []byte) {
	request, err := json.Marshal(initialsRequest{datagram, known, fromClient})
	if err != nil {
		return nil, nil
	}
	var answer initialsResponse
	if p.parse(kindInitials, request, &answer) != nil || len(answer.Fresh) > 20 || (!fromClient && answer.Fresh != nil) {
		return nil, nil
	}
	return answer.Chunks, answer.Fresh
}

func writeFrame(w io.Writer, kind byte, body []byte) error {
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 5+len(body)), uint32(1+len(body)))
	frame = append(append(frame, kind), body...)
	_, err := w.Write(frame)
	return err
}

// readFrame reads one frame whose length is at most limit.
func readFrame(r io.Reader, limit int) (kind byte, body []byte, err error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n < 1 || n > uint32(limit) {
		return 0, nil, fmt.Errorf("a frame of %d bytes is outside the allowed size", n)
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(r, frame); err != nil {
		return 0, nil, err
	}
	return frame[0], frame[1:], nil
}

// confine restricts the process before it parses anything.
var confine = restrict

// Serve is the body of the child process: it sandboxes itself and then
// answers requests until its input closes.
func Serve(in io.Reader, out io.Writer) error {
	if err := confine(); err != nil {
		return fmt.Errorf("the parser could not sandbox itself: %w", err)
	}
	return serve(in, out)
}

func serve(in io.Reader, out io.Writer) error {
	// One thread does all the work, and its id is what the parent schedules.
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	tracker := protoinspect.New()
	for {
		kind, message, err := readFrame(in, maxPacketRequest+1)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var parsed any
		var parseErr error
		switch kind {
		case kindThread:
			if err := writeFrame(out, statusOK, binary.BigEndian.AppendUint32(nil, uint32(unix.Gettid()))); err != nil {
				return err
			}
			continue
		case kindClientHello:
			var ch tlsinspect.ClientHello
			parseErr = tlsinspect.ParseClientHelloInto(&ch, message)
			parsed = &ch
		case kindServerHello:
			var sh tlsinspect.ServerHello
			parseErr = tlsinspect.ParseServerHelloInto(&sh, message)
			parsed = &sh
		case kindSegment:
			var request segmentRequest
			parseErr = json.Unmarshal(message, &request)
			if parseErr == nil {
				action, finding := tracker.Segment(request.Protocol, request.Segment, time.Unix(0, request.Now))
				parsed = &segmentResponse{action, finding}
			}
		case kindResolve:
			var request resolveRequest
			parseErr = json.Unmarshal(message, &request)
			if parseErr == nil {
				tracker.Resolve(request.Protocol, request.Client, request.Server, request.FromClient, request.Drop)
				parsed = &struct{}{}
			}
		case kindInitials:
			var request initialsRequest
			parseErr = json.Unmarshal(message, &request)
			if parseErr == nil {
				chunks, fresh := quic.Decode(request.Datagram, request.Known, request.FromClient)
				parsed = &initialsResponse{chunks, fresh}
			}
		default:
			return fmt.Errorf("unknown request %d", kind)
		}
		status, body := byte(statusUnparsable), []byte(nil)
		if parseErr == nil {
			if encoded, err := json.Marshal(parsed); err == nil && len(encoded) < maxResponse {
				status, body = statusOK, encoded
			}
		}
		if err := writeFrame(out, status, body); err != nil {
			return err
		}
	}
}

type fdIO struct {
	fd       int
	deadline time.Time
}

func (f fdIO) wait(events int16) error {
	for {
		left := time.Until(f.deadline)
		if left <= 0 {
			return os.ErrDeadlineExceeded
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(f.fd), Events: events}}, int(left.Milliseconds())+1)
		if err == unix.EINTR || (err == nil && n == 0) {
			continue
		}
		return err
	}
}

func (f fdIO) Read(b []byte) (int, error) {
	for {
		n, err := unix.Read(f.fd, b)
		switch {
		case err == unix.EAGAIN:
			if err := f.wait(unix.POLLIN); err != nil {
				return 0, err
			}
		case err == unix.EINTR:
		case err != nil:
			return 0, err
		case n == 0:
			return 0, io.EOF
		default:
			return n, nil
		}
	}
}

func (f fdIO) Write(b []byte) (int, error) {
	done := 0
	for done < len(b) {
		n, err := unix.Write(f.fd, b[done:])
		switch {
		case err == unix.EAGAIN:
			if err := f.wait(unix.POLLOUT); err != nil {
				return done, err
			}
		case err == unix.EINTR:
		case err != nil:
			return done, err
		default:
			done += n
		}
	}
	return done, nil
}
