// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"syscall"
	"testing"
	"time"

	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
)

// The test binary doubles as the child process.
func TestMain(m *testing.M) {
	switch os.Getenv("SANDBOX_TEST_ROLE") {
	case "parser":
		if err := Serve(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	case "probe":
		if err := restrict(); err != nil {
			fmt.Print("unavailable")
			os.Exit(0)
		}
		if _, err := os.ReadFile("/proc/self/status"); !errors.Is(err, syscall.EPERM) {
			fmt.Printf("a file could be opened: %v", err)
			os.Exit(0)
		}
		if _, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); !errors.Is(err, syscall.EPERM) {
			fmt.Printf("a socket could be created: %v", err)
			os.Exit(0)
		}
		if err := syscall.Exec("/bin/true", []string{"true"}, nil); !errors.Is(err, syscall.EPERM) {
			fmt.Printf("a program could be run: %v", err)
			os.Exit(0)
		}
		fmt.Print("confined")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func child(role string) func() *exec.Cmd {
	return func() *exec.Cmd {
		// The test binary lives in a directory only its owner can read, so
		// these tests run the child as the current user.
		cmd := exec.Command(os.Args[0])
		cmd.Env = []string{"SANDBOX_TEST_ROLE=" + role}
		return cmd
	}
}

func startParser(t testing.TB) *Parser {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("run as an ordinary user")
	}
	p, err := Start(child("parser"))
	if err != nil {
		t.Skipf("no sandbox here: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

// realClientHello captures the first record a Go TLS client sends.
func realClientHello(t testing.TB) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tls.Client(client, &tls.Config{ServerName: "sandbox.example"}).HandshakeContext(ctx)
		client.Close()
	}()
	header := make([]byte, 5)
	if _, err := server.Read(header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	for read := 0; read < len(body); {
		n, err := server.Read(body[read:])
		if err != nil {
			t.Fatal(err)
		}
		read += n
	}
	return append(header, body...)
}

func TestTheFilterConfines(t *testing.T) {
	out, err := child("probe")().Output()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	switch string(out) {
	case "confined":
	case "unavailable":
		t.Skip("seccomp is not available here")
	default:
		t.Fatal(string(out))
	}
}

func TestSameAnswerAsInProcess(t *testing.T) {
	p := startParser(t)
	record := realClientHello(t)
	var want, got tlsinspect.ClientHello
	if err := tlsinspect.ParseClientHelloInto(&want, record); err != nil {
		t.Fatal(err)
	}
	if err := p.ClientHello(record, &got); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(got)
	if !bytes.Equal(a, b) || got.Name() != "sandbox.example" || !reflect.DeepEqual(got.SupportedGroups, want.SupportedGroups) {
		t.Fatalf("in process %s\nsandboxed  %s", a, b)
	}
	if err := p.ClientHello([]byte("not tls"), &got); !errors.Is(err, ErrUnparsable) {
		t.Fatalf("garbage: %v", err)
	}
}

func TestSSHIsFollowedInTheChild(t *testing.T) {
	p := startParser(t)
	local := protoinspect.New()
	client := netip.MustParseAddrPort("192.0.2.1:40000")
	server := netip.MustParseAddrPort("198.51.100.1:22")
	kexinit := func(methods string) []byte {
		payload := append([]byte{20}, make([]byte, 16)...)
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(methods)))
		payload = append(payload, methods...)
		packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+4))
		return append(append(append(packet, 4), payload...), 0, 0, 0, 0)
	}
	banner := "SSH-2.0-OpenSSH_9.9\r\n"
	segments := []protoinspect.Segment{
		{FromClient: true, Client: client, Server: server, Seq: 1, Payload: []byte(banner)},
		{FromClient: false, Client: client, Server: server, Seq: 1, Payload: []byte(banner)},
		{FromClient: true, Client: client, Server: server, Seq: uint32(1 + len(banner)), Payload: kexinit("curve25519-sha256")},
		{FromClient: false, Client: client, Server: server, Seq: uint32(1 + len(banner)), Payload: kexinit("sntrup761x25519-sha512,curve25519-sha256")},
	}
	judged := 0
	now := time.Now()
	for n, s := range segments {
		wantAction, want := local.Segment(protoinspect.SSH, s, now)
		gotAction, got := p.Segment(protoinspect.SSH, s, now)
		if wantAction == protoinspect.Judge {
			judged++
		} else {
			want.Protocol = protoinspect.SSH
		}
		if gotAction != wantAction || !reflect.DeepEqual(got, want) {
			t.Fatalf("segment %d: in process %v %+v, sandboxed %v %+v", n, wantAction, want, gotAction, got)
		}
		if gotAction == protoinspect.Judge {
			local.Resolve(protoinspect.SSH, client, server, s.FromClient, false)
			p.Resolve(protoinspect.SSH, client, server, s.FromClient, false)
		}
	}
	p.Resolve(protoinspect.SSH, client, server, true, true)
	after := protoinspect.Segment{FromClient: true, Client: client, Server: server, Seq: 9000, Payload: []byte("more")}
	if action, _ := p.Segment(protoinspect.SSH, after, now); action != protoinspect.Drop {
		t.Fatalf("after a refusal the child answered %v, want drop", action)
	}
	if judged == 0 {
		t.Fatal("no segment was judged, so nothing was compared")
	}
}

func TestQUICDecodingInTheChild(t *testing.T) {
	p := startParser(t)
	for _, datagram := range [][]byte{nil, []byte("not quic"), {0xc0, 0, 0, 0, 1, 8}} {
		if chunks, fresh := p.Decode(datagram, nil, true); chunks != nil || fresh != nil {
			t.Fatalf("%x decoded to %v %x", datagram, chunks, fresh)
		}
	}
	// The child is still the one that was started: none of that was fatal.
	var ch tlsinspect.ClientHello
	if err := p.ClientHello(realClientHello(t), &ch); err != nil {
		t.Fatal(err)
	}
}

func TestACrashedParserIsReplaced(t *testing.T) {
	p := startParser(t)
	record := realClientHello(t)
	before := p.PID()
	_ = syscall.Kill(before, syscall.SIGKILL)
	var ch tlsinspect.ClientHello
	if err := p.ClientHello(record, &ch); err == nil {
		t.Fatal("a dead parser answered")
	}
	if err := p.ClientHello(record, &ch); err != nil {
		t.Fatalf("the replacement did not answer: %v", err)
	}
	if p.PID() == before {
		t.Fatal("the same process is still in use")
	}
}

func TestAHungParserIsReplaced(t *testing.T) {
	p := startParser(t)
	record := realClientHello(t)
	before := p.PID()
	_ = syscall.Kill(before, syscall.SIGSTOP)
	var ch tlsinspect.ClientHello
	start := time.Now()
	if err := p.ClientHello(record, &ch); err == nil {
		t.Fatal("a stopped parser answered")
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("waited %v for a hung parser", waited)
	}
	if err := p.ClientHello(record, &ch); err != nil {
		t.Fatalf("the replacement did not answer: %v", err)
	}
}

func TestLatencyBudget(t *testing.T) {
	if os.Getenv("SANDBOX_LATENCY") == "" {
		t.Skip("set SANDBOX_LATENCY=1 to measure")
	}
	p := startParser(t)
	record := realClientHello(t)
	measure := func(f func()) (p50, p99 time.Duration) {
		times := make([]time.Duration, 20000)
		for n := range times {
			start := time.Now()
			f()
			times[n] = time.Since(start)
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		return times[len(times)/2], times[len(times)*99/100]
	}
	var ch tlsinspect.ClientHello
	a50, a99 := measure(func() { ch = tlsinspect.ClientHello{}; _ = tlsinspect.ParseClientHelloInto(&ch, record) })
	b50, b99 := measure(func() { _ = p.ClientHello(record, &ch) })
	t.Logf("in process: p50 %v  p99 %v", a50, a99)
	t.Logf("sandboxed:  p50 %v  p99 %v", b50, b99)
}

func FuzzResponseDecoder(f *testing.F) {
	f.Add([]byte{0, 0, 0, 3, 0, '{', '}'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0, 0, 0, 1, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		status, body, err := readFrame(bytes.NewReader(data), maxResponse)
		if err != nil || status != statusOK {
			return
		}
		if len(body) >= maxResponse {
			t.Fatalf("a body of %d bytes got past the limit", len(body))
		}
		var segment segmentResponse
		_ = json.Unmarshal(body, &segment)
		var initials initialsResponse
		_ = json.Unmarshal(body, &initials)
		var ch tlsinspect.ClientHello
		if json.Unmarshal(body, &ch) == nil {
			_ = ch.Name()
			_ = ch.OffersPQC()
		}
	})
}

func TestAThreadThatIsNotTheChildsIsNotScheduled(t *testing.T) {
	// Process 1's main thread exists, and is not one of ours.
	for _, tid := range []int{0, -1, 1, 1 << 30} {
		if p := newPinner(os.Getpid(), tid); p.tid != 0 {
			t.Errorf("thread %d was accepted as one of this process's", tid)
		}
	}
	if p := newPinner(os.Getpid(), os.Getpid()); p.tid != os.Getpid() {
		t.Error("a thread of the process itself was refused")
	}
}

func TestAFullSizeSegmentReachesTheChild(t *testing.T) {
	p := startParser(t)
	s := protoinspect.Segment{
		FromClient: true,
		Client:     netip.MustParseAddrPort("[2001:db8::1]:40000"),
		Server:     netip.MustParseAddrPort("[2001:db8::2]:25"),
		Seq:        1,
		Payload:    append([]byte{0x16, 0x03}, make([]byte, 65533)...),
	}
	if action, _ := p.Segment(protoinspect.SMTP, s, time.Now()); action != protoinspect.TLS {
		t.Fatalf("a 64 KiB segment that starts a TLS record came back as %v", action)
	}
}
