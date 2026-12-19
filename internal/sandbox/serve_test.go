// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package sandbox

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"github.com/gardinerd/pqc-netgate/internal/protoinspect"
	"github.com/gardinerd/pqc-netgate/internal/tlsinspect"
	"github.com/gardinerd/pqc-netgate/internal/wire"
)

// runServe runs the child's loop in this process, without the seccomp filter,
// over the given requests.
func runServe(t *testing.T, in io.Reader, out io.Writer) error {
	t.Helper()
	procs := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(procs)
	// The loop locks itself to a thread, so it gets a goroutine of its own.
	done := make(chan error)
	go func() { done <- serve(in, out) }()
	return <-done
}

type request struct {
	kind byte
	body []byte
}

func asJSON(t *testing.T, kind byte, v any) request {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return request{kind, body}
}

func TestTheChildAnswersEveryKindOfRequest(t *testing.T) {
	hello := wire.ClientHello(wire.ClientHelloOptions{
		LegacyVersion: 0x0303, CipherSuites: []uint16{0x1301}, SNI: "served.example",
	})
	cases := []struct {
		name    string
		request request
		status  byte
		check   func(t *testing.T, body []byte)
	}{
		{"thread", request{kind: kindThread}, statusOK, func(t *testing.T, body []byte) {
			if len(body) != 4 || binary.BigEndian.Uint32(body) == 0 {
				t.Errorf("thread id %x", body)
			}
		}},
		{"client hello", request{kindClientHello, hello}, statusOK, func(t *testing.T, body []byte) {
			var ch tlsinspect.ClientHello
			if err := json.Unmarshal(body, &ch); err != nil || ch.Name() != "served.example" {
				t.Errorf("name %q, err %v", ch.Name(), err)
			}
		}},
		{"client hello, garbage", request{kindClientHello, []byte("garbage")}, statusUnparsable, nil},
		{"server hello", request{kindServerHello, wire.ServerHello(0x0304, 0x1301, 0x11ec)}, statusOK, func(t *testing.T, body []byte) {
			var sh tlsinspect.ServerHello
			if err := json.Unmarshal(body, &sh); err != nil || sh.KeyShareGroup != 0x11ec {
				t.Errorf("group %#x, err %v", sh.KeyShareGroup, err)
			}
		}},
		{"server hello, empty", request{kind: kindServerHello}, statusUnparsable, nil},
		{"segment", asJSON(t, kindSegment, segmentRequest{Protocol: "ssh", Segment: protoinspect.Segment{FromClient: true, Payload: []byte("SSH-2.0-x\r\n")}}), statusOK, func(t *testing.T, body []byte) {
			var answer segmentResponse
			if err := json.Unmarshal(body, &answer); err != nil || answer.Action > protoinspect.Drop {
				t.Errorf("answer %+v, err %v", answer, err)
			}
		}},
		{"segment, not json", request{kindSegment, []byte("{")}, statusUnparsable, nil},
		{"resolve", asJSON(t, kindResolve, resolveRequest{Protocol: "ssh", Drop: true}), statusOK, nil},
		{"resolve, not json", request{kindResolve, []byte("{")}, statusUnparsable, nil},
		{"initials", asJSON(t, kindInitials, initialsRequest{Datagram: []byte{0xc0, 1, 2}, FromClient: true}), statusOK, func(t *testing.T, body []byte) {
			var answer initialsResponse
			if err := json.Unmarshal(body, &answer); err != nil || len(answer.Chunks) != 0 {
				t.Errorf("answer %+v, err %v", answer, err)
			}
		}},
		{"initials, not json", request{kindInitials, []byte("[")}, statusUnparsable, nil},
	}

	// All of them go to one child, in order: a request it cannot parse must
	// not stop it answering the next.
	var in, out bytes.Buffer
	for _, c := range cases {
		if err := writeFrame(&in, c.request.kind, c.request.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := runServe(t, &in, &out); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		status, body, err := readFrame(&out, maxResponse)
		if err != nil {
			t.Fatalf("%s: no answer: %v", c.name, err)
		}
		if status != c.status {
			t.Fatalf("%s: status %d, want %d", c.name, status, c.status)
		}
		if c.check != nil {
			t.Run(c.name, func(t *testing.T) { c.check(t, body) })
		}
	}
	if out.Len() != 0 {
		t.Fatalf("%d bytes were written beyond the answers", out.Len())
	}
}

type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestTheChildStopsWhenItCannotCarryOn(t *testing.T) {
	frame := func(kind byte) []byte {
		var b bytes.Buffer
		if err := writeFrame(&b, kind, nil); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	cases := []struct {
		name string
		in   []byte
		out  io.Writer
		want string
	}{
		{"unknown request", frame(99), io.Discard, "unknown request 99"},
		{"oversized frame", []byte{0xff, 0xff, 0xff, 0xff}, io.Discard, "outside the allowed size"},
		{"empty frame", []byte{0, 0, 0, 0}, io.Discard, "outside the allowed size"},
		{"frame cut short", []byte{0, 0, 0, 9, 1}, io.Discard, "unexpected EOF"},
		{"nobody to answer", frame(kindClientHello), brokenPipe{}, "broken pipe"},
		{"nobody to tell the thread", frame(kindThread), brokenPipe{}, "broken pipe"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := runServe(t, bytes.NewReader(c.in), c.out)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want one containing %q", err, c.want)
			}
		})
	}
}

// A verdict reaches the tracker in the child. Without it a refused SSH
// connection would carry on whenever the parser is sandboxed.
func TestARefusalReachesTheChildsTracker(t *testing.T) {
	client, server := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("203.0.113.7:22")
	methods := "curve25519-sha256"
	payload := append([]byte{20}, make([]byte, 16)...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(methods)))
	payload = append(payload, methods...)
	kexinit := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+6))
	kexinit = append(append(append(kexinit, 6), payload...), make([]byte, 6)...)

	segment := func(fromClient bool, seq uint32, data []byte) request {
		return asJSON(t, kindSegment, segmentRequest{Protocol: "ssh", Segment: protoinspect.Segment{
			FromClient: fromClient, Client: client, Server: server, Seq: seq, Payload: data,
		}})
	}
	var in, out bytes.Buffer
	for _, r := range []request{
		segment(false, 9000, append([]byte("SSH-2.0-OpenSSH_9.2\r\n"), kexinit...)),
		asJSON(t, kindResolve, resolveRequest{Protocol: "ssh", Client: client, Server: server, Drop: true}),
		segment(true, 1000, []byte("SSH-2.0-OpenSSH_9.2\r\n")),
	} {
		if err := writeFrame(&in, r.kind, r.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := runServe(t, &in, &out); err != nil {
		t.Fatal(err)
	}
	action := func() protoinspect.Action {
		status, body, err := readFrame(&out, maxResponse)
		var answer segmentResponse
		if err != nil || status != statusOK || json.Unmarshal(body, &answer) != nil {
			t.Fatalf("status %d, err %v, body %s", status, err, body)
		}
		return answer.Action
	}
	if got := action(); got != protoinspect.Judge {
		t.Fatalf("the server's key exchange got action %v, want a verdict to be asked for", got)
	}
	action()
	if got := action(); got != protoinspect.Drop {
		t.Fatalf("after a refusal the client's next segment got action %v, want drop", got)
	}
}
