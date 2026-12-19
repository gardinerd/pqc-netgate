// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

var (
	flowA = Flow{Client: netip.MustParseAddrPort("192.0.2.10:51000"), Server: netip.MustParseAddrPort("198.51.100.7:443")}
	t0    = time.Unix(1000, 0)
)

// seal builds a protected version 1 Initial packet that carries one piece of
// a handshake stream.
func seal(t *testing.T, dcid []byte, fromClient bool, pn uint32, offset int, data []byte) []byte {
	t.Helper()
	must := func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	params := versions[version1]
	side := "server in"
	if fromClient {
		side = "client in"
	}
	secret := must(expandLabel(must(hkdf.Extract(sha256.New, dcid, params.salt)), side, 32))
	key := must(expandLabel(secret, "quic key", 16))
	iv := must(expandLabel(secret, "quic iv", 12))
	hp := must(expandLabel(secret, "quic hp", 16))

	frames := []byte{0x06}
	frames = binary.BigEndian.AppendUint16(frames, 0x4000|uint16(offset))
	frames = binary.BigEndian.AppendUint16(frames, 0x4000|uint16(len(data)))
	frames = append(frames, data...)
	frames = append(frames, make([]byte, 24)...)

	header := []byte{0xc3, 0, 0, 0, 1, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, 0, 0)
	header = binary.BigEndian.AppendUint16(header, 0x4000|uint16(4+len(frames)+16))
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint32(header, pn)

	nonce := append([]byte(nil), iv...)
	for i := 0; i < 4; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	out := aead.Seal(append([]byte(nil), header...), nonce, frames, header)
	hpBlock, _ := aes.NewCipher(hp)
	var mask [16]byte
	hpBlock.Encrypt(mask[:], out[pnOffset+4:pnOffset+20])
	out[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		out[pnOffset+i] ^= mask[1+i]
	}
	return out
}

func message(kind byte, size int) []byte {
	m := make([]byte, 4+size)
	m[0], m[1], m[2], m[3] = kind, byte(size>>16), byte(size>>8), byte(size)
	for i := 4; i < len(m); i++ {
		m[i] = byte(i)
	}
	return m
}

// judged gives the tracker a whole client hello in one datagram.
func judged(t *testing.T, tr *Tracker) Ref {
	t.Helper()
	r := tr.Add(flowA, true, seal(t, sampleCID, true, 0, 0, message(1, 300)), "hello", t0)
	if r.Action != Judge {
		t.Fatalf("action = %v, want Judge", r.Action)
	}
	return r.Ref
}

func TestAHelloInOneDatagram(t *testing.T) {
	tr := NewTracker()
	hello := message(1, 300)
	r := tr.Add(flowA, true, seal(t, sampleCID, true, 0, 0, hello), "a", t0)
	if r.Action != Judge {
		t.Fatalf("action = %v, want Judge", r.Action)
	}
	want := append([]byte{0x16, 3, 3, 0x01, 0x30}, hello...)
	if !bytes.Equal(r.Record, want) {
		t.Fatalf("the record is wrong: %x", r.Record[:12])
	}
	if held := tr.Decide(r.Ref, false, t0); !reflect.DeepEqual(held, []any{"a"}) {
		t.Fatalf("held = %v", held)
	}
}

func TestAHelloSplitAcrossDatagramsInEitherOrder(t *testing.T) {
	hello := message(1, 1800)
	first := seal(t, sampleCID, true, 0, 0, hello[:1100])
	second := seal(t, sampleCID, true, 1, 1100, hello[1100:])
	for name, order := range map[string][2][]byte{"in order": {first, second}, "reversed": {second, first}} {
		t.Run(name, func(t *testing.T) {
			tr := NewTracker()
			if r := tr.Add(flowA, true, order[0], 1, t0); r.Action != Hold {
				t.Fatalf("first datagram: action = %v, want Hold", r.Action)
			}
			r := tr.Add(flowA, true, order[1], 2, t0)
			if r.Action != Judge || !bytes.Equal(r.Record[5:], hello) || len(r.Release) != 0 {
				t.Fatalf("second datagram: %v, %d bytes, release %v", r.Action, len(r.Record), r.Release)
			}
			if held := tr.Decide(r.Ref, false, t0); !reflect.DeepEqual(held, []any{1, 2}) {
				t.Fatalf("held = %v", held)
			}
		})
	}
}

func TestOverlappingPieces(t *testing.T) {
	var s stream
	m := message(1, 100)
	if got, _ := s.add([]Chunk{{40, m[40:]}}); got != nil {
		t.Fatal("complete too early")
	}
	got, _ := s.add([]Chunk{{0, m[:60]}})
	if !bytes.Equal(got, m) {
		t.Fatalf("got %x", got)
	}
}

func TestARefusedClientHello(t *testing.T) {
	tr := NewTracker()
	ref := judged(t, tr)
	tr.Decide(ref, true, t0)
	again := seal(t, sampleCID, true, 1, 0, message(1, 300))
	if r := tr.Add(flowA, true, again, "again", t0); r.Action != Drop {
		t.Fatalf("a retransmitted hello: action = %v, want Drop", r.Action)
	}
	if r := tr.Add(flowA, false, seal(t, sampleCID, false, 0, 0, message(2, 90)), "answer", t0); r.Action != Drop {
		t.Fatalf("an answer to a refused hello: action = %v, want Drop", r.Action)
	}
}

func TestDatagramsSentWhileTheVerdictIsAwaitedAreHeld(t *testing.T) {
	tr := NewTracker()
	ref := judged(t, tr)
	if r := tr.Add(flowA, true, []byte{0xd0, 0, 0, 0, 1, 0, 0, 1, 9}, "0-rtt", t0); r.Action != Hold {
		t.Fatalf("action = %v, want Hold", r.Action)
	}
	if held := tr.Decide(ref, false, t0); !reflect.DeepEqual(held, []any{"hello", "0-rtt"}) {
		t.Fatalf("held = %v", held)
	}
}

func TestTheServerHelloIsJudged(t *testing.T) {
	for _, drop := range []bool{false, true} {
		tr := NewTracker()
		tr.Decide(judged(t, tr), false, t0)
		hello := message(2, 1200)
		if r := tr.Add(flowA, false, seal(t, sampleCID, false, 0, 0, hello[:700]), "s1", t0); r.Action != Hold {
			t.Fatalf("action = %v, want Hold", r.Action)
		}
		r := tr.Add(flowA, false, seal(t, sampleCID, false, 1, 700, hello[700:]), "s2", t0)
		if r.Action != Judge || !bytes.Equal(r.Record[5:], hello) {
			t.Fatalf("action = %v, want Judge", r.Action)
		}
		if held := tr.Decide(r.Ref, drop, t0); !reflect.DeepEqual(held, []any{"s1", "s2"}) {
			t.Fatalf("held = %v", held)
		}
		want := Pass
		if drop {
			want = Drop
		}
		if r := tr.Add(flowA, false, seal(t, sampleCID, false, 2, 0, hello[:700]), "later", t0); r.Action != want {
			t.Fatalf("drop=%v: a later datagram got %v, want %v", drop, r.Action, want)
		}
	}
}

func TestAServerDatagramWithoutAHelloPasses(t *testing.T) {
	tr := NewTracker()
	tr.Decide(judged(t, tr), false, t0)
	if r := tr.Add(flowA, false, []byte{0xe0, 0, 0, 0, 1, 0, 0, 1, 9}, "x", t0); r.Action != Pass {
		t.Fatalf("action = %v, want Pass", r.Action)
	}
}

func TestWhatCannotBeReadPasses(t *testing.T) {
	tr := NewTracker()
	for name, b := range map[string][]byte{
		"noise":                {0xc0, 1, 2, 3},
		"a short header":       {0x41, 2, 3},
		"not a client hello":   seal(t, sampleCID, true, 0, 0, message(9, 50)),
		"a hello far too long": seal(t, sampleCID, true, 0, 0, []byte{1, 0xff, 0xff, 0xff, 0}),
	} {
		if r := tr.Add(flowA, true, b, name, t0); r.Action != Pass {
			t.Errorf("%s: action = %v, want Pass", name, r.Action)
		}
	}
}

func TestANewConnectionFromTheSamePort(t *testing.T) {
	tr := NewTracker()
	old := judged(t, tr)
	tr.Decide(old, true, t0)
	other := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	r := tr.Add(flowA, true, seal(t, other, true, 0, 0, message(1, 300)), "new", t0)
	if r.Action != Judge || r.Ref == old {
		t.Fatalf("a new connection was not judged on its own: %v", r.Action)
	}
	if tr.Decide(old, true, t0) != nil {
		t.Fatal("a verdict for the old connection was applied to the new one")
	}
}

func TestAHelloThatNeverCompletesIsReleased(t *testing.T) {
	tr := NewTracker()
	tr.Add(flowA, true, seal(t, sampleCID, true, 0, 0, message(1, 1800)[:900]), "half", t0)
	if got := tr.Expire(t0.Add(holdFor / 2)); len(got) != 0 {
		t.Fatalf("released early: %v", got)
	}
	if got := tr.Expire(t0.Add(holdFor)); !reflect.DeepEqual(got, []any{"half"}) {
		t.Fatalf("released %v", got)
	}
}

func TestAVerdictThatNeverComesReleasesTheHello(t *testing.T) {
	tr := NewTracker()
	ref := judged(t, tr)
	if got := tr.Expire(t0.Add(holdFor)); !reflect.DeepEqual(got, []any{"hello"}) {
		t.Fatalf("released %v", got)
	}
	if got := tr.Decide(ref, true, t0.Add(holdFor)); got != nil {
		t.Fatalf("a late verdict returned %v", got)
	}
}

func TestConnectionsAreForgotten(t *testing.T) {
	tr := NewTracker()
	tr.Decide(judged(t, tr), true, t0)
	tr.Expire(t0.Add(rememberFor))
	if len(tr.flows) != 0 {
		t.Fatalf("%d connections are still remembered", len(tr.flows))
	}
}

func TestDrainAndOverdue(t *testing.T) {
	tr := NewTracker()
	judged(t, tr)
	if tr.Overdue(t0) || !tr.Overdue(t0.Add(3*holdFor)) {
		t.Fatal("Overdue is wrong")
	}
	if got := tr.Drain(); !reflect.DeepEqual(got, []any{"hello"}) {
		t.Fatalf("drained %v", got)
	}
}

func TestOneConnectionCannotHoldWithoutLimit(t *testing.T) {
	tr := NewTracker()
	judged(t, tr)
	var r Result
	for n := 0; n < maxHeld; n++ {
		r = tr.Add(flowA, true, []byte{0xd0, 0, 0, 0, 1, 0, 0, 1, 9}, n, t0)
	}
	if r.Action != Pass || len(r.Release) != maxHeld {
		t.Fatalf("action = %v with %d released, want everything let go", r.Action, len(r.Release))
	}
}
