// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"bytes"
	"encoding/hex"
	"testing"
)

var sampleCID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheSamplePacketsFromTheRFCs(t *testing.T) {
	for _, c := range []struct {
		name       string
		packet     string
		fromClient bool
		handshake  byte
	}{
		{"RFC 9001 client", v1Client, true, 1},
		{"RFC 9001 server", v1Server, false, 2},
		{"RFC 9369 client", v2Client, true, 1},
		{"RFC 9369 server", v2Server, false, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			found := initials(unhex(t, c.packet))
			if len(found) != 1 {
				t.Fatalf("found %d Initial packets, want 1", len(found))
			}
			frames, err := open(found[0], sampleCID, c.fromClient)
			if err != nil {
				t.Fatal(err)
			}
			chunks := cryptoChunks(frames)
			if len(chunks) != 1 || chunks[0].Offset != 0 || chunks[0].Data[0] != c.handshake {
				t.Fatalf("the handshake message was not found: %+v", chunks)
			}
		})
	}
}

func TestTheFramesAreExactlyThePublishedOnes(t *testing.T) {
	frames, err := open(initials(unhex(t, v1Server))[0], sampleCID, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frames, unhex(t, v1ServerFrames)) {
		t.Fatalf("got %x", frames)
	}
	frames, err = open(initials(unhex(t, v1Client))[0], sampleCID, true)
	if err != nil {
		t.Fatal(err)
	}
	want := unhex(t, v1ClientCrypto)
	if len(frames) != 1162 || !bytes.Equal(frames[:len(want)], want) {
		t.Fatalf("got %d bytes: %x", len(frames), frames[:40])
	}
}

func TestTheWrongKeysReadNothing(t *testing.T) {
	p := initials(unhex(t, v1Client))[0]
	if _, err := open(p, []byte{1, 2, 3, 4}, true); err == nil {
		t.Error("a packet was read with the wrong connection ID")
	}
	if _, err := open(p, sampleCID, false); err == nil {
		t.Error("a client packet was read with the server's keys")
	}
}

func TestWhatIsNotAnInitial(t *testing.T) {
	good := unhex(t, v1Client)
	unknown := append([]byte(nil), good...)
	unknown[4] = 0x99
	handshake := append([]byte(nil), good...)
	handshake[0] = 0xe0
	for name, b := range map[string][]byte{
		"nothing":            nil,
		"a short header":     {0x40, 1, 2, 3, 4, 5, 6, 7, 8},
		"an unknown version": unknown,
		"a truncated packet": good[:100],
		"a retry":            {0xf0, 0, 0, 0, 1, 0, 0, 1, 2, 3},
	} {
		if got := initials(b); len(got) != 0 {
			t.Errorf("%s was taken for an Initial", name)
		}
	}
}

func TestAnInitialBehindAnotherPacketIsFound(t *testing.T) {
	handshake := []byte{0xe0, 0, 0, 0, 1, 0, 0, 3, 9, 9, 9}
	if got := initials(append(handshake, unhex(t, v1Server)...)); len(got) != 1 {
		t.Fatalf("found %d Initial packets, want 1", len(got))
	}
}

func FuzzInitials(f *testing.F) {
	for _, s := range []string{v1Client, v1Server, v2Client, v2Server} {
		f.Add(unhex(f, s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, p := range initials(b) {
			if frames, err := open(p, p.dcid, true); err == nil {
				cryptoChunks(frames)
			}
		}
		cryptoChunks(b)
	})
}
