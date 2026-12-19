// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
package protoinspect

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// conversation feeds a tracker the segments of one connection, keeping the
// sequence numbers of both sides.
type conversation struct {
	t              *testing.T
	tracker        *Tracker
	protocol       string
	client, server uint32
}

func talk(t *testing.T, protocol string) *conversation {
	return &conversation{t: t, tracker: New(), protocol: protocol, client: 1000, server: 9000}
}

func (c *conversation) say(fromClient bool, data []byte) (Action, Finding) {
	seq := &c.server
	if fromClient {
		seq = &c.client
	}
	a, f := c.tracker.Segment(c.protocol, c.segment(fromClient, *seq, data), time.Now())
	*seq += uint32(len(data))
	return a, f
}

func (c *conversation) resolve(fromClient, drop bool) {
	s := c.segment(fromClient, 0, nil)
	c.tracker.Resolve(c.protocol, s.Client, s.Server, fromClient, drop)
}

func (c *conversation) segment(fromClient bool, seq uint32, data []byte) Segment {
	return Segment{
		FromClient: fromClient, Seq: seq, Payload: data,
		Client: netip.MustParseAddrPort("192.0.2.1:40000"),
		Server: netip.MustParseAddrPort("203.0.113.7:2200"),
	}
}

func (c *conversation) client_(text string, want Action) Finding {
	c.t.Helper()
	a, f := c.say(true, []byte(text))
	if a != want {
		c.t.Fatalf("client %q: action %d, want %d", text, a, want)
	}
	return f
}

func (c *conversation) server_(text string, want Action) Finding {
	c.t.Helper()
	a, f := c.say(false, []byte(text))
	if a != want {
		c.t.Fatalf("server %q: action %d, want %d", text, a, want)
	}
	return f
}

func kexinit(methods string) string {
	payload := append([]byte{sshMsgKexInit}, make([]byte, 16)...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(methods)))
	payload = append(payload, methods...)
	const padding = 6
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	out = append(out, padding)
	out = append(out, payload...)
	return string(append(out, make([]byte, padding)...))
}

func TestSSHBothSides(t *testing.T) {
	c := talk(t, SSH)
	f := c.client_("SSH-2.0-OpenSSH_9.9\r\n"+kexinit("mlkem768x25519-sha256,curve25519-sha256,ext-info-c"), Judge)
	if f.ServerKex != nil || f.ClientSoftware != "OpenSSH_9.9" {
		t.Fatalf("after the client: %+v", f)
	}
	f = c.server_("SSH-2.0-OpenSSH_8.4 Debian\r\n"+kexinit("curve25519-sha256"), Judge)
	if !reflect.DeepEqual(f.ServerKex, []string{"curve25519-sha256"}) || f.ServerSoftware != "OpenSSH_8.4 Debian" {
		t.Fatalf("after the server: %+v", f)
	}
	if got := NegotiateKex(f.ClientKex, f.ServerKex); got != "curve25519-sha256" {
		t.Fatalf("negotiated %q", got)
	}
	c.resolve(true, false)
	c.resolve(false, false)
	c.client_("encrypted", Done)
}

func TestSSHServerFirstAndSplit(t *testing.T) {
	c := talk(t, SSH)
	banner := "welcome\r\nSSH-2.0-OpenSSH_9.9\r\n"
	packet := kexinit("sntrup761x25519-sha512@openssh.com,curve25519-sha256")
	c.server_(banner, Pass)
	c.server_(packet[:11], Pass)
	f := c.server_(packet[11:], Judge)
	if len(f.ServerKex) != 2 || f.ClientKex != nil {
		t.Fatalf("%+v", f)
	}
	c.client_("SS", Pass)
	c.client_("H-2.0-Go\r\n", Pass)
	f = c.client_(kexinit("sntrup761x25519-sha512@openssh.com"), Judge)
	if got := NegotiateKex(f.ClientKex, f.ServerKex); !IsPQCKex(got) {
		t.Fatalf("negotiated %q", got)
	}
}

func TestRetransmissionOfAJudgedSegmentIsJudgedAgain(t *testing.T) {
	c := talk(t, SSH)
	banner := "SSH-2.0-Go\r\n"
	c.client_(banner, Pass)
	seq := c.client
	packet := []byte(kexinit("curve25519-sha256"))
	c.client_(string(packet), Judge)
	for i := 0; i < 2; i++ {
		if a, f := c.tracker.Segment(SSH, c.segment(true, seq, packet), time.Now()); a != Judge || f.ClientKex == nil {
			t.Fatalf("retransmission %d: action %d", i, a)
		}
	}
	if a, _ := c.tracker.Segment(SSH, c.segment(true, 1000, []byte(banner)), time.Now()); a != Pass {
		t.Fatalf("a retransmitted banner: action %d, want pass", a)
	}
}

func TestEstablishedSessionsAreLeftAlone(t *testing.T) {
	for _, protocol := range []string{SSH, SMTP, IMAP, Postgres} {
		c := talk(t, protocol)
		if a, _ := c.say(false, []byte{0x8f, 0x01, 0xfe, 0x33, 0x90}); a != Done {
			t.Errorf("%s: action %d, want done", protocol, a)
		}
	}
}

func TestMissingBytes(t *testing.T) {
	c := talk(t, SSH)
	c.client_("SSH-2.0-Go\r\n", Pass)
	c.client += 100
	c.client_(kexinit("curve25519-sha256"), Done)
}

func TestSMTP(t *testing.T) {
	t.Run("upgrade", func(t *testing.T) {
		c := talk(t, SMTP)
		c.server_("220 mail ready\r\n", Pass)
		c.client_("EHLO me\r\n", Pass)
		c.server_("250-mail\r\n250-STARTTLS\r\n250 OK\r\n", Pass)
		c.client_("STARTTLS\r\n", Pass)
		if f := c.server_("220 go ahead\r\n", Judge); !f.Upgraded || !f.Offered {
			t.Fatalf("%+v", f)
		}
		c.client_("\x16\x03\x01rest", TLS)
		c.server_("\x16\x03\x03rest", TLS)
	})
	t.Run("not offered", func(t *testing.T) {
		c := talk(t, SMTP)
		c.server_("220 mail ready\r\n", Pass)
		c.client_("EHLO me\r\n", Pass)
		c.server_("250-mail\r\n250 XXXXXXXX\r\n", Pass)
		if f := c.client_("MAIL FROM:<a@example>\r\n", Judge); !f.Known || f.Offered || f.Upgraded {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("offered and not used", func(t *testing.T) {
		c := talk(t, SMTP)
		c.server_("220 mail ready\r\n", Pass)
		c.client_("EHLO me\r\n", Pass)
		c.server_("250-mail\r\n250 STARTTLS\r\n", Pass)
		if f := c.client_("AUTH PLAIN AGEAYg==", Judge); !f.Offered || f.Requested {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("refused", func(t *testing.T) {
		c := talk(t, SMTP)
		c.server_("220 mail ready\r\n", Pass)
		c.client_("STARTTLS\r\n", Pass)
		c.server_("454 not now\r\n", Pass)
		if f := c.client_("mail from:<a@example>\r\n", Judge); !f.Known || f.Offered || !f.Requested {
			t.Fatalf("%+v", f)
		}
	})
}

func TestIMAP(t *testing.T) {
	t.Run("upgrade", func(t *testing.T) {
		c := talk(t, IMAP)
		c.server_("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n", Pass)
		c.client_("a1 STARTTLS\r\n", Pass)
		if f := c.server_("a1 OK begin\r\n", Judge); !f.Upgraded {
			t.Fatalf("%+v", f)
		}
		c.client_("\x16\x03\x01", TLS)
	})
	t.Run("stripped", func(t *testing.T) {
		c := talk(t, IMAP)
		c.server_("* OK [CAPABILITY IMAP4rev1] ready\r\n", Pass)
		if f := c.client_("a1 LOGIN alice hunter2", Judge); !f.Known || f.Offered || f.Upgraded {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("preauth", func(t *testing.T) {
		c := talk(t, IMAP)
		c.server_("* PREAUTH hello\r\n", Done)
	})
}

func startup() string {
	body := binary.BigEndian.AppendUint32(nil, 196608)
	body = append(body, "user\x00alice\x00\x00"...)
	return string(append(binary.BigEndian.AppendUint32(nil, uint32(4+len(body))), body...))
}

const sslRequest = "\x00\x00\x00\x08\x04\xd2\x16\x2f"
const gssRequest = "\x00\x00\x00\x08\x04\xd2\x16\x30"

func TestPostgres(t *testing.T) {
	t.Run("upgrade", func(t *testing.T) {
		c := talk(t, Postgres)
		c.client_(sslRequest, Pass)
		if f := c.server_("S", Judge); !f.Upgraded {
			t.Fatalf("%+v", f)
		}
		c.client_("\x16\x03\x01", TLS)
	})
	t.Run("direct", func(t *testing.T) {
		c := talk(t, Postgres)
		c.client_("\x16\x03\x01\x02\x00", TLS)
	})
	t.Run("refused", func(t *testing.T) {
		c := talk(t, Postgres)
		c.client_(sslRequest, Pass)
		c.server_("N", Pass)
		if f := c.client_(startup(), Judge); !f.Known || f.Offered || !f.Requested {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("never asked", func(t *testing.T) {
		c := talk(t, Postgres)
		if f := c.client_(startup(), Judge); f.Known || f.Requested {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("gss accepted", func(t *testing.T) {
		c := talk(t, Postgres)
		c.client_(gssRequest, Pass)
		c.server_("G", Done)
	})
	t.Run("gss refused then ssl", func(t *testing.T) {
		c := talk(t, Postgres)
		c.client_(gssRequest, Pass)
		c.server_("N", Pass)
		c.client_(sslRequest, Pass)
		c.server_("S", Judge)
	})
}

func TestIsPQCKex(t *testing.T) {
	for name, want := range map[string]bool{
		"sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true,
		"mlkem768x25519-sha256": true, "curve25519-sha256": false,
		"diffie-hellman-group14-sha256": false, "": false,
	} {
		if IsPQCKex(name) != want {
			t.Errorf("IsPQCKex(%q) = %v", name, !want)
		}
	}
}

func TestSoftwareIsCleaned(t *testing.T) {
	c := talk(t, SSH)
	f := c.client_("SSH-2.0-evil\x1b[2J"+strings.Repeat("a", 300)+"\r\n"+kexinit("curve25519-sha256"), Judge)
	if strings.ContainsRune(f.ClientSoftware, 0x1b) || len(f.ClientSoftware) > 128 {
		t.Fatalf("%q", f.ClientSoftware)
	}
}

func FuzzTracker(f *testing.F) {
	f.Add(uint8(0), []byte("SSH-2.0-Go\r\n"+kexinit("curve25519-sha256")), []byte("SSH-2.0-x\r\n"+kexinit("mlkem768x25519-sha256")), uint16(5))
	f.Add(uint8(1), []byte("EHLO a\r\nSTARTTLS\r\n"), []byte("220 hi\r\n250 STARTTLS\r\n220 go\r\n"), uint16(9))
	f.Add(uint8(2), []byte("a1 STARTTLS\r\n"), []byte("* OK [CAPABILITY STARTTLS]\r\na1 OK\r\n"), uint16(3))
	f.Add(uint8(3), []byte(sslRequest+startup()), []byte("N"), uint16(8))
	f.Fuzz(func(t *testing.T, which uint8, client, server []byte, cut uint16) {
		protocol := []string{SSH, SMTP, IMAP, Postgres}[which%4]
		c := talk(t, protocol)
		feed := func(fromClient bool, data []byte) {
			n := int(cut) % (len(data) + 1)
			c.say(fromClient, data[:n])
			c.say(fromClient, data[n:])
		}
		if which&4 != 0 {
			feed(true, client)
			feed(false, server)
		} else {
			feed(false, server)
			feed(true, client)
		}
		c.say(true, client)
		if a, got := c.tracker.Segment(protocol, c.segment(true, 1000, client), time.Now()); a == Judge && got.Protocol != protocol {
			t.Fatalf("a finding for %q came back as %q", protocol, got.Protocol)
		}
	})
}

// The client has the server's KEXINIT before it sends its own, so it follows
// its own with the next message without waiting for anything. That message
// must not end the inspection of a connection whose verdict is still to come,
// because ending it takes the connection, retransmissions included, out of
// the daemon's sight.
func TestNothingGetsPastAVerdictThatIsStillToCome(t *testing.T) {
	c := talk(t, SSH)
	c.server_("SSH-2.0-OpenSSH_9.2\r\n"+kexinit("curve25519-sha256"), Judge)
	c.resolve(false, false)
	c.client_("SSH-2.0-OpenSSH_9.2\r\n", Pass)
	seq := c.client
	hello := []byte(kexinit("curve25519-sha256"))
	c.client_(string(hello), Judge)
	next := c.client

	early := func() Action {
		a, _ := c.tracker.Segment(SSH, c.segment(true, next, []byte("ecdh init")), time.Now())
		return a
	}
	if a := early(); a != Drop {
		t.Fatalf("a segment sent before the verdict: action %d, want drop", a)
	}
	if a, _ := c.say(false, []byte("more from the server")); a != Pass {
		t.Fatalf("a server segment before the verdict: action %d, want pass", a)
	}

	c.resolve(true, true)
	if a := early(); a != Drop {
		t.Fatalf("a segment after a refusal: action %d, want drop", a)
	}
	if a, _ := c.tracker.Segment(SSH, c.segment(true, seq, hello), time.Now()); a != Drop {
		t.Fatalf("the refused message, sent again: action %d, want drop", a)
	}
	if a, _ := c.say(false, []byte("ecdh reply")); a != Drop {
		t.Fatalf("a server segment after a refusal: action %d, want drop", a)
	}
}

func TestAnAllowedConnectionIsReleasedOnceTheVerdictIsIn(t *testing.T) {
	c := talk(t, SSH)
	c.client_("SSH-2.0-Go\r\n"+kexinit("curve25519-sha256"), Judge)
	c.resolve(true, false)
	c.server_("SSH-2.0-Go\r\n"+kexinit("curve25519-sha256"), Judge)
	c.resolve(false, false)
	c.client_("encrypted", Done)
}

func TestAVerdictThatNeverComesStopsMattering(t *testing.T) {
	c := talk(t, SSH)
	c.client_("SSH-2.0-Go\r\n"+kexinit("curve25519-sha256"), Judge)
	a, _ := c.tracker.Segment(SSH, c.segment(true, c.client, []byte("later")), time.Now().Add(5*time.Second))
	if a == Drop {
		t.Fatal("a connection was still being held back long after its verdict was due")
	}
}
