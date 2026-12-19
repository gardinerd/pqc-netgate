// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package procinfo

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// procHex4 renders an IPv4 address the way procfs does: the four address
// bytes in reverse order, so that 127.0.0.1 appears as 0100007F.
func procHex4(ip netip.Addr) string {
	b := ip.As4()
	return fmt.Sprintf("%02X%02X%02X%02X", b[3], b[2], b[1], b[0])
}

// procHex6 renders an IPv6 address the way procfs does: four groups of four
// bytes, each group in reverse order.
func procHex6(ip netip.Addr) string {
	b := ip.As16()
	out := make([]byte, 0, 16)
	for group := 3; group >= 0; group-- {
		for i := 3; i >= 0; i-- {
			out = append(out, b[group*4+i])
		}
	}
	return hex.EncodeToString(out)
}

// tcpRow builds a row of /proc/net/tcp with the given local address and
// socket inode.
func tcpRow(local, inode string) string {
	return fmt.Sprintf("   0: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %s",
		local, inode)
}

// newRoot creates an empty fake procfs root.
func newRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

// writeSocketTable writes a fake /proc/net/tcp (or tcp6) file: a header line
// followed by the given rows.
func writeSocketTable(t *testing.T, root, name string, rows ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for _, row := range rows {
		b.WriteString(row + "\n")
	}
	path := filepath.Join(root, "net", name)
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// process describes the fake process to create under a procfs root.
type process struct {
	pid     int
	exe     string
	cmdline string
	cgroup  string
	sockets map[string]uint64
}

// addProcess creates a fake /proc/<pid> directory: an fd directory with
// socket symlinks, an exe symlink, a cmdline file and a cgroup file.
func addProcess(t *testing.T, root string, p process) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(p.pid))
	if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, inode := range p.sockets {
		target := fmt.Sprintf("socket:[%d]", inode)
		if err := os.Symlink(target, filepath.Join(dir, "fd", name)); err != nil {
			t.Fatal(err)
		}
	}
	// A descriptor that is not a socket must be ignored.
	if err := os.WriteFile(filepath.Join(dir, "fd", "0"), []byte("regular file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p.exe != "" {
		if err := os.Symlink(p.exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	if p.cmdline != "" {
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(p.cmdline), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if p.cgroup != "" {
		if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(p.cgroup), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// attributor returns an attributor rooted at a fake procfs.
func attributor(t *testing.T, root string) *Attributor {
	t.Helper()
	a := New()
	a.SetRoot(root)
	return a
}

func TestParseHexAddr(t *testing.T) {
	tests := []struct {
		name    string
		field   string
		addr    string
		port    string
		wantErr bool
	}{
		{name: "ipv4", field: "0100007F:1F90", addr: "127.0.0.1", port: "1F90"},
		{name: "ipv4 any", field: "00000000:0016", addr: "0.0.0.0", port: "0016"},
		{name: "ipv6", field: "01000000000000000000000000000000:01BB", addr: "::1", port: "01BB"},
		{name: "malformed no colon", field: "0100007F1F90", wantErr: true},
		{name: "malformed too many parts", field: "0100007F:1F90:00", wantErr: true},
		{name: "bad hex digits", field: "010000ZZ:1F90", wantErr: true},
		{name: "unexpected length", field: "0100:1F90", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseHexAddr(tc.field)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseHexAddr(%q) = %v, want an error", tc.field, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseHexAddr(%q): %v", tc.field, err)
			}
			if got[0] != tc.addr || got[1] != tc.port {
				t.Errorf("parseHexAddr(%q) = %q/%q, want %q/%q", tc.field, got[0], got[1], tc.addr, tc.port)
			}
		})
	}
}

func TestLookupAttributesConnectionToProcess(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"),
		tcpRow(procHex4(netip.MustParseAddr("10.0.0.5"))+":0050", "99999"),
	)
	addProcess(t, root, process{
		pid:     4242,
		exe:     "/usr/bin/netgate",
		cmdline: "netgate\x00--listen\x00:8080\x00",
		cgroup:  "0::/system.slice/netgate.service\n",
		sockets: map[string]uint64{"3": 12345},
	})

	a := attributor(t, root)
	info, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080)
	if !ok {
		t.Fatal("Lookup found no process for the listening socket")
	}
	if info.PID != 4242 {
		t.Errorf("PID = %d, want 4242", info.PID)
	}
	if info.Process != "/usr/bin/netgate" {
		t.Errorf("Process = %q, want /usr/bin/netgate", info.Process)
	}
	if info.Unit != "netgate.service" {
		t.Errorf("Unit = %q, want netgate.service", info.Unit)
	}
	if info.Command != "netgate --listen :8080" {
		t.Errorf("Command = %q, want %q", info.Command, "netgate --listen :8080")
	}
}

func TestLookupIgnoresOtherAddresses(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("10.0.0.5"))+":0050", "12345"),
	)
	addProcess(t, root, process{pid: 7, sockets: map[string]uint64{"3": 12345}})

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("10.0.0.5"), 8080); ok {
		t.Error("Lookup matched a different port than the one requested")
	}
	if _, ok := a.Lookup(netip.MustParseAddr("10.0.0.6"), 80); ok {
		t.Error("Lookup matched a different address than the one requested")
	}
}

func TestLookupIPv6(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp6",
		tcpRow(procHex6(netip.MustParseAddr("::1"))+":01BB", "4242"),
	)
	addProcess(t, root, process{pid: 11, exe: "/usr/bin/netgate", sockets: map[string]uint64{"3": 4242}})

	a := attributor(t, root)
	info, ok := a.Lookup(netip.MustParseAddr("::1"), 443)
	if !ok {
		t.Fatal("Lookup found no process for the IPv6 socket")
	}
	if info.PID != 11 {
		t.Errorf("PID = %d, want 11", info.PID)
	}
}

func TestLookupSkipsMalformedRows(t *testing.T) {
	root := newRoot(t)
	good := procHex4(netip.MustParseAddr("127.0.0.1")) + ":1F90"
	writeSocketTable(t, root, "tcp",
		// Fewer than ten fields.
		"   0: "+good+" 00000000:0000 0A",
		// The address is not hexadecimal.
		tcpRow("010000ZZ:1F90", "12345"),
		// The address has no port separator.
		tcpRow("0100007F1F90", "12345"),
		// The port is not a number.
		tcpRow("0100007F:ZZZZ", "12345"),
		// The inode is not a number.
		tcpRow(good, "not-a-number"),
	)
	addProcess(t, root, process{pid: 9, sockets: map[string]uint64{"3": 12345}})

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080); ok {
		t.Error("Lookup succeeded although every row was unusable")
	}
}

func TestLookupWithoutSocketTable(t *testing.T) {
	root := newRoot(t)
	addProcess(t, root, process{pid: 3, sockets: map[string]uint64{"3": 12345}})

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080); ok {
		t.Error("Lookup succeeded without a socket table")
	}
}

func TestLookupWithoutProcessDirectory(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"),
	)

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080); ok {
		t.Error("Lookup succeeded although no process holds the socket")
	}
}

func TestLookupWhenTheProcessListCannotBeRead(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"),
	)
	addProcess(t, root, process{pid: 13, sockets: map[string]uint64{"3": 12345}})

	// The socket table stays readable, but the list of processes does not.
	if err := os.Chmod(filepath.Join(root, "net"), 0o111); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(root, 0o700)
		_ = os.Chmod(filepath.Join(root, "net"), 0o700)
	})

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080); ok {
		t.Error("Lookup succeeded although the process list could not be read")
	}
}

func TestLookupIgnoresNonNumericDirectories(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"),
	)
	// A directory that is not a process id must be skipped.
	if err := os.MkdirAll(filepath.Join(root, "self", "fd"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A directory without a descriptor list must be skipped too.
	if err := os.MkdirAll(filepath.Join(root, "15"), 0o700); err != nil {
		t.Fatal(err)
	}
	addProcess(t, root, process{pid: 5, sockets: map[string]uint64{"3": 12345}})

	a := attributor(t, root)
	info, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080)
	if !ok {
		t.Fatal("Lookup found no process")
	}
	if info.PID != 5 {
		t.Errorf("PID = %d, want 5", info.PID)
	}
}

func TestLookupCachesResult(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"),
	)
	addProcess(t, root, process{pid: 21, exe: "/usr/bin/netgate", sockets: map[string]uint64{"3": 12345}})

	a := attributor(t, root)
	first, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080)
	if !ok {
		t.Fatal("the first Lookup found no process")
	}

	// Remove the procfs content: a second lookup for the same address can
	// only be answered from the cache.
	if err := os.RemoveAll(filepath.Join(root, "net")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "21")); err != nil {
		t.Fatal(err)
	}

	second, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080)
	if !ok {
		t.Fatal("the second Lookup found no process")
	}
	if second != first {
		t.Errorf("the cached answer %+v differs from the first answer %+v", second, first)
	}
}

func TestLookupCachesMisses(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"),
	)

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("192.0.2.1"), 8080); ok {
		t.Error("Lookup succeeded for an address that is not in the socket table")
	}

	// The miss is remembered, so the answer stays empty even when the
	// socket table disappears.
	if err := os.RemoveAll(filepath.Join(root, "net")); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	entry, ok := a.cache["192.0.2.1:8080"]
	a.mu.Unlock()
	if !ok {
		t.Fatal("the miss was not cached")
	}
	if entry.info != (Info{}) {
		t.Errorf("the cached miss is %+v, want an empty attribution", entry.info)
	}
	if entry.found {
		t.Error("the cached miss must be remembered as a miss")
	}
	info, ok := a.Lookup(netip.MustParseAddr("192.0.2.1"), 8080)
	if info != (Info{}) {
		t.Errorf("the cached answer is %+v, want an empty attribution", info)
	}
	if ok {
		t.Error("a cached miss must still be reported as not found")
	}
}

func TestSetRootClearsTheCache(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"),
	)
	addProcess(t, root, process{pid: 8, sockets: map[string]uint64{"3": 12345}})

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080); !ok {
		t.Fatal("Lookup found no process")
	}

	other := newRoot(t)
	writeSocketTable(t, other, "tcp",
		tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "54321"),
	)
	addProcess(t, other, process{pid: 99, sockets: map[string]uint64{"3": 54321}})

	a.SetRoot(other)
	info, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080)
	if !ok {
		t.Fatal("Lookup found no process after the root changed")
	}
	if info.PID != 99 {
		t.Errorf("PID = %d, want 99: the cache was not cleared", info.PID)
	}
}

func TestCacheIsBounded(t *testing.T) {
	root := newRoot(t)
	writeSocketTable(t, root, "tcp")
	a := attributor(t, root)

	for port := 1; port <= 8300; port++ {
		a.Lookup(netip.MustParseAddr("127.0.0.1"), uint16(port))
	}

	a.mu.Lock()
	size := len(a.cache)
	a.mu.Unlock()
	if size > 8192 {
		t.Errorf("the cache holds %d entries, want at most 8192", size)
	}
}

func TestUnitFor(t *testing.T) {
	tests := []struct {
		name   string
		cgroup string
		want   string
	}{
		{
			name:   "systemd unit",
			cgroup: "0::/system.slice/netgate.service\n",
			want:   "netgate.service",
		},
		{
			name:   "unit in a nested path",
			cgroup: "0::/system.slice/docker.service\n",
			want:   "docker.service",
		},
		{
			name:   "docker container",
			cgroup: "0::/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
			want:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			name:   "kubepods container",
			cgroup: "0::/kubepods/pod0123456789abcdef\n",
			want:   "pod0123456789abcdef",
		},
		{
			name:   "container path without a long enough segment",
			cgroup: "0::/docker/short\n",
			want:   "/docker/short",
		},
		{
			name:   "plain path",
			cgroup: "0::/user.slice/user-1000.slice/session-3.scope\n",
			want:   "/user.slice/user-1000.slice/session-3.scope",
		},
		{
			name:   "a line with too few parts is skipped",
			cgroup: "0::/system.slice/netgate.service\nnot-a-cgroup-line\n",
			want:   "netgate.service",
		},
		{
			name:   "only an empty path",
			cgroup: "0::\n",
			want:   "",
		},
		{
			name:   "only the root path",
			cgroup: "0::/\n",
			want:   "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := newRoot(t)
			addProcess(t, root, process{pid: 4, cgroup: tc.cgroup})

			a := attributor(t, root)
			if got := a.unitFor(4); got != tc.want {
				t.Errorf("unitFor() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUnitForWithoutCgroupFile(t *testing.T) {
	root := newRoot(t)
	addProcess(t, root, process{pid: 6})

	a := attributor(t, root)
	if got := a.unitFor(6); got != "" {
		t.Errorf("unitFor() = %q, want an empty string", got)
	}
}

func TestDescribeWithoutExeAndCmdline(t *testing.T) {
	root := newRoot(t)
	addProcess(t, root, process{pid: 12})

	a := attributor(t, root)
	info := a.describe(12)
	if info.PID != 12 {
		t.Errorf("PID = %d, want 12", info.PID)
	}
	if info.Process != "" || info.Command != "" || info.Unit != "" {
		t.Errorf("describe() = %+v, want only the process id", info)
	}
}

func TestBigEndian(t *testing.T) {
	if got := BigEndian([]byte{0x01, 0xF9}); got != 505 {
		t.Errorf("BigEndian() = %d, want 505", got)
	}
}

// TestLookupCountsARefusalToShowAnotherUsersProcess checks that a lookup that
// fails because the operating system refused to list a process's descriptors
// is counted, and that one that fails for any other reason is not.
func TestLookupCountsARefusalToShowAnotherUsersProcess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every directory, so nothing is refused")
	}
	root := newRoot(t)
	writeSocketTable(t, root, "tcp", tcpRow(procHex4(netip.MustParseAddr("127.0.0.1"))+":1F90", "12345"))
	addProcess(t, root, process{pid: 700, exe: "/opt/splunkforwarder/bin/splunkd", sockets: map[string]uint64{"3": 12345}})
	fdDir := filepath.Join(root, "700", "fd")
	if err := os.Chmod(fdDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fdDir, 0o700) })

	a := attributor(t, root)
	if _, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), 8080); ok {
		t.Fatal("the process was found although its descriptors were unreadable")
	}
	if got := a.Denied(); got != 1 {
		t.Errorf("Denied = %d, want 1", got)
	}

	// An address nobody holds is not a refusal.
	b := attributor(t, newRoot(t))
	b.Lookup(netip.MustParseAddr("127.0.0.1"), 9999)
	if got := b.Denied(); got != 0 {
		t.Errorf("Denied = %d for an unknown address, want 0", got)
	}
}
