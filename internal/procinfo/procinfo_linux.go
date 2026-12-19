// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package procinfo

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// lookup finds the process that owns the connection with the given local
// address and port.
func (a *Attributor) lookup(addr netip.Addr, port uint16) (Info, bool) {
	inode, ok := a.inodeFor(addr, port)
	if !ok {
		return Info{}, false
	}
	return a.processForInode(inode)
}

// inodeFor finds the socket inode that owns a local address.
func (a *Attributor) inodeFor(addr netip.Addr, port uint16) (uint64, bool) {
	files := []string{filepath.Join(a.state.root, "net", "tcp")}
	if addr.Is6() {
		files = []string{filepath.Join(a.state.root, "net", "tcp6")}
	}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Scan() // the header line
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 10 {
				continue
			}
			local, err := parseHexAddr(fields[1])
			if err != nil {
				continue
			}
			localPort, err := strconv.ParseUint(local[1], 16, 16)
			if err != nil {
				continue
			}
			if localPort != uint64(port) || local[0] != addr.String() {
				continue
			}
			inode, err := strconv.ParseUint(fields[9], 10, 64)
			f.Close()
			if err != nil {
				return 0, false
			}
			return inode, true
		}
		f.Close()
	}
	return 0, false
}

func (a *Attributor) lookupUDP(addr netip.Addr, port uint16) (Info, bool) {
	inode, ok := a.udpInodeFor(addr.Unmap(), port)
	if !ok {
		return Info{}, false
	}
	return a.processForInode(inode)
}

// udpInodeFor finds the inode of the UDP socket that owns a local port. A
// socket bound to the address itself wins over one bound to the unspecified
// address. Both tables are read, because an IPv6 socket carries IPv4 traffic.
func (a *Attributor) udpInodeFor(addr netip.Addr, port uint16) (uint64, bool) {
	var unbound uint64
	for _, name := range []string{"udp", "udp6"} {
		data, err := os.ReadFile(filepath.Join(a.state.root, "net", name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			local, err := parseHexAddr(fields[1])
			if err != nil {
				continue
			}
			localPort, err := strconv.ParseUint(local[1], 16, 16)
			if err != nil || localPort != uint64(port) {
				continue
			}
			inode, err := strconv.ParseUint(fields[9], 10, 64)
			if err != nil || inode == 0 {
				continue
			}
			bound, err := netip.ParseAddr(local[0])
			if err != nil {
				continue
			}
			switch {
			case bound.Unmap() == addr:
				return inode, true
			case bound.Unmap().IsUnspecified() && unbound == 0:
				unbound = inode
			}
		}
	}
	return unbound, unbound != 0
}

// parseHexAddr turns the hexadecimal address in procfs into a printable one.
func parseHexAddr(field string) ([2]string, error) {
	parts := strings.Split(field, ":")
	if len(parts) != 2 {
		return [2]string{}, fmt.Errorf("malformed address %q", field)
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return [2]string{}, err
	}
	var addr netip.Addr
	switch len(raw) {
	case 4:
		addr = netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
	case 16:
		var b [16]byte
		for i := 0; i < 4; i++ {
			b[i] = raw[15-i]
			b[i+4] = raw[11-i]
			b[i+8] = raw[7-i]
			b[i+12] = raw[3-i]
		}
		addr = netip.AddrFrom16(b)
	default:
		return [2]string{}, fmt.Errorf("unexpected address length %d", len(raw))
	}
	return [2]string{addr.String(), parts[1]}, nil
}

// processForInode finds the process that holds a socket inode open.
func (a *Attributor) processForInode(inode uint64) (Info, bool) {
	want := fmt.Sprintf("socket:[%d]", inode)
	entries, err := os.ReadDir(a.state.root)
	if err != nil {
		return Info{}, false
	}
	refused := false
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join(a.state.root, entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				refused = true
			}
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || link != want {
				continue
			}
			return a.describe(pid), true
		}
	}
	if refused {
		a.denied.Add(1)
	}
	return Info{}, false
}

// describe reads the executable and the service or container of a process.
func (a *Attributor) describe(pid int) Info {
	info := Info{PID: int32(pid)}
	if exe, err := os.Readlink(filepath.Join(a.state.root, strconv.Itoa(pid), "exe")); err == nil {
		info.Process = exe
	}
	if cmd, err := os.ReadFile(filepath.Join(a.state.root, strconv.Itoa(pid), "cmdline")); err == nil {
		info.Command = strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(cmd), "\x00"), "\x00", " "))
	}
	info.Unit = a.unitFor(pid)
	return info
}

// unitFor reads the systemd unit or the container a process belongs to.
func (a *Attributor) unitFor(pid int) string {
	data, err := os.ReadFile(filepath.Join(a.state.root, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		path := parts[2]
		if strings.HasSuffix(path, ".service") {
			return path[strings.LastIndex(path, "/")+1:]
		}
		if strings.Contains(path, "/docker/") || strings.Contains(path, "/kubepods") {
			segments := strings.Split(strings.Trim(path, "/"), "/")
			for i := len(segments) - 1; i >= 0; i-- {
				if len(segments[i]) >= 12 {
					return segments[i]
				}
			}
		}
		if path != "" && path != "/" {
			return path
		}
	}
	return ""
}

// SetRoot points the attributor at another procfs, which is what the tests
// use.
func (a *Attributor) SetRoot(root string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state.root = root
	a.cache = map[string]cached{}
}

// BigEndian is a helper for the tests that build fake procfs files.
func BigEndian(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
