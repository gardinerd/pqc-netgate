// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package procinfo

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ipv4Row builds one row of the IPv4 connection table.
func ipv4Row(state uint32, addr netip.Addr, port uint16, pid uint32) []byte {
	row := make([]byte, tcp4RowSize)
	binary.LittleEndian.PutUint32(row[0:4], state)
	b := addr.As4()
	copy(row[4:8], b[:])
	binary.BigEndian.PutUint16(row[8:10], port)
	binary.LittleEndian.PutUint32(row[20:24], pid)
	return row
}

// ipv6Row builds one row of the IPv6 connection table.
func ipv6Row(state uint32, addr netip.Addr, port uint16, pid uint32) []byte {
	row := make([]byte, tcp6RowSize)
	b := addr.As16()
	copy(row[0:16], b[:])
	binary.BigEndian.PutUint16(row[20:22], port)
	binary.LittleEndian.PutUint32(row[48:52], state)
	binary.LittleEndian.PutUint32(row[52:56], pid)
	return row
}

// table joins rows into the shape the operating system returns: the number
// of rows, and then the rows themselves.
func table(rows ...[]byte) []byte {
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(len(rows)))
	for _, row := range rows {
		out = append(out, row...)
	}
	return out
}

// TestParseTCPTableIPv4 checks that the addresses and ports of the IPv4
// connection table are read the way they are written.
func TestParseTCPTableIPv4(t *testing.T) {
	addr := netip.MustParseAddr("127.0.0.1")
	rows := parseTCPTable(table(
		ipv4Row(mibTCPStateEstablished, addr, 8080, 4242),
		ipv4Row(mibTCPStateEstablished, netip.MustParseAddr("10.0.0.5"), 443, 7),
	), false)
	if len(rows) != 2 {
		t.Fatalf("the table holds %d rows, want 2", len(rows))
	}
	if rows[0].localAddr != addr {
		t.Errorf("the local address is %s, want %s", rows[0].localAddr, addr)
	}
	if rows[0].localPort != 8080 {
		t.Errorf("the local port is %d, want 8080", rows[0].localPort)
	}
	if rows[0].owningPID != 4242 {
		t.Errorf("the owning process is %d, want 4242", rows[0].owningPID)
	}
	if rows[0].state != mibTCPStateEstablished {
		t.Errorf("the state is %d, want %d", rows[0].state, mibTCPStateEstablished)
	}
	if rows[1].localPort != 443 || rows[1].owningPID != 7 {
		t.Errorf("the second row is %+v, want port 443 owned by 7", rows[1])
	}
}

// TestParseTCPTableIPv6 checks that the addresses and ports of the IPv6
// connection table are read the way they are written.
func TestParseTCPTableIPv6(t *testing.T) {
	addr := netip.MustParseAddr("::1")
	rows := parseTCPTable(table(
		ipv6Row(mibTCPStateEstablished, addr, 443, 11),
	), true)
	if len(rows) != 1 {
		t.Fatalf("the table holds %d rows, want 1", len(rows))
	}
	if rows[0].localAddr != addr {
		t.Errorf("the local address is %s, want %s", rows[0].localAddr, addr)
	}
	if rows[0].localPort != 443 {
		t.Errorf("the local port is %d, want 443", rows[0].localPort)
	}
	if rows[0].owningPID != 11 {
		t.Errorf("the owning process is %d, want 11", rows[0].owningPID)
	}
	if rows[0].state != mibTCPStateEstablished {
		t.Errorf("the state is %d, want %d", rows[0].state, mibTCPStateEstablished)
	}
}

// TestFindOwnerPrefersTheExactAddress checks that a connection bound to the
// address that was asked for wins over one bound to every address.
func TestFindOwnerPrefersTheExactAddress(t *testing.T) {
	rows := parseTCPTable(table(
		ipv4Row(mibTCPStateEstablished, netip.MustParseAddr("0.0.0.0"), 8080, 1),
		ipv4Row(mibTCPStateEstablished, netip.MustParseAddr("127.0.0.1"), 8080, 2),
	), false)
	pid, ok := findOwner(rows, netip.MustParseAddr("127.0.0.1"), 8080)
	if !ok {
		t.Fatal("no owner was found")
	}
	if pid != 2 {
		t.Errorf("the owner is %d, want 2", pid)
	}
}

// TestFindOwnerMatchesTheUnspecifiedAddress checks that a socket bound to
// every address is accepted, because such a socket is the one that owns the
// connection.
func TestFindOwnerMatchesTheUnspecifiedAddress(t *testing.T) {
	rows := parseTCPTable(table(
		ipv4Row(mibTCPStateEstablished, netip.MustParseAddr("0.0.0.0"), 8080, 1),
	), false)
	pid, ok := findOwner(rows, netip.MustParseAddr("127.0.0.1"), 8080)
	if !ok {
		t.Fatal("no owner was found")
	}
	if pid != 1 {
		t.Errorf("the owner is %d, want 1", pid)
	}
}

// TestFindOwnerIgnoresRowsThatAreNotEstablished checks that only a live
// connection is attributed to a process.
func TestFindOwnerIgnoresRowsThatAreNotEstablished(t *testing.T) {
	rows := parseTCPTable(table(
		ipv4Row(2, netip.MustParseAddr("127.0.0.1"), 8080, 1),
	), false)
	if _, ok := findOwner(rows, netip.MustParseAddr("127.0.0.1"), 8080); ok {
		t.Error("a connection that is not established was attributed")
	}
}

// TestFindOwnerIgnoresOtherPorts checks that a connection on another port is
// not attributed.
func TestFindOwnerIgnoresOtherPorts(t *testing.T) {
	rows := parseTCPTable(table(
		ipv4Row(mibTCPStateEstablished, netip.MustParseAddr("127.0.0.1"), 8080, 1),
	), false)
	if _, ok := findOwner(rows, netip.MustParseAddr("127.0.0.1"), 443); ok {
		t.Error("a connection on another port was attributed")
	}
}

// TestLookupFindsTheOwningProcess checks that a connection the test itself
// opened is attributed to the test process.
func TestLookupFindsTheOwningProcess(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("a loopback listener could not be opened: %v", err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Skipf("the loopback listener could not be reached: %v", err)
	}
	defer client.Close()
	time.Sleep(100 * time.Millisecond)

	a := New()
	info, ok := a.Lookup(netip.MustParseAddr("127.0.0.1"), port)
	if !ok {
		t.Skip("the connection table could not be read on this host")
	}
	if info.PID != int32(os.Getpid()) {
		t.Errorf("the connection was attributed to process %d, want %d", info.PID, os.Getpid())
	}
	if info.Process == "" {
		t.Error("the image of the owning process was not read")
	}
	if info.Command != "" {
		t.Errorf("the command is %q, want an empty string", info.Command)
	}
}

// TestParseServiceNamesReadsTheNames checks that the names of the services
// are read from the list that holds only their state.
func TestParseServiceNamesReadsTheNames(t *testing.T) {
	list := serviceStateList("first", "second")
	names, ok := parseServiceNames(list, 2)
	if !ok {
		t.Fatal("the list of names could not be read")
	}
	if len(names) != 2 {
		t.Fatalf("the list holds %d names, want 2", len(names))
	}
	if names[0] != "first" || names[1] != "second" {
		t.Errorf("the names are %v, want first and second", names)
	}
}

// TestParseServiceNamesRefusesAListThatIsTooShort checks that a list that
// does not hold the rows it says it holds is refused.
func TestParseServiceNamesRefusesAListThatIsTooShort(t *testing.T) {
	list := serviceStateList("first")
	if _, ok := parseServiceNames(list, 4); ok {
		t.Error("a list that is too short was read")
	}
}

// TestParseServiceNamesRefusesAListWithABrokenName checks that a row whose
// name cannot be read is refused rather than read as empty.
func TestParseServiceNamesRefusesAListWithABrokenName(t *testing.T) {
	list := serviceStateList("first")
	// The pointer to the name is put outside the list, so the name cannot
	// be read.
	binary.LittleEndian.PutUint64(list[serviceStateNameOffset:serviceStateNameOffset+8], 1)
	if _, ok := parseServiceNames(list, 1); ok {
		t.Error("a row with a name that cannot be read was accepted")
	}
}

// TestServiceProcessReadsTheProcessOfAService checks that the process behind
// a service is read from the service control manager.
func TestServiceProcessReadsTheProcessOfAService(t *testing.T) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		t.Skipf("the service control manager could not be opened: %v", err)
	}
	defer windows.CloseServiceHandle(manager)

	services := readHostServices()
	if len(services) == 0 {
		t.Skip("the list of services could not be read on this host")
	}
	var named *service
	for i := range services {
		if services[i].name != "" {
			named = &services[i]
			break
		}
	}
	if named == nil {
		t.Skip("no service on this host has a name")
	}

	if got := serviceProcess(manager, named.name); got != named.pid {
		t.Errorf("the service %q runs in process %d, want %d", named.name, got, named.pid)
	}

	// A service that is not there has no process.
	if got := serviceProcess(manager, "pqc-netgate-no-such-service"); got != 0 {
		t.Errorf("a service that is not there reported process %d, want none", got)
	}
}

// serviceStateList builds a service list that holds only the state of each
// service, with the given names.
//
// The buffer is built in one piece, because a row points at a name that is
// held in the same buffer, and the address of the buffer changes when it
// grows.
func serviceStateList(names ...string) []byte {
	words := make([][]uint16, len(names))
	nameBytes := 0
	for n, name := range names {
		wide, err := windows.UTF16FromString(name)
		if err != nil {
			panic(err)
		}
		words[n] = wide
		nameBytes += len(wide)*2 + 2
	}

	rows := len(names) * serviceStateRowSize
	list := make([]byte, rows+nameBytes)

	offset := rows
	for n, wide := range words {
		row := n * serviceStateRowSize
		for i, word := range wide {
			binary.LittleEndian.PutUint16(list[offset+i*2:offset+i*2+2], word)
		}
		binary.LittleEndian.PutUint64(list[row+serviceStateNameOffset:row+serviceStateNameOffset+8],
			uint64(baseAddress(list)+uintptr(offset)))
		offset += len(wide)*2 + 2
	}
	return list
}

// baseAddress returns the address the first byte of the buffer sits at.
func baseAddress(buf []byte) uintptr {
	return uintptr(unsafe.Pointer(&buf[0]))
}

// TestServiceNameFindsTheServiceBehindAProcess checks that the service that
// owns a process is named. The service is one that is running on the host,
// and the name is checked against what the service control manager says.
func TestServiceNameFindsTheServiceBehindAProcess(t *testing.T) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		t.Skipf("the service control manager could not be opened: %v", err)
	}
	defer windows.CloseServiceHandle(manager)

	services := readHostServices()
	if len(services) == 0 {
		t.Skip("the list of services could not be read on this host")
	}
	var owned *service
	for i := range services {
		if services[i].pid != 0 {
			owned = &services[i]
			break
		}
	}
	if owned == nil {
		t.Skip("no service on this host runs in a process of its own")
	}

	a := New()
	if got := a.serviceName(owned.pid); got != owned.name {
		t.Errorf("the service behind process %d is %q, want %q", owned.pid, got, owned.name)
	}

	// A process that no service owns has no service name.
	var stranger uint32
	for stranger = 1; stranger < 1<<20; stranger++ {
		known := false
		for _, service := range services {
			if service.pid == stranger {
				known = true
				break
			}
		}
		if !known {
			break
		}
	}
	if got := a.serviceName(stranger); got != "" {
		t.Errorf("the service behind process %d is %q, want an empty string", stranger, got)
	}
}
