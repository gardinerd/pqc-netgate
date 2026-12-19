// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package procinfo

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestFindUDPOwner(t *testing.T) {
	exact, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	rows := []tcpRow{
		{localAddr: netip.IPv4Unspecified(), localPort: 5000, owningPID: 1},
		{localAddr: exact, localPort: 5000, owningPID: 2},
	}
	if pid, ok := findUDPOwner(rows, exact, 5000); !ok || pid != 2 {
		t.Errorf("exact address: %d, %v", pid, ok)
	}
	if pid, ok := findUDPOwner(rows, other, 5000); !ok || pid != 1 {
		t.Errorf("unbound socket: %d, %v", pid, ok)
	}
	if _, ok := findUDPOwner(rows, exact, 5001); ok {
		t.Error("a port nobody holds has an owner")
	}
}

func TestLookupUDPFindsThisProcess(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	info, ok := New().lookupUDP(local.Addr(), local.Port())
	if !ok || info.PID != int32(os.Getpid()) {
		t.Fatalf("info %+v, found %v", info, ok)
	}
}

func TestReadAndParseTheUDPTable(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	table, ok := readUDPTable(afInet)
	if !ok {
		t.Fatal("the UDP table could not be read")
	}
	if len(parseUDPTable(table, false)) == 0 {
		t.Fatal("no rows, with a socket open")
	}
}

func TestReadTheTCPTableAndConnectionRows(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, ok := readTCPTable(afInet); !ok {
		t.Fatal("the TCP table could not be read")
	}
	if len(New().connectionRows()) == 0 {
		t.Fatal("no rows, with a socket open")
	}
}

func TestDescribeProcessAndItsImage(t *testing.T) {
	pid := uint32(os.Getpid())
	if processImage(pid) == "" {
		t.Fatal("this process has no image")
	}
	if info := New().describeProcess(pid); info.PID != int32(pid) || info.Process == "" {
		t.Fatalf("info %+v", info)
	}
}

func TestHostServicesAreKeptForAWhile(t *testing.T) {
	a := New()
	a.hostServices()
	read := a.state.read
	a.hostServices()
	if !a.state.valid || !a.state.read.Equal(read) {
		t.Fatal("the list was read again straight away")
	}
}

func TestNewPlatformState(t *testing.T) {
	if s := newPlatformState(); s.valid || s.services != nil {
		t.Fatal("a new state already holds services")
	}
}

func TestReadServiceListRefusesABadHandle(t *testing.T) {
	if _, _, ok := readServiceList(0, 0); ok {
		t.Fatal("a list was read through no handle")
	}
}

func TestParseServiceProcessesRefusesBrokenLists(t *testing.T) {
	if _, ok := parseServiceProcesses(make([]byte, 4), 1); ok {
		t.Error("a list too short for one row was parsed")
	}
	if _, ok := parseServiceProcesses(make([]byte, serviceProcessRowSize), 1); ok {
		t.Error("a row with no name was parsed")
	}
}

func TestReadServiceNameRefusesAnAddressOutsideTheList(t *testing.T) {
	if _, ok := readServiceName(make([]byte, 16), 0, 0); ok {
		t.Fatal("a null address was followed")
	}
}
