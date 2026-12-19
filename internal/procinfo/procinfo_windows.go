// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package procinfo

import (
	"encoding/binary"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// tcpTableOwnerPIDConnections asks for the TCP connection table with the
	// process that owns each connection.
	tcpTableOwnerPIDConnections = 4

	// afInet and afInet6 are the address families the connection table can
	// be read for.
	afInet  = 2
	afInet6 = 23

	// mibTCPStateEstablished is the state of a connection that is up.
	mibTCPStateEstablished = 5

	// tcp4RowSize is the size of one row of the IPv4 connection table: the
	// state, the local address and port, the remote address and port, and
	// the process that owns the connection.
	tcp4RowSize = 24

	// tcp6RowSize is the size of one row of the IPv6 connection table: the
	// local address, the scope and port, the remote address, the scope and
	// port, the state, and the process that owns the connection.
	tcp6RowSize = 56

	// scStatusProcessInfo asks the service control manager for the process
	// behind each service, and scStatusAll asks for the state of each
	// service.
	scStatusProcessInfo = 1
	scStatusAll         = 0

	// scStatusProcessInfoQuery asks a single service for the process it
	// runs in.
	scStatusProcessInfoQuery = 0

	// serviceTypeAll asks for services of every kind, whether they run in
	// their own process or are hosted by another one.
	serviceTypeAll = 0x33

	// serviceStateAll asks for services in every state.
	serviceStateAll = 0x3

	// serviceProcessRowSize is the size of one row of the service list when
	// the list carries the process behind each service: the name, the
	// display name, and the status of the service.
	serviceProcessRowSize = 56

	// serviceProcessIDOffset is the place in such a row that the process
	// id of the service sits at.
	serviceProcessIDOffset = 44

	// serviceStateRowSize is the size of one row of the service list when
	// the list carries only the state of each service.
	serviceStateRowSize = 24

	// serviceStateNameOffset is the place in such a row that the name of
	// the service sits at.
	serviceStateNameOffset = 8

	// serviceListTTL is how long the list of services of the host is kept
	// before it is read again.
	serviceListTTL = 30 * time.Second
)

// getExtendedTCPTable reads the connection table of the host. The function
// lives in iphlpapi.dll, which x/sys/windows does not wrap, so it is called
// through the system library directly.
var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// tcpRow is one row of a connection table: the state of the connection, the
// address and port it is bound to, and the process that owns it.
type tcpRow struct {
	state     uint32
	localAddr netip.Addr
	localPort uint16
	owningPID uint32
}

// lookup finds the process that owns the connection with the given local
// address and port.
func (a *Attributor) lookup(addr netip.Addr, port uint16) (Info, bool) {
	target := addr.Unmap()
	pid, ok := findOwner(a.connectionRows(), target, port)
	if !ok {
		return Info{}, false
	}
	return a.describeProcess(pid), true
}

var getExtendedUDPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

// udpTableOwnerPID asks for the UDP socket table with the owning process.
const udpTableOwnerPID = 1

func (a *Attributor) lookupUDP(addr netip.Addr, port uint16) (Info, bool) {
	var rows []tcpRow
	for _, family := range []uint32{afInet, afInet6} {
		if table, ok := readUDPTable(family); ok {
			rows = append(rows, parseUDPTable(table, family == afInet6)...)
		}
	}
	pid, ok := findUDPOwner(rows, addr.Unmap(), port)
	if !ok {
		return Info{}, false
	}
	return a.describeProcess(pid), true
}

func readUDPTable(family uint32) ([]byte, bool) {
	var size uint32
	getExtendedUDPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0,
		uintptr(family), udpTableOwnerPID, 0)
	for attempt := 0; attempt < 3 && size > 0; attempt++ {
		buf := make([]byte, size)
		ret, _, _ := getExtendedUDPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			uintptr(family), udpTableOwnerPID, 0)
		if ret == 0 {
			return buf, true
		}
	}
	return nil, false
}

// parseUDPTable turns the raw socket table into rows. An IPv4 row is the
// address, the port and the process; an IPv6 row has a scope after the
// address.
func parseUDPTable(table []byte, ipv6 bool) []tcpRow {
	if len(table) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(table[0:4])
	stride, addrLen, portAt := 12, 4, 4
	if ipv6 {
		stride, addrLen, portAt = 28, 16, 20
	}
	var rows []tcpRow
	for i := uint32(0); i < count; i++ {
		start := 4 + int(i)*stride
		if start+stride > len(table) {
			break
		}
		row := table[start : start+stride]
		local, _ := netip.AddrFromSlice(row[:addrLen])
		rows = append(rows, tcpRow{
			localAddr: local,
			localPort: binary.BigEndian.Uint16(row[portAt : portAt+2]),
			owningPID: binary.LittleEndian.Uint32(row[portAt+4 : portAt+8]),
		})
	}
	return rows
}

// findUDPOwner picks the socket that owns a local port. A socket bound to the
// address itself wins over one bound to the unspecified address.
func findUDPOwner(rows []tcpRow, addr netip.Addr, port uint16) (uint32, bool) {
	var unbound uint32
	found := false
	for _, row := range rows {
		if row.localPort != port {
			continue
		}
		local := row.localAddr.Unmap()
		if local == addr {
			return row.owningPID, true
		}
		if local.IsUnspecified() && !found {
			unbound, found = row.owningPID, true
		}
	}
	return unbound, found
}

// connectionRows reads the connection tables of both address families. A
// socket bound to an IPv4 address is also seen in the IPv6 table, so both are
// read to be sure a connection is not missed.
func (a *Attributor) connectionRows() []tcpRow {
	rows := make([]tcpRow, 0, 128)
	for _, family := range []uint32{afInet, afInet6} {
		table, ok := readTCPTable(family)
		if !ok {
			continue
		}
		rows = append(rows, parseTCPTable(table, family == afInet6)...)
	}
	return rows
}

// readTCPTable reads the whole connection table of one address family. The
// table is read into a buffer of the size the operating system asks for.
func readTCPTable(family uint32) ([]byte, bool) {
	// The call with no buffer says how much room the table needs.
	var size uint32
	getExtendedTCPTable.Call(0, uintptr(unsafe.Pointer(&size)), 0,
		uintptr(family), uintptr(tcpTableOwnerPIDConnections), 0)
	if size == 0 {
		return nil, false
	}
	// The table may grow between the two calls, so the read is repeated
	// with the larger size the operating system asks for.
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		ret, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			uintptr(family), uintptr(tcpTableOwnerPIDConnections), 0)
		if ret == 0 {
			return buf, true
		}
		if size == 0 {
			return nil, false
		}
	}
	return nil, false
}

// parseTCPTable turns the raw table into rows. The table begins with the
// number of rows, and the rows follow it.
func parseTCPTable(table []byte, ipv6 bool) []tcpRow {
	if len(table) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(table[0:4])
	stride := tcp4RowSize
	if ipv6 {
		stride = tcp6RowSize
	}
	rows := make([]tcpRow, 0, count)
	for i := uint32(0); i < count; i++ {
		start := 4 + int(i)*stride
		if start+stride > len(table) {
			break
		}
		row := table[start : start+stride]
		if ipv6 {
			rows = append(rows, tcpRow{
				state:     binary.LittleEndian.Uint32(row[48:52]),
				localAddr: netip.AddrFrom16([16]byte(row[0:16])),
				localPort: binary.BigEndian.Uint16(row[20:22]),
				owningPID: binary.LittleEndian.Uint32(row[52:56]),
			})
			continue
		}
		rows = append(rows, tcpRow{
			state:     binary.LittleEndian.Uint32(row[0:4]),
			localAddr: netip.AddrFrom4([4]byte(row[4:8])),
			localPort: binary.BigEndian.Uint16(row[8:10]),
			owningPID: binary.LittleEndian.Uint32(row[20:24]),
		})
	}
	return rows
}

// findOwner picks the row that owns the given local address and port. An
// exact address match wins; a row that is bound to the unspecified address
// also matches, because such a socket is the one that owns the connection.
func findOwner(rows []tcpRow, addr netip.Addr, port uint16) (uint32, bool) {
	var unbound uint32
	found := false
	for _, row := range rows {
		if row.state != mibTCPStateEstablished {
			continue
		}
		if row.localPort != port {
			continue
		}
		local := row.localAddr.Unmap()
		if local == addr {
			return row.owningPID, true
		}
		if local.IsUnspecified() && local.Is4() == addr.Is4() && !found {
			unbound = row.owningPID
			found = true
		}
	}
	return unbound, found
}

// describeProcess reads what is known about a process: the image it runs and
// the service that owns it.
func (a *Attributor) describeProcess(pid uint32) Info {
	info := Info{PID: int32(pid)}
	info.Process = processImage(pid)
	info.Unit = a.serviceName(pid)
	// The command line of a process is the Linux way of naming what it
	// does, and Windows has no cheap equivalent, so it stays empty.
	return info
}

// processImage reads the path of the image a process runs. A process that
// cannot be opened, because it has already gone or belongs to another
// account, leaves the path empty.
func processImage(pid uint32) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)

	buf := make([]uint16, windows.MAX_PATH)
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
			if size <= uint32(len(buf)) {
				return ""
			}
			buf = make([]uint16, size+1)
			continue
		}
		return windows.UTF16PtrToString(&buf[0])
	}
	return ""
}

// serviceName reads the name of the Windows service that owns a process. A
// process that no service owns leaves the name empty.
func (a *Attributor) serviceName(pid uint32) string {
	for _, service := range a.hostServices() {
		if service.pid == pid {
			return service.name
		}
	}
	return ""
}

// service is one service of the host, with the process that runs it.
type service struct {
	name string
	pid  uint32
}

// hostServices returns the list of services of the host, along with the
// process that runs each one. The list is kept for a while, because reading
// it costs more than the rest of an attribution.
func (a *Attributor) hostServices() []service {
	a.state.mu.Lock()
	defer a.state.mu.Unlock()
	if a.state.valid && time.Since(a.state.read) < serviceListTTL {
		return a.state.services
	}
	a.state.services = readHostServices()
	a.state.read = time.Now()
	a.state.valid = true
	return a.state.services
}

// readHostServices reads the list of services of the host.
//
// The list is first asked for with the level that reports the process behind
// each service. A host that does not offer that level reports the state of
// each service instead, and the process behind each one is then asked for
// service by service.
func readHostServices() []service {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil
	}
	defer windows.CloseServiceHandle(manager)

	for _, level := range []uint32{scStatusProcessInfo, scStatusAll} {
		list, returned, ok := readServiceList(manager, level)
		if !ok {
			continue
		}
		if parsed, ok := parseServiceProcesses(list, returned); ok {
			return parsed
		}
	}

	list, returned, ok := readServiceList(manager, scStatusAll)
	if !ok {
		return nil
	}
	names, ok := parseServiceNames(list, returned)
	if !ok {
		return nil
	}
	parsed := make([]service, 0, len(names))
	for _, name := range names {
		parsed = append(parsed, service{name: name, pid: serviceProcess(manager, name)})
	}
	return parsed
}

// readServiceList reads the list of services of the host at the given level.
// The list is read into a buffer of the size the operating system asks for.
func readServiceList(manager windows.Handle, level uint32) ([]byte, uint32, bool) {
	size := uint32(256 * 1024)
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		var needed, returned, resume uint32
		err := windows.EnumServicesStatusEx(manager, level, serviceTypeAll, serviceStateAll,
			&buf[0], uint32(len(buf)), &needed, &returned, &resume, nil)
		if err == nil {
			return buf, returned, true
		}
		if needed == 0 || needed <= size {
			return nil, 0, false
		}
		size = needed
	}
	return nil, 0, false
}

// parseServiceProcesses reads the rows of a service list that carries the
// process behind each service.
func parseServiceProcesses(list []byte, returned uint32) ([]service, bool) {
	services := make([]service, 0, returned)
	for i := uint32(0); i < returned; i++ {
		start := int(i) * serviceProcessRowSize
		if start+serviceProcessRowSize > len(list) {
			return nil, false
		}
		name, ok := readServiceName(list, start, 0)
		if !ok {
			return nil, false
		}
		pid := binary.LittleEndian.Uint32(list[start+serviceProcessIDOffset : start+serviceProcessIDOffset+4])
		services = append(services, service{name: name, pid: pid})
	}
	return services, true
}

// parseServiceNames reads the rows of a service list that carries only the
// state of each service.
func parseServiceNames(list []byte, returned uint32) ([]string, bool) {
	names := make([]string, 0, returned)
	for i := uint32(0); i < returned; i++ {
		start := int(i) * serviceStateRowSize
		if start+serviceStateRowSize > len(list) {
			return nil, false
		}
		name, ok := readServiceName(list, start, serviceStateNameOffset)
		if !ok {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

// readServiceName reads the name of the service in one row of the service
// list. The name is held in the list itself, and the row points at it.
func readServiceName(list []byte, start, nameOffset int) (string, bool) {
	address := uintptr(binary.LittleEndian.Uint64(list[start+nameOffset : start+nameOffset+8]))
	base := uintptr(unsafe.Pointer(&list[0]))
	if address == 0 || address < base {
		return "", false
	}
	offset := address - base
	if offset >= uintptr(len(list)) {
		return "", false
	}
	words := list[offset:]
	var name []uint16
	for i := 0; i+1 < len(words); i += 2 {
		word := binary.LittleEndian.Uint16(words[i : i+2])
		if word == 0 {
			return windows.UTF16ToString(name), true
		}
		name = append(name, word)
	}
	return "", false
}

// serviceProcess reads the process a service runs in. A service that cannot
// be opened, or that runs in no process, leaves the process id empty.
func serviceProcess(manager windows.Handle, name string) uint32 {
	wide, err := windows.UTF16FromString(name)
	if err != nil {
		return 0
	}
	handle, err := windows.OpenService(manager, &wide[0], windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0
	}
	defer windows.CloseServiceHandle(handle)

	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(handle, scStatusProcessInfoQuery,
		(*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return 0
	}
	return status.ProcessId
}
