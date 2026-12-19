// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build windows

package windows

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The WinDivert library is the user-mode half of a packet diversion driver.
// The library is published as a redistributable package that carries the
// signed driver beside it, and the daemon loads the library from its own
// directory at run time. The driver is never modified, because its signature
// is what makes Windows load it.
//
// The library is called through the Windows dynamic linker rather than
// through a compiled binding, so that the daemon stays a single binary with
// no C toolchain in the build.

// The layer the daemon diverts at. The network layer is the layer that sees
// the packets that carry TLS.
const layerNetwork = 0

// The flags that shape a handle.
const (
	// flagSniff copies the matching packets to the daemon and lets them
	// continue on their way untouched. The daemon can be killed at any moment
	// without the host losing a packet, which is what makes the observation
	// tier safe to ship.
	flagSniff = 0x0001
	// flagFragments diverts fragmented packets as well.
	flagFragments = 0x0020
)

// The priorities of the two handles. The handle that only reads has the
// higher one, so that it sees each packet before the handle that holds, and
// does not see the packet again when the holding handle puts it back.
const (
	priorityRead = 1
	priorityHold = 0
)

// addressSize is the size of the structure the library fills in with the
// details of a diverted packet.
const addressSize = 80

// maxPacketSize is the largest packet the library hands over. It is the
// largest a network layer packet can be, plus the room for the headers that
// sit in front of it.
const maxPacketSize = 65535 + 40

// invalidHandle is what the library returns when it cannot open a handle.
const invalidHandle = ^uintptr(0)

// libraryFileName is the name of the library the daemon loads. The library
// finds the signed driver beside itself, so the two must stay together.
//
// The published package carries one library for each architecture, and both
// are called WinDivert.dll. The driver beside it is the one for the
// architecture the daemon runs on.
const libraryFileName = "WinDivert.dll"

// load returns the WinDivert library, loading it the first time it is asked
// for.
var load = sync.OnceValues(openLibrary)

// entryPoints holds the library's exported functions.
type entryPoints struct {
	open     *windows.LazyProc
	recv     *windows.LazyProc
	close    *windows.LazyProc
	shutdown *windows.LazyProc
	setParam *windows.LazyProc
	send     *windows.LazyProc
}

// library is the loaded WinDivert library.
type library struct {
	entryPoints entryPoints
}

// openLibrary finds the library and its entry points.
func openLibrary() (*library, error) {
	path, err := libraryPath()
	if err != nil {
		return nil, err
	}
	dll := windows.NewLazyDLL(path)
	points := entryPoints{
		open:     dll.NewProc("WinDivertOpen"),
		recv:     dll.NewProc("WinDivertRecv"),
		close:    dll.NewProc("WinDivertClose"),
		shutdown: dll.NewProc("WinDivertShutdown"),
		setParam: dll.NewProc("WinDivertSetParam"),
		send:     dll.NewProc("WinDivertSend"),
	}
	// Finding an entry point loads the library, so a library that is missing
	// is reported here rather than at the first packet.
	for _, proc := range []*windows.LazyProc{points.open, points.recv, points.close, points.shutdown, points.setParam, points.send} {
		if err := proc.Find(); err != nil {
			return nil, fmt.Errorf("the WinDivert library is not usable: %w", err)
		}
	}
	return &library{entryPoints: points}, nil
}

// libraryPath returns the path of the library that sits beside the running
// program.
//
// The library is not on the search path of the system, because a library of
// this kind is placed beside the program that uses it rather than in the
// system directory, where anything could replace it.
//
// The driver is published for the two architectures that were current when
// it was signed. A daemon built for another architecture says so rather than
// failing at the first packet.
func libraryPath() (string, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
		return "", fmt.Errorf("the WinDivert driver is not published for %s", runtime.GOARCH)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("the path of the running program cannot be found: %w", err)
	}
	return filepath.Join(filepath.Dir(exe), libraryFileName), nil
}

// handle is an open diversion handle.
type handle struct {
	lib *library
	raw uintptr
}

// openHandle opens a diversion handle with the given filter.
func (l *library) open(filter string) (session, error) {
	filterBytes, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, fmt.Errorf("the filter cannot be read: %w", err)
	}
	raw, _, callErr := l.entryPoints.open.Call(
		uintptr(unsafe.Pointer(filterBytes)),
		layerNetwork,
		priorityRead,
		flagSniff|flagFragments,
	)
	if raw == invalidHandle {
		return nil, fmt.Errorf("the WinDivert driver cannot be opened: %w", callErr)
	}
	return handle{lib: l, raw: raw}, nil
}

// openHold opens a handle that holds the packets it diverts. A packet it
// reads is removed from the network stack until it is put back with send.
func (l *library) openHold(filter string) (holdSession, error) {
	filterBytes, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, fmt.Errorf("the filter cannot be read: %w", err)
	}
	raw, _, callErr := l.entryPoints.open.Call(
		uintptr(unsafe.Pointer(filterBytes)),
		layerNetwork,
		priorityHold,
		0,
	)
	if raw == invalidHandle {
		return nil, fmt.Errorf("the WinDivert driver cannot be opened to hold packets: %w", callErr)
	}
	return handle{lib: l, raw: raw}, nil
}

// setParam gives the handle's queue a bound.
func (h handle) setParam(param uint32, value uint64) error {
	if !h.open() {
		return errors.New("the WinDivert handle is not open")
	}
	ok, _, err := h.lib.entryPoints.setParam.Call(h.raw, uintptr(param), uintptr(value))
	if ok == 0 {
		return fmt.Errorf("the WinDivert queue cannot be set: %w", err)
	}
	return nil
}

// recv reads the next diverted packet. It blocks until a packet arrives or
// the handle is shut down.
func (h handle) recv() ([]byte, error) {
	data, _, err := h.recvHeld()
	return data, err
}

// recvHeld reads the next diverted packet with the address the driver
// attached to it, which is what puts the packet back on its way.
func (h handle) recvHeld() ([]byte, []byte, error) {
	if !h.open() {
		return nil, nil, errors.New("the WinDivert handle is not open")
	}
	buf := make([]byte, maxPacketSize)
	var length uint32
	address := make([]byte, addressSize)
	ok, _, err := h.lib.entryPoints.recv.Call(
		h.raw,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&length)),
		uintptr(unsafe.Pointer(&address[0])),
	)
	if ok == 0 {
		return nil, nil, fmt.Errorf("the WinDivert packet cannot be read: %w", err)
	}
	return buf[:length], address, nil
}

// send puts a packet back on its way, with the address it was read with.
func (h handle) send(data []byte, addr []byte) error {
	if !h.open() {
		return errors.New("the WinDivert handle is not open")
	}
	if len(data) == 0 || len(addr) != addressSize {
		return errors.New("the packet cannot be put back")
	}
	var sent uint32
	ok, _, err := h.lib.entryPoints.send.Call(
		h.raw,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		uintptr(unsafe.Pointer(&sent)),
		uintptr(unsafe.Pointer(&addr[0])),
	)
	if ok == 0 {
		return fmt.Errorf("the WinDivert packet cannot be sent: %w", err)
	}
	return nil
}

// open says whether the handle is one the library can be asked to do
// something with.
func (h handle) open() bool {
	return h.lib != nil && h.raw != 0
}

// shutdown stops the handle reading, so that a blocked read returns.
func (h handle) shutdown() {
	if !h.open() {
		return
	}
	// The shutdown code for the receive side.
	const shutdownRecv = 1
	_, _, _ = h.lib.entryPoints.shutdown.Call(h.raw, shutdownRecv)
}

// close releases the handle.
func (h handle) close() {
	if !h.open() {
		return
	}
	_, _, _ = h.lib.entryPoints.close.Call(h.raw)
}
