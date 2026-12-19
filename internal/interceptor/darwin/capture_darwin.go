// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build darwin

package darwin

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	// bufferSize is how much one read from a device may return. It is set
	// before the device is bound to an interface, and a burst of handshakes
	// that does not fit in it is a burst that is not seen.
	bufferSize = 1 << 20
	// rescan is how often the interfaces are listed again, so that a network
	// that comes up later is read too.
	rescan = 5 * time.Second
	// readTimeout makes a read return when nothing arrives, so that a device
	// that is being closed is noticed.
	readTimeout = time.Second
	// headerSize is the length of the fixed part of a bpf_hdr.
	headerSize = 18
)

// ioctl calls a device control request that takes a pointer.
func ioctl(fd int, request uint, arg unsafe.Pointer) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(request), uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}

// bpfProgram and bpfInstruction are the kernel's own layouts.
type bpfInstruction struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

type bpfProgram struct {
	Len   uint32
	_     uint32
	Insns *bpfInstruction
}

// ifreq is the request that binds a device to an interface.
type ifreq struct {
	Name [unix.IFNAMSIZ]byte
	_    [16]byte
}

// device is one open capture device, bound to one interface.
type device struct {
	fd     int
	name   string
	link   int
	buffer int
	done   chan struct{}
}

// openDevice opens the first free /dev/bpf device.
func openDevice() (int, error) {
	var last error = errors.New("no capture device is free")
	for n := 0; n < 256; n++ {
		fd, err := unix.Open(fmt.Sprintf("/dev/bpf%d", n), unix.O_RDWR|unix.O_CLOEXEC, 0)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, unix.EBUSY):
			last = err
		case errors.Is(err, unix.ENOENT):
			return -1, last
		default:
			return -1, err
		}
	}
	return -1, last
}

// Available says whether the capture devices can be opened by this process.
func Available() error {
	fd, err := openDevice()
	if err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return fmt.Errorf("no permission to open /dev/bpf: run as root, or as a user in the access_bpf group")
		}
		return err
	}
	unix.Close(fd)
	return nil
}

func setProgram(fd int, ports []uint16, link int) error {
	offset, ok := linkHeaderLength(link)
	if !ok {
		return fmt.Errorf("the link type %d is not read", link)
	}
	raw, err := bpf.Assemble(captureFilter(ports, uint32(offset)))
	if err != nil {
		return err
	}
	insns := make([]bpfInstruction, len(raw))
	for n, r := range raw {
		insns[n] = bpfInstruction{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	program := bpfProgram{Len: uint32(len(insns)), Insns: &insns[0]}
	err = ioctl(fd, unix.BIOCSETF, unsafe.Pointer(&program))
	return err
}

// bind opens a device and attaches it to an interface.
func bind(name string, ports []uint16) (*device, error) {
	fd, err := openDevice()
	if err != nil {
		return nil, err
	}
	fail := func(what string, err error) (*device, error) {
		unix.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	size := uint32(bufferSize)
	if err := ioctl(fd, unix.BIOCSBLEN, unsafe.Pointer(&size)); err != nil {
		return fail("set the buffer size", err)
	}
	var req ifreq
	copy(req.Name[:], name)
	if err := ioctl(fd, unix.BIOCSETIF, unsafe.Pointer(&req)); err != nil {
		return fail("bind to the interface", err)
	}
	// Give back what the kernel arrived at: it may have chosen a smaller buffer.
	if err := ioctl(fd, unix.BIOCGBLEN, unsafe.Pointer(&size)); err != nil {
		return fail("read the buffer size", err)
	}
	var link uint32
	if err := ioctl(fd, unix.BIOCGDLT, unsafe.Pointer(&link)); err != nil {
		return fail("read the link type", err)
	}
	if _, ok := linkHeaderLength(int(link)); !ok {
		return fail("read the link type", fmt.Errorf("the link type %d is not read", link))
	}
	one := uint32(1)
	if err := ioctl(fd, unix.BIOCIMMEDIATE, unsafe.Pointer(&one)); err != nil {
		return fail("deliver packets at once", err)
	}
	// The capture would otherwise show only what arrives, and a handshake the
	// host sends is the one this exists to read.
	if err := ioctl(fd, unix.BIOCSSEESENT, unsafe.Pointer(&one)); err != nil {
		return fail("read the packets the host sends", err)
	}
	timeout := unix.Timeval{Sec: int64(readTimeout / time.Second)}
	if err := ioctl(fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&timeout)); err != nil {
		return fail("set the read timeout", err)
	}
	if err := setProgram(fd, ports, int(link)); err != nil {
		return fail("attach the capture filter", err)
	}
	return &device{fd: fd, name: name, link: int(link), buffer: int(size), done: make(chan struct{})}, nil
}

// bpfCapture reads every interface that is up, and the ones that come up
// later.
type bpfCapture struct {
	mu      sync.Mutex
	ports   []uint16
	devices map[string]*device
	failed  map[string]string
	out     chan frame
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func newCapturer() capturer {
	return &bpfCapture{devices: map[string]*device{}, failed: map[string]string{}}
}

// wanted lists the interfaces to read: the ones that are up, are not the
// loopback, and hold an address.
func wanted() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var names []string
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if addrs, err := i.Addrs(); err != nil || len(addrs) == 0 {
			continue
		}
		names = append(names, i.Name)
	}
	return names
}

func (c *bpfCapture) start(ctx context.Context, ports []uint16) (<-chan frame, error) {
	if err := Available(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.ports = slices.Clone(ports)
	c.out = make(chan frame, 4096)
	c.cancel = cancel
	c.mu.Unlock()
	c.scan(ctx)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ticker := time.NewTicker(rescan)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.scan(ctx)
			}
		}
	}()
	return c.out, nil
}

// scan opens the interfaces that are not yet read, and lets go of the ones
// that are gone.
func (c *bpfCapture) scan(ctx context.Context) {
	names := wanted()
	c.mu.Lock()
	defer c.mu.Unlock()
	for name, d := range c.devices {
		if !slices.Contains(names, name) {
			close(d.done)
			delete(c.devices, name)
		}
	}
	for name := range c.failed {
		if !slices.Contains(names, name) {
			delete(c.failed, name)
		}
	}
	for _, name := range names {
		if _, ok := c.devices[name]; ok {
			continue
		}
		d, err := bind(name, c.ports)
		if err != nil {
			c.failed[name] = err.Error()
			continue
		}
		delete(c.failed, name)
		c.devices[name] = d
		c.wg.Add(1)
		go c.read(ctx, d)
	}
}

func wordAlign(n int) int { return (n + 3) &^ 3 }

// read delivers the frames of one device until it is closed.
func (c *bpfCapture) read(ctx context.Context, d *device) {
	defer c.wg.Done()
	defer unix.Close(d.fd)
	buf := make([]byte, d.buffer)
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.done:
			return
		default:
		}
		n, err := unix.Read(d.fd, buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			c.mu.Lock()
			c.failed[d.name] = "the device stopped: " + err.Error()
			delete(c.devices, d.name)
			c.mu.Unlock()
			return
		}
		for pos := 0; pos+headerSize <= n; {
			caplen := int(binary.LittleEndian.Uint32(buf[pos+8:]))
			hdrlen := int(binary.LittleEndian.Uint16(buf[pos+16:]))
			start := pos + hdrlen
			if hdrlen < headerSize || start+caplen > n {
				break
			}
			select {
			case c.out <- frame{link: d.link, data: slices.Clone(buf[start : start+caplen])}:
			default:
				// The daemon is not keeping up. A frame that is not read is
				// a handshake that is not seen, and holding the device would
				// help nobody.
			}
			pos += wordAlign(hdrlen + caplen)
		}
	}
}

func (c *bpfCapture) setPorts(ports []uint16) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.devices {
		if err := setProgram(d.fd, ports, d.link); err != nil {
			return fmt.Errorf("change the ports on %s: %w", d.name, err)
		}
	}
	c.ports = slices.Clone(ports)
	return nil
}

func (c *bpfCapture) stop() error {
	c.mu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	c.wg.Wait()
	c.mu.Lock()
	clear(c.devices)
	c.mu.Unlock()
	return nil
}

func (c *bpfCapture) status() ([]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var reading, failed []string
	for name := range c.devices {
		reading = append(reading, name)
	}
	for name, why := range c.failed {
		failed = append(failed, name+": "+why)
	}
	sort.Strings(reading)
	sort.Strings(failed)
	return reading, failed
}
