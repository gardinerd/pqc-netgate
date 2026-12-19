// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// pinner keeps the child's serving thread on the CPU of whichever thread is
// waiting for it. Waking a process on another CPU can cost hundreds of
// microseconds in a virtual machine; on the same CPU it costs a few.
type pinner struct {
	tid int
	cpu int
}

// newPinner takes the thread id the child reported. The child is not trusted,
// so an id that is not one of its own threads is ignored.
func newPinner(pid, tid int) pinner {
	if _, err := os.Stat(fmt.Sprintf("/proc/%d/task/%d", pid, tid)); tid <= 0 || err != nil {
		return pinner{}
	}
	return pinner{tid: tid, cpu: -1}
}

// around runs f with the calling thread and the child's on one CPU. If that
// cannot be arranged, f still runs.
func (p *pinner) around(f func()) {
	if p.tid == 0 {
		f()
		return
	}
	runtime.LockOSThread()
	var before unix.CPUSet
	var cpu uint32
	_, _, errno := unix.RawSyscall(unix.SYS_GETCPU, uintptr(unsafe.Pointer(&cpu)), 0, 0)
	if errno != 0 || unix.SchedGetaffinity(0, &before) != nil {
		runtime.UnlockOSThread()
		f()
		return
	}
	var one unix.CPUSet
	one.Set(int(cpu))
	if unix.SchedSetaffinity(0, &one) != nil {
		runtime.UnlockOSThread()
		f()
		return
	}
	if p.cpu != int(cpu) && unix.SchedSetaffinity(p.tid, &one) == nil {
		p.cpu = int(cpu)
	}
	f()
	// A thread whose affinity cannot be restored stays locked, so that no
	// other goroutine inherits it.
	if unix.SchedSetaffinity(0, &before) == nil {
		runtime.UnlockOSThread()
	}
}
