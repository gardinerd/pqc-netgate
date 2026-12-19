// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build linux

package sandbox

import (
	"testing"

	"golang.org/x/sys/unix"
)

// run evaluates the seccomp program the way the kernel would, for one system
// call, and returns what it decides.
func run(t *testing.T, program []unix.SockFilter, arch, call uint32) uint32 {
	t.Helper()
	var acc uint32
	for pc := 0; pc < len(program); pc++ {
		in := program[pc]
		jump := func(taken bool) {
			if taken {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		}
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = map[uint32]uint32{0: call, 4: arch}[in.K]
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			jump(acc == in.K)
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			jump(acc >= in.K)
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("unexpected instruction %#x", in.Code)
		}
	}
	t.Fatal("the program ran off its end")
	return 0
}

func TestTheSeccompFilter(t *testing.T) {
	arch, err := auditArch()
	if err != nil {
		t.Skip(err)
	}
	program, err := filter()
	if err != nil {
		t.Fatal(err)
	}
	refused := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for _, call := range denied() {
		if got := run(t, program, arch, call); got != refused {
			t.Errorf("system call %d: %#x, want it refused", call, got)
		}
	}
	for _, call := range []uint32{unix.SYS_READ, unix.SYS_WRITE, unix.SYS_FUTEX} {
		if got := run(t, program, arch, call); got != unix.SECCOMP_RET_ALLOW {
			t.Errorf("system call %d: %#x, want it allowed", call, got)
		}
	}
	if got := run(t, program, arch+1, unix.SYS_READ); got != unix.SECCOMP_RET_KILL_PROCESS {
		t.Errorf("a call from another architecture: %#x, want the process killed", got)
	}
}
