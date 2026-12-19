// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0

package darwin

import "golang.org/x/net/bpf"

// captureFilter builds the program that lets the kernel discard everything
// which is not TCP or UDP to or from an inspected port, so that the daemon is
// not woken for the rest of the host's traffic. offset is the length of the
// link header the device puts in front of the IP packet.
//
// The program does not look at the link header's own type field. It reads the
// version nibble of the IP header, and the daemon checks the rest.
func captureFilter(ports []uint16, offset uint32) []bpf.Instruction {
	const whole = 1 << 18
	compare := func(load bpf.Instruction) []bpf.Instruction {
		out := []bpf.Instruction{load}
		for _, port := range ports {
			out = append(out,
				bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(port), SkipTrue: 1},
				bpf.RetConstant{Val: whole},
			)
		}
		return out
	}
	transport := func(at uint32) []bpf.Instruction {
		return []bpf.Instruction{
			bpf.LoadAbsolute{Off: at, Size: 1},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: protocolTCP, SkipTrue: 2},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: protocolUDP, SkipTrue: 1},
			bpf.RetConstant{},
		}
	}
	v4 := transport(offset + 9)
	v4 = append(v4, bpf.LoadMemShift{Off: offset})
	v4 = append(v4, compare(bpf.LoadIndirect{Off: offset, Size: 2})...)
	v4 = append(v4, compare(bpf.LoadIndirect{Off: offset + 2, Size: 2})...)
	v4 = append(v4, bpf.RetConstant{})
	v6 := transport(offset + 6)
	v6 = append(v6, compare(bpf.LoadAbsolute{Off: offset + 40, Size: 2})...)
	v6 = append(v6, compare(bpf.LoadAbsolute{Off: offset + 42, Size: 2})...)
	v6 = append(v6, bpf.RetConstant{})

	program := []bpf.Instruction{
		bpf.LoadAbsolute{Off: offset, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x40, SkipTrue: 1},
		bpf.Jump{Skip: uint32(len(v4))},
	}
	program = append(program, v4...)
	program = append(program,
		bpf.LoadAbsolute{Off: offset, Size: 1},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x60, SkipTrue: 1},
		bpf.RetConstant{},
	)
	return append(program, v6...)
}
