//go:build linux && amd64

package pcontrol

import (
	"encoding/binary"

	"gitlab.com/tozd/go/errors"
	"golang.org/x/sys/unix"
)

var nativeEndian = binary.LittleEndian //nolint:gochecknoglobals

// Call a syscall (syscall) and a breakpoint (int3), padded with breakpoints to 8 bytes.
var syscallInstruction = [...]byte{0x0F, 0x05, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC} //nolint:gochecknoglobals

// si_code of SIGTRAP raised by the breakpoint (SI_KERNEL).
const breakpointSiCode = 0x80

// Flags in the EFLAGS register.
const (
	eflagsTF = 0x100
	eflagsIF = 0x200
	eflagsDF = 0x400
)

type processRegs unix.PtraceRegs

func getProcessRegs(pid int) (processRegs, errors.E) {
	var regs unix.PtraceRegs
	err := unix.PtraceGetRegs(pid, &regs)
	if err != nil {
		return processRegs{}, errors.WithMessage(err, "ptrace get regs")
	}
	return processRegs(regs), nil
}

func setProcessRegs(pid int, regs *processRegs) errors.E {
	err := unix.PtraceSetRegs(pid, (*unix.PtraceRegs)(regs))
	return errors.WithMessage(err, "ptrace set regs")
}

func newSyscallRegs(originalRegs *processRegs, ip uint64, call int, args [6]uint64) processRegs {
	newRegs := *originalRegs
	(*unix.PtraceRegs)(&newRegs).SetPC(ip)
	// The kernel should not do any end of syscall processing (like restarting the system call the thread
	// might have been interrupted in) for our registers. The original registers are restored afterwards.
	newRegs.Orig_rax = ^uint64(0)
	// Flags should be in a known state.
	newRegs.Eflags &^= eflagsTF | eflagsDF | eflagsIF
	newRegs.Rdi = args[0]
	newRegs.Rsi = args[1]
	newRegs.Rdx = args[2]
	newRegs.R10 = args[3]
	newRegs.R8 = args[4]
	newRegs.R9 = args[5]
	newRegs.Rax = uint64(call) //nolint:gosec
	return newRegs
}

func getSyscallResultReg(regs *processRegs) uint64 {
	return regs.Rax
}

func getProcessPC(regs *processRegs) uint64 {
	return (*unix.PtraceRegs)(regs).PC()
}

func setProcessPC(regs *processRegs, pc uint64) {
	(*unix.PtraceRegs)(regs).SetPC(pc)
}
