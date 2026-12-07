//go:build linux && arm64

package pcontrol

import (
	"encoding/binary"

	"gitlab.com/tozd/go/errors"
	"golang.org/x/sys/unix"
)

var nativeEndian = binary.LittleEndian //nolint:gochecknoglobals

// Call a syscall (svc #0) and a breakpoint (brk #0).
var syscallInstruction = [...]byte{0x01, 0x00, 0x00, 0xD4, 0x00, 0x00, 0x20, 0xD4} //nolint:gochecknoglobals

// si_code of SIGTRAP raised by the breakpoint (TRAP_BRKPT).
const breakpointSiCode = 1

type processRegs unix.PtraceRegs

func getProcessRegs(pid int) (processRegs, errors.E) {
	var regs unix.PtraceRegs
	err := unix.PtraceGetRegs(pid, &regs)
	if err != nil {
		return processRegs{}, errors.WithMessage(err, "ptrace get regs") //nolint:exhaustruct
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
	newRegs.Regs[0] = args[0]
	newRegs.Regs[1] = args[1]
	newRegs.Regs[2] = args[2]
	newRegs.Regs[3] = args[3]
	newRegs.Regs[4] = args[4]
	newRegs.Regs[5] = args[5]
	newRegs.Regs[6] = 0
	newRegs.Regs[7] = 0
	newRegs.Regs[8] = uint64(call) //nolint:gosec
	return newRegs
}

func getSyscallResultReg(regs *processRegs) uint64 {
	return regs.Regs[0]
}

func getProcessPC(regs *processRegs) uint64 {
	return (*unix.PtraceRegs)(regs).PC()
}

func setProcessPC(regs *processRegs, pc uint64) {
	(*unix.PtraceRegs)(regs).SetPC(pc)
}
