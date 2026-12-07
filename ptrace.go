package pcontrol

import (
	"unsafe"

	"gitlab.com/tozd/go/errors"
	"golang.org/x/sys/unix"
)

// Size of the kernel's signal set (sigset_t), one bit per signal.
const sigsetSize = 8

// KCMP_FILE type of the kcmp system call.
const kcmpTypeFile = 0

// ptraceRseqConfiguration is struct ptrace_rseq_configuration from the kernel.
type ptraceRseqConfiguration struct {
	RseqAbiPointer uint64
	RseqAbiSize    uint32
	Signature      uint32
	Flags          uint32
	Pad            uint32
}

// ptrace makes a ptrace request which passes data through a pointer and returns the result of the system call.
func ptrace(request, tid int, addr uintptr, data unsafe.Pointer) (uintptr, errors.E) {
	r, _, errno := unix.Syscall6(unix.SYS_PTRACE, uintptr(request), uintptr(tid), addr, uintptr(data), 0, 0)
	if errno != 0 {
		return r, errors.WithStack(errno)
	}
	return r, nil
}

// signalMask returns the bit for signal in a signal set.
func signalMask(signal unix.Signal) uint64 {
	return 1 << (signal - 1)
}

// ptraceGetSigmask returns the signal mask of the thread with TID tid.
func ptraceGetSigmask(tid int) (uint64, errors.E) {
	var mask uint64
	_, errE := ptrace(unix.PTRACE_GETSIGMASK, tid, sigsetSize, unsafe.Pointer(&mask)) //nolint:gosec
	if errE != nil {
		errE = errors.WithMessage(errE, "ptrace get sigmask")
		errors.Details(errE)["tid"] = tid
		return 0, errE
	}
	return mask, nil
}

// ptraceSetSigmask sets the signal mask of the thread with TID tid.
func ptraceSetSigmask(tid int, mask uint64) errors.E {
	_, errE := ptrace(unix.PTRACE_SETSIGMASK, tid, sigsetSize, unsafe.Pointer(&mask)) //nolint:gosec
	if errE != nil {
		errE = errors.WithMessage(errE, "ptrace set sigmask")
		errors.Details(errE)["tid"] = tid
		return errE
	}
	return nil
}

// ptraceGetSiginfo returns information about the signal which caused the thread with TID tid to stop.
func ptraceGetSiginfo(tid int) (unix.Siginfo, errors.E) {
	var info unix.Siginfo
	_, errE := ptrace(unix.PTRACE_GETSIGINFO, tid, 0, unsafe.Pointer(&info)) //nolint:gosec
	if errE != nil {
		errE = errors.WithMessage(errE, "ptrace get siginfo")
		errors.Details(errE)["tid"] = tid
		return info, errE
	}
	return info, nil
}

// ptraceGetRseqConfiguration returns the rseq configuration of the thread with TID tid.
//
// It returns unix.EIO error if the kernel does not support rseq or this ptrace request (before Linux 5.13).
func ptraceGetRseqConfiguration(tid int) (ptraceRseqConfiguration, errors.E) {
	var config ptraceRseqConfiguration
	size, errE := ptrace(unix.PTRACE_GET_RSEQ_CONFIGURATION, tid, unsafe.Sizeof(config), unsafe.Pointer(&config)) //nolint:gosec
	if errE != nil {
		errE = errors.WithMessage(errE, "ptrace get rseq configuration")
		errors.Details(errE)["tid"] = tid
		return config, errE
	}
	if size != unsafe.Sizeof(config) {
		return config, errors.WithDetails(
			ErrUnsupportedRseq,
			"tid", tid,
			"size", size,
		)
	}
	return config, nil
}

// kcmpFile returns true if file descriptor fd1 in the process with PID pid1 and file descriptor fd2
// in the process with PID pid2 refer to the same open file description.
func kcmpFile(pid1, fd1, pid2, fd2 int) (bool, errors.E) {
	r, _, errno := unix.Syscall6(unix.SYS_KCMP, uintptr(pid1), uintptr(pid2), kcmpTypeFile, uintptr(fd1), uintptr(fd2), 0)
	if errno != 0 {
		return false, errors.WithDetails(
			errors.WithMessage(errno, "kcmp"),
			"pid1", pid1,
			"fd1", fd1,
			"pid2", pid2,
			"fd2", fd2,
		)
	}
	return r == 0, nil
}
