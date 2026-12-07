// Package pcontrol allows you to attach to a running process and call system calls from inside the attached process.
//
// It works on Linux 3.11 or newer and internally uses ptrace.
package pcontrol

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"gitlab.com/tozd/go/errors"
	"gitlab.com/tozd/identifier"
	"golang.org/x/sys/unix"
)

var (
	ErrProcessAlreadyAttached   = errors.Base("process already attached")
	ErrProcessNotAttached       = errors.Base("process not attached")
	ErrOutOfMemory              = errors.Base("syscall payload is larger than available memory")
	ErrUnexpectedRead           = errors.Base("unexpected bytes read")
	ErrUnexpectedWrite          = errors.Base("unexpected bytes written")
	ErrUnexpectedWaitStatus     = errors.Base("unexpected wait status")
	ErrPendingSIGTRAP           = errors.Base("pending SIGTRAP")
	ErrThreadsKeepAppearing     = errors.Base("new threads keep appearing")
	ErrNoExecutableMemory       = errors.Base("no executable memory")
	ErrUnsupportedRseq          = errors.Base("unsupported rseq")
	ErrInvalidPath              = errors.Base("invalid unix socket path")
	ErrUnexpectedControlMessage = errors.Base("unexpected control message")
	ErrFdNotSet                 = errors.Base("file descriptor not set")
	ErrNoConnection             = errors.Base("no connection from process")
)

// errThreadExited is returned when a thread exits while it is being seized.
var errThreadExited = errors.Base("thread exited")

// Errors are returned from system calls as negative numbers from -1 to -maxErrno.
const maxErrno = 4095

// errorReturn is -1 as uint64, the value returned on error.
const errorReturn = ^uint64(0)

// DefaultMemorySize is the default memory size of the allocated private working memory when attaching to the process.
const DefaultMemorySize = 4096

// Threads which are not yet seized can create new threads while we are seizing threads, so we repeat
// listing and seizing threads, at most seizeAttempts times, until no new threads are found.
const seizeAttempts = 5

// The signal mask used while running a system call: all signals but SIGTRAP are blocked. The breakpoint
// raises SIGTRAP and, if SIGTRAP were blocked, the kernel would reset its handler to the default one.
const syscallSigmask = ^uint64(0) &^ (1 << (unix.SIGTRAP - 1))

// Size of the buffer for the control message with one file descriptor (int32).
var controlSize = unix.CmsgSpace(binary.Size(int32(0))) //nolint:gochecknoglobals

// Offset of the rseq_cs field in struct rseq.
const rseqCsOffset = 8

// rseqCs is struct rseq_cs from the kernel.
type rseqCs struct {
	Version          uint32
	Flags            uint32
	StartIP          uint64
	PostCommitOffset uint64
	AbortIP          uint64
}

// taskStatus contains fields of /proc/<tid>/status.
type taskStatus struct {
	Seccomp int
	SigPnd  uint64
	ShdPnd  uint64
	SigBlk  uint64
}

func newMsghdr(start uint64, iov, control []byte) (uint64, []byte, errors.E) {
	buf := new(bytes.Buffer)
	// We build unix.Iovec.Base in the buffer.
	e := binary.Write(buf, nativeEndian, iov)
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// We build unix.Msghdr.Control in the buffer.
	e = binary.Write(buf, nativeEndian, control)
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// We build unix.Iovec in the buffer.
	// Base field.
	e = binary.Write(buf, nativeEndian, start)
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Len field.
	e = binary.Write(buf, nativeEndian, uint64(len(iov)))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	offset := uint64(buf.Len()) //nolint:gosec
	// We build unix.Msghdr in the buffer.
	// Name field. Null pointer.
	e = binary.Write(buf, nativeEndian, uint64(0))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Namelen field.
	e = binary.Write(buf, nativeEndian, uint32(0))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Pad_cgo_0 field.
	e = binary.Write(buf, nativeEndian, [4]byte{})
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Iov field.
	e = binary.Write(buf, nativeEndian, start+uint64(len(iov))+uint64(len(control)))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Iovlen field.
	e = binary.Write(buf, nativeEndian, uint64(1))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Control field.
	e = binary.Write(buf, nativeEndian, start+uint64(len(iov)))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Controllen field.
	e = binary.Write(buf, nativeEndian, uint64(len(control)))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Flags field.
	e = binary.Write(buf, nativeEndian, int32(0))
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Pad_cgo_1 field.
	e = binary.Write(buf, nativeEndian, [4]byte{})
	if e != nil {
		return 0, nil, errors.WithStack(e)
	}
	// Sanity check.
	if uint64(buf.Len())-offset != uint64(unsafe.Sizeof(unix.Msghdr{})) { //nolint:exhaustruct,gosec
		panic(errors.New("msghdr in buffer does not match the size of msghdr"))
	}
	return offset, buf.Bytes(), nil
}

// Process is a running process to attach to and call system calls from inside of.
//
// Set Pid (and optionally other exported fields) and call Attach before calling
// other methods. Call Detach when done.
type Process struct {
	// Pid of the process to control (and attach to).
	Pid int
	// MemorySize of the allocated private working memory. Default is DefaultMemorySize.
	MemorySize uint64
	// LogWarnf is a function to call with any warning logging messages.
	LogWarnf func(msg string, args ...any)

	attached bool
	// Seized threads of the process, the main thread (with TID equal to Pid) first.
	threads []int
	// Registers of the main thread, restored after every system call.
	regs processRegs
	// Signal mask of the main thread, restored after every system call.
	sigmask uint64
	// Address at which the syscall instruction is temporarily written to run a system call.
	syscallAddress uint64
	// Address of the allocated private working memory.
	memoryAddress uint64
	// Stop signal to send to the process when detaching, so that a process which was stopped
	// by job control (or which received SIGSTOP while attached) stays stopped.
	stopSignal unix.Signal
}

// Attach attaches to the process and allocates private working memory in it.
//
// It stops all threads of the process and they stay stopped until Detach. System calls run in
// the main thread of the process (the thread with TID equal to Pid) with all signals but SIGTRAP
// blocked, so signals sent to the process while it is attached are handled after Detach.
// If the main thread is inside an rseq critical section, the critical section is aborted
// (this requires Linux 5.13 or newer).
//
// Attach locks the calling goroutine to its current OS thread because ptrace requires that all
// requests for a traced process come from the same OS thread. All other methods have to be
// called from the same goroutine, including Detach, which unlocks it.
//
// While the process is attached, this process should not wait for it (e.g., with os.Process.Wait
// if it is a child process): waiting for a traced child also reports its ptrace stops, which
// Attach and other methods then do not observe.
func (p *Process) Attach() (errE errors.E) { //nolint:nonamedreturns
	if p.attached {
		return errors.WithDetails(ErrProcessAlreadyAttached, "pid", p.Pid)
	}

	runtime.LockOSThread()

	defer func() {
		if errE != nil {
			errE = errors.Join(errE, p.detachThreads())
			runtime.UnlockOSThread()
			errors.Details(errE)["pid"] = p.Pid
		}
	}()

	errE = p.seizeThreads()
	if errE != nil {
		return errE
	}

	errE = p.prepareMainThread()
	if errE != nil {
		return errE
	}

	p.syscallAddress, errE = findExecutableMemory(p.Pid)
	if errE != nil {
		return errE
	}

	p.memoryAddress, errE = p.allocateMemory()
	if errE != nil {
		return errE
	}

	p.attached = true

	return nil
}

// Detach frees the allocated private working memory in the process and detaches from the process,
// resuming all its threads. A process which was stopped by job control when attaching (or which
// received SIGSTOP while attached) is stopped again.
//
// Detach unlocks the calling goroutine from its OS thread, even if it returns an error.
func (p *Process) Detach() errors.E {
	if !p.attached {
		return errors.WithDetails(ErrProcessNotAttached, "pid", p.Pid)
	}

	// We continue on error to detach from all threads.
	errE := p.freeMemory()
	errE = errors.Join(errE, p.detachThreads())

	p.attached = false
	p.memoryAddress = 0
	p.syscallAddress = 0
	runtime.UnlockOSThread()

	if errE != nil {
		errors.Details(errE)["pid"] = p.Pid
	}
	return errE
}

// GetFds does a cross-process duplication of file descriptors from the (attached) process into this (host) process.
//
// It passes processFds over a unix domain socket from the process to this process. The socket
// uses an abstract address, so the process has to be in the same network namespace as this process.
// If any of processFds are not open in the process, -1 is used in hostFds for it instead and no
// error is reported. Duplicated file descriptors have the close-on-exec flag set.
//
// You should close processFds afterwards if they are not needed anymore in the (attached) process.
// Same for hostFds in this (host) process. On error, file descriptors duplicated so far are closed
// in this (host) process and nil is returned.
func (p *Process) GetFds(processFds []int) (hostFds []int, errE errors.E) { //nolint:nonamedreturns
	if !p.attached {
		return nil, errors.WithDetails(ErrProcessNotAttached, "pid", p.Pid)
	}

	hostConnection, processSocket, errE := p.connect()
	if errE != nil {
		return nil, errE
	}
	defer unix.Close(hostConnection) //nolint:errcheck
	defer func() {
		errE = errors.Join(errE, p.SysClose(processSocket))
	}()

	hostFds = make([]int, 0, len(processFds))
	defer func() {
		if errE != nil {
			for _, hostFd := range hostFds {
				if hostFd != -1 {
					_ = unix.Close(hostFd)
				}
			}
			hostFds = nil
		}
	}()

	for _, processFd := range processFds {
		// The socket was given the lowest file descriptor number which was free in the process,
		// so if processFd has the same number, processFd was not open in the process.
		if processFd == processSocket {
			hostFds = append(hostFds, -1)
			continue
		}

		// We send one byte of data so that the message is not empty.
		_, _, errE = p.SysSendmsg(processSocket, []byte{0}, unix.UnixRights(processFd), 0)
		if errors.Is(errE, unix.EBADF) {
			hostFds = append(hostFds, -1)
			continue
		} else if errE != nil {
			return hostFds, errE
		}

		var hostFd int
		hostFd, errE = receiveFd(hostConnection)
		if errE != nil {
			return hostFds, errE
		}
		hostFds = append(hostFds, hostFd)
	}

	return hostFds, nil
}

// SetFd does a cross-process duplication of a file descriptor from this (host) process into the (attached) process.
//
// It passes hostFd over a unix domain socket from this process to the process and then uses dup3 syscall
// to set that file descriptor to processFd in the process (any previous processFd is closed by dup3).
// The socket uses an abstract address, so the process has to be in the same network namespace as this
// process. At the end it verifies that processFd refers to the same open file description as hostFd
// (or to the same file, see EqualFds).
//
// You should close hostFd afterwards if it is not needed anymore in this (host) process.
// Same for processFd in the (attached) process.
func (p *Process) SetFd(hostFd int, processFd int) (errE errors.E) { //nolint:nonamedreturns
	if !p.attached {
		return errors.WithDetails(ErrProcessNotAttached, "pid", p.Pid)
	}

	hostConnection, processSocket, errE := p.connect()
	if errE != nil {
		return errE
	}
	defer unix.Close(hostConnection) //nolint:errcheck
	socketOpen := true
	closeSocket := func() errors.E {
		if !socketOpen {
			return nil
		}
		socketOpen = false
		return p.SysClose(processSocket)
	}
	defer func() {
		errE = errors.Join(errE, closeSocket())
	}()

	// We send one byte of data so that the message is not empty.
	err := unix.Sendmsg(hostConnection, []byte{0}, unix.UnixRights(hostFd), nil, 0)
	if err != nil {
		errE = errors.WithMessage(err, "sendmsg")
		errors.Details(errE)["fd"] = hostFd
		return errE
	}

	control := make([]byte, controlSize)
	_, controln, recvflags, errE := p.SysRecvmsg(processSocket, make([]byte, 1), control, 0)
	if errE != nil {
		return errE
	}

	// We close the socket before setting processFd: if processFd was not open in the process, the socket
	// might have been given that number and closing the socket later would close processFd.
	errE = closeSocket()
	if errE != nil {
		return errE
	}

	fd, errE := parseReceivedFd(control[:controln], recvflags)
	if errE != nil {
		return errE
	}

	// The received file descriptor already has number processFd if processFd was not open in the process
	// and it was the lowest free file descriptor number. dup3 fails if both file descriptors are the same.
	if fd != processFd {
		errE = p.SysDup3(fd, processFd)
		errE = errors.Join(errE, p.SysClose(fd))
		if errE != nil {
			return errE
		}
	}

	equal, errE := equalFds(os.Getpid(), hostFd, p.Pid, processFd)
	if errE != nil {
		return errE
	}
	if !equal {
		return errors.WithDetails(
			ErrFdNotSet,
			"hostFd", hostFd,
			"processFd", processFd,
		)
	}

	return nil
}

// connect connects a new unix domain socket in the (attached) process to a unix domain socket listening
// in this (host) process. It returns the accepted connection in this process and the socket in the process.
func (p *Process) connect() (int, int, errors.E) {
	// File descriptors are passed over a connection between the processes instead of being duplicated with
	// pidfd_getfd because the default seccomp profile of Docker (and containerd) blocks pidfd_getfd without
	// CAP_SYS_PTRACE, even though it allows ptrace. See: https://github.com/moby/moby/issues/45622
	listener, address, errE := listenUnix()
	if errE != nil {
		return -1, -1, errE
	}
	defer unix.Close(listener) //nolint:errcheck

	// The socket is non-blocking so that connect fails instead of blocking (and with it this process waiting
	// for the process) if the listening socket is not accepting connections.
	processSocket, errE := p.SysSocket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if errE != nil {
		return -1, -1, errE
	}

	errE = p.SysConnectUnix(processSocket, address)
	if errE != nil {
		return -1, -1, errors.Join(errE, p.SysClose(processSocket))
	}

	hostConnection, errE := acceptFrom(listener, p.Pid)
	if errE != nil {
		return -1, -1, errors.Join(errE, p.SysClose(processSocket))
	}

	return hostConnection, processSocket, nil
}

// listenUnix returns a new non-blocking unix domain socket listening on a random abstract address
// and the address.
func listenUnix() (int, string, errors.E) {
	listener, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, "", errors.WithMessage(err, "socket")
	}

	// Address starting with @ is an abstract unix domain socket address.
	address := "@pcontrol-" + strconv.Itoa(os.Getpid()) + "-" + identifier.New().String()
	err = unix.Bind(listener, &unix.SockaddrUnix{Name: address})
	if err != nil {
		_ = unix.Close(listener)
		errE := errors.WithMessage(err, "bind")
		errors.Details(errE)["address"] = address
		return -1, "", errE
	}

	err = unix.Listen(listener, 1)
	if err != nil {
		_ = unix.Close(listener)
		errE := errors.WithMessage(err, "listen")
		errors.Details(errE)["address"] = address
		return -1, "", errE
	}

	return listener, address, nil
}

// acceptFrom accepts a pending connection to non-blocking listener from the process with PID pid.
//
// Pending connections from other processes are closed. If there is no pending connection from
// the process, ErrNoConnection is returned.
func acceptFrom(listener, pid int) (int, errors.E) {
	// Abstract unix domain socket addresses are visible in /proc/net/unix, so other processes
	// (in the same network namespace) can connect to the listening socket as well.
	for {
		connection, _, err := unix.Accept4(listener, unix.SOCK_CLOEXEC)
		if errors.Is(err, unix.EAGAIN) {
			return -1, errors.WithDetails(ErrNoConnection, "pid", pid)
		} else if err != nil {
			return -1, errors.WithMessage(err, "accept")
		}

		credentials, err := unix.GetsockoptUcred(connection, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			_ = unix.Close(connection)
			return -1, errors.WithMessage(err, "getsockopt peercred")
		}
		if int(credentials.Pid) == pid {
			return connection, nil
		}

		_ = unix.Close(connection)
	}
}

// receiveFd receives a file descriptor over connection. The file descriptor has the close-on-exec flag set.
func receiveFd(connection int) (int, errors.E) {
	control := make([]byte, controlSize)
	_, controln, flags, _, err := unix.Recvmsg(connection, make([]byte, 1), control, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return -1, errors.WithMessage(err, "recvmsg")
	}
	return parseReceivedFd(control[:controln], flags)
}

// parseReceivedFd returns the file descriptor in the control message received with recvmsg with flags.
func parseReceivedFd(control []byte, flags int) (int, errors.E) {
	if flags&unix.MSG_CTRUNC != 0 {
		return -1, errors.WithDetails(ErrUnexpectedControlMessage, "flags", flags)
	}

	cmsgs, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return -1, errors.WithMessage(err, "parse socket control message")
	}
	if len(cmsgs) != 1 {
		return -1, errors.WithDetails(ErrUnexpectedControlMessage, "messages", len(cmsgs))
	}

	fds, err := unix.ParseUnixRights(&cmsgs[0])
	if err != nil {
		return -1, errors.WithMessage(err, "parse unix rights")
	}
	if len(fds) != 1 {
		return -1, errors.WithDetails(ErrUnexpectedControlMessage, "fds", len(fds))
	}

	return fds[0], nil
}

func (p *Process) memorySize() uint64 {
	if p.MemorySize == 0 {
		return DefaultMemorySize
	}
	return p.MemorySize
}

// allocateMemory allocates private memory in the process. We use it as the working memory
// for payloads of system calls.
func (p *Process) allocateMemory() (uint64, errors.E) {
	address, errE := p.syscall(unix.SYS_MMAP, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		fd := -1
		return nil, [6]uint64{
			0,                                     // addr.
			p.memorySize(),                        // length.
			unix.PROT_READ | unix.PROT_WRITE,      // prot.
			unix.MAP_PRIVATE | unix.MAP_ANONYMOUS, // flags.
			uint64(fd),                            //nolint:gosec // fd.
			0,                                     // offset.
		}, nil
	})
	if errE == nil && address == 0 {
		errE = errors.New("invalid result")
	}
	return address, errors.WithMessage(errE, "allocate memory")
}

// freeMemory frees the private memory in the process.
func (p *Process) freeMemory() errors.E {
	_, errE := p.syscall(unix.SYS_MUNMAP, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		return nil, [6]uint64{
			p.memoryAddress, // addr.
			p.memorySize(),  // length.
		}, nil
	})
	return errors.WithMessage(errE, "free memory")
}

// seizeThreads seizes and stops all threads of the process, the main thread first.
func (p *Process) seizeThreads() errors.E {
	errE := p.seizeThread(p.Pid)
	if errE != nil {
		return errE
	}
	p.threads = []int{p.Pid}

	var tids []int
	for range seizeAttempts {
		tids, errE = listThreads(p.Pid)
		if errE != nil {
			return errE
		}

		seizing := 0
		for _, tid := range tids {
			if slices.Contains(p.threads, tid) {
				continue
			}

			seizing++
			errE = p.seizeThread(tid)
			if errors.Is(errE, errThreadExited) || errors.Is(errE, unix.ESRCH) {
				// The thread exited after it was listed, so the next pass does not list it anymore.
				continue
			} else if errE != nil {
				return errE
			}
			p.threads = append(p.threads, tid)
		}

		if seizing == 0 {
			return nil
		}
	}

	return errors.WithDetails(ErrThreadsKeepAppearing, "attempts", seizeAttempts)
}

// seizeThread seizes and stops the thread with TID tid.
func (p *Process) seizeThread(tid int) errors.E {
	err := unix.PtraceSeize(tid)
	if err != nil {
		errE := errors.WithMessage(err, "ptrace seize")
		errors.Details(errE)["tid"] = tid
		return errE
	}

	// We stop the thread right after seizing it, so that it cannot change while we inspect it.
	err = unix.PtraceInterrupt(tid)
	if err != nil {
		errE := errors.WithMessage(err, "ptrace interrupt")
		errors.Details(errE)["tid"] = tid
		return errors.Join(errE, detachThread(tid))
	}

	errE := p.waitSeized(tid)
	if errors.Is(errE, errThreadExited) {
		return errE
	} else if errE != nil {
		return errors.Join(errE, detachThread(tid))
	}

	return nil
}

// waitSeized waits for the thread with TID tid to stop after it has been seized and interrupted.
//
// If the thread is stopped by job control (or has a stop signal pending), the stop is skipped and
// p.stopSignal is set so that the process is stopped again when detaching.
func (p *Process) waitSeized(tid int) errors.E {
	for {
		status, errE := waitThread(tid)
		if errE != nil {
			return errE
		}
		if status.Exited() || status.Signaled() {
			return errors.WithDetails(
				errThreadExited,
				"tid", tid,
				"exitStatus", status.ExitStatus(),
				"signal", int(status.Signal()),
			)
		}
		if !status.Stopped() {
			return errors.WithDetails(ErrUnexpectedWaitStatus, "tid", tid, "status", uint32(status))
		}

		stopSignal := status.StopSignal()
		if ptraceEvent(status) != unix.PTRACE_EVENT_STOP {
			// The thread stopped because of a signal and not because of the interrupt.
			// We let the thread handle the signal and wait again.
			err := unix.PtraceCont(tid, int(stopSignal))
			if err != nil {
				errE = errors.WithMessage(err, "ptrace cont")
				errors.Details(errE)["tid"] = tid
				errors.Details(errE)["signal"] = int(stopSignal)
				return errE
			}
			continue
		}

		status2, errE := readTaskStatus(tid)
		if errE != nil {
			return errE
		}

		// SIGTRAP is not blocked while running system calls (see syscallSigmask),
		// so a pending SIGTRAP would interrupt them.
		if tid == p.Pid && (status2.SigPnd|status2.ShdPnd)&signalMask(unix.SIGTRAP) != 0 {
			return errors.WithDetails(ErrPendingSIGTRAP, "tid", tid)
		}

		// The thread is stopped by job control or has stop signals pending. In both cases it stops again once
		// continued, so we continue it once for every such stop. Because the thread has been interrupted,
		// it stops after the last one because of the interrupt.
		stops := 0
		if status2.SigPnd&signalMask(unix.SIGSTOP) != 0 {
			stops++
		}
		if status2.ShdPnd&signalMask(unix.SIGSTOP) != 0 {
			stops++
		}
		if status2.SigPnd&^status2.SigBlk&signalMask(unix.SIGTSTP) != 0 {
			stops++
		}
		if status2.ShdPnd&^status2.SigBlk&signalMask(unix.SIGTSTP) != 0 {
			stops++
		}
		if isStopSignal(stopSignal) {
			stops++
		}

		if stops > 0 {
			if !isStopSignal(stopSignal) {
				stopSignal = unix.SIGSTOP
			}
			errE = skipStops(tid, stops)
			if errE != nil {
				// We send the stop signal again to restore the state of the process.
				_ = unix.Kill(p.Pid, stopSignal)
				return errE
			}
			p.stopSignal = stopSignal
			return nil
		}

		if stopSignal != unix.SIGTRAP {
			return errors.WithDetails(ErrUnexpectedWaitStatus, "tid", tid, "stopSignal", int(stopSignal))
		}

		return nil
	}
}

// skipStops continues the thread with TID tid stops times, each time waiting for it to stop again.
func skipStops(tid, stops int) errors.E {
	for range stops {
		err := unix.PtraceCont(tid, 0)
		if err != nil {
			errE := errors.WithMessage(err, "ptrace cont")
			errors.Details(errE)["tid"] = tid
			return errE
		}

		status, errE := waitThread(tid)
		if errE != nil {
			return errE
		}
		if !status.Stopped() {
			return errors.WithDetails(ErrUnexpectedWaitStatus, "tid", tid, "status", uint32(status))
		}
	}
	return nil
}

// detachThreads detaches from all seized threads of the process. If p.stopSignal is set,
// the signal is first sent to the process, so that the process stops once detached.
func (p *Process) detachThreads() errors.E {
	var errE errors.E
	if p.stopSignal != 0 && len(p.threads) > 0 {
		err := unix.Kill(p.Pid, p.stopSignal)
		if err != nil {
			errE = errors.WithMessage(err, "kill")
			errors.Details(errE)["signal"] = int(p.stopSignal)
		}
	}
	for _, tid := range p.threads {
		errE = errors.Join(errE, detachThread(tid))
	}
	p.threads = nil
	p.stopSignal = 0
	return errE
}

// detachThread detaches from the thread with TID tid.
func detachThread(tid int) errors.E {
	err := unix.PtraceDetach(tid)
	if err != nil {
		errE := errors.WithMessage(err, "ptrace detach")
		errors.Details(errE)["tid"] = tid
		return errE
	}
	return nil
}

// prepareMainThread prepares the main thread of the process to run system calls: it suspends seccomp
// filters of the thread (if possible), aborts its active rseq critical section, and saves its registers
// and signal mask.
func (p *Process) prepareMainThread() errors.E {
	status, errE := readTaskStatus(p.Pid)
	if errE != nil {
		return errE
	}

	if status.Seccomp != 0 {
		err := unix.PtraceSetOptions(p.Pid, unix.PTRACE_O_SUSPEND_SECCOMP)
		// Suspending seccomp filters requires CAP_SYS_ADMIN in the initial user namespace and that this
		// process itself is not using seccomp, which is often not the case inside containers. We continue
		// and system calls then run under seccomp filters of the process.
		if err != nil && p.LogWarnf != nil {
			p.LogWarnf("unable to suspend seccomp filters of PID %d: %s", p.Pid, err)
		}
	}

	regs, errE := getProcessRegs(p.Pid)
	if errE != nil {
		return errE
	}

	errE = p.abortRseq(&regs)
	if errE != nil {
		return errE
	}

	sigmask, errE := ptraceGetSigmask(p.Pid)
	if errE != nil {
		return errE
	}

	p.regs = regs
	p.sigmask = sigmask

	return nil
}

// abortRseq aborts an active rseq critical section of the main thread of the process: if the instruction
// pointer in regs is inside the critical section, it is set to the abort handler of the critical section
// (in regs and in the thread), and the active critical section is cleared.
func (p *Process) abortRseq(regs *processRegs) errors.E {
	// Running a system call resumes the thread with our registers, for which the kernel only clears the active
	// critical section. Once the original registers are restored, the thread would then continue the critical
	// section instead of aborting it, as required by rseq after the thread has been interrupted.
	config, errE := ptraceGetRseqConfiguration(p.Pid)
	if errors.Is(errE, unix.EIO) {
		// The kernel does not support rseq or reporting the rseq configuration (before Linux 5.13).
		return nil
	} else if errE != nil {
		return errE
	}
	if config.Flags != 0 {
		return errors.WithDetails(ErrUnsupportedRseq, "flags", config.Flags)
	}
	if config.RseqAbiPointer == 0 {
		return nil
	}

	rseqCsAddress := uintptr(config.RseqAbiPointer + rseqCsOffset)
	var csPointer uint64
	data, errE := p.readData(rseqCsAddress, binary.Size(csPointer))
	if errE != nil {
		return errE
	}
	csPointer = nativeEndian.Uint64(data)
	if csPointer == 0 {
		return nil
	}

	var cs rseqCs
	data, errE = p.readData(uintptr(csPointer), binary.Size(cs))
	if errE != nil {
		return errE
	}
	_, err := binary.Decode(data, nativeEndian, &cs)
	if err != nil {
		return errors.WithStack(err)
	}
	if cs.Version != 0 {
		return errors.WithDetails(ErrUnsupportedRseq, "version", cs.Version)
	}

	if getProcessPC(regs)-cs.StartIP < cs.PostCommitOffset {
		setProcessPC(regs, cs.AbortIP)
		errE = setProcessRegs(p.Pid, regs)
		if errE != nil {
			return errE
		}
	}

	return p.writeData(rseqCsAddress, make([]byte, binary.Size(csPointer)))
}

// findExecutableMemory returns the start address of the first executable memory mapping of the process.
func findExecutableMemory(pid int) (uint64, errors.E) {
	path := "/proc/" + strconv.Itoa(pid) + "/maps"
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		errE := errors.WithMessage(err, "read maps")
		errors.Details(errE)["path"] = path
		return 0, errE
	}

	for line := range strings.Lines(string(data)) {
		// Fields are address range, permissions, offset, device, inode, and an optional path.
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[1]) < 3 || fields[1][2] != 'x' {
			continue
		}
		// The vsyscall page is emulated by the kernel.
		if len(fields) >= 6 && fields[5] == "[vsyscall]" {
			continue
		}

		start, _, _ := strings.Cut(fields[0], "-")
		address, err := strconv.ParseUint(start, 16, 64)
		if err != nil {
			errE := errors.WithMessage(err, "parse maps")
			errors.Details(errE)["path"] = path
			errors.Details(errE)["line"] = line
			return 0, errE
		}
		return address, nil
	}

	return 0, errors.WithDetails(ErrNoExecutableMemory, "pid", pid)
}

// listThreads returns TIDs of all threads of the process with PID pid.
func listThreads(pid int) ([]int, errors.E) {
	path := "/proc/" + strconv.Itoa(pid) + "/task"
	entries, err := os.ReadDir(path)
	if err != nil {
		errE := errors.WithMessage(err, "read tasks")
		errors.Details(errE)["path"] = path
		return nil, errE
	}

	tids := make([]int, 0, len(entries))
	for _, entry := range entries {
		tid, err := strconv.Atoi(entry.Name())
		if err != nil {
			errE := errors.WithMessage(err, "parse task")
			errors.Details(errE)["path"] = path
			errors.Details(errE)["task"] = entry.Name()
			return nil, errE
		}
		tids = append(tids, tid)
	}
	return tids, nil
}

// readTaskStatus reads /proc/<tid>/status of the thread with TID tid.
func readTaskStatus(tid int) (taskStatus, errors.E) {
	var status taskStatus
	path := "/proc/" + strconv.Itoa(tid) + "/status"
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		errE := errors.WithMessage(err, "read status")
		errors.Details(errE)["path"] = path
		return status, errE
	}

	for line := range strings.Lines(string(data)) {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		var parseErr error
		switch key {
		case "Seccomp":
			status.Seccomp, parseErr = strconv.Atoi(value)
		case "SigPnd":
			status.SigPnd, parseErr = strconv.ParseUint(value, 16, 64)
		case "ShdPnd":
			status.ShdPnd, parseErr = strconv.ParseUint(value, 16, 64)
		case "SigBlk":
			status.SigBlk, parseErr = strconv.ParseUint(value, 16, 64)
		}
		if parseErr != nil {
			errE := errors.WithMessage(parseErr, "parse status")
			errors.Details(errE)["path"] = path
			errors.Details(errE)["line"] = line
			return status, errE
		}
	}

	return status, nil
}

// waitThread waits for a state change of the thread with TID tid.
func waitThread(tid int) (unix.WaitStatus, errors.E) {
	var status unix.WaitStatus
	for {
		_, err := unix.Wait4(tid, &status, unix.WALL, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		} else if err != nil {
			errE := errors.WithMessage(err, "wait4")
			errors.Details(errE)["tid"] = tid
			return status, errE
		}
		return status, nil
	}
}

// ptraceEvent returns the ptrace event of a stopped wait status, or 0 for a stop because of a signal.
func ptraceEvent(status unix.WaitStatus) int {
	return int(status >> 16) //nolint:mnd
}

// isStopSignal returns true for job control stop signals which we send again when detaching.
func isStopSignal(signal unix.Signal) bool {
	return signal == unix.SIGSTOP || signal == unix.SIGTSTP
}

// SysGetpid invokes getpid syscall in the (attached) process.
func (p *Process) SysGetpid() (int, errors.E) {
	pid, err := p.doSyscall(unix.SYS_GETPID, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		return nil, [6]uint64{}, nil
	})
	return int(pid), errors.WithMessage(err, "sys getpid") //nolint:gosec
}

// SysSocket invokes socket syscall in the (attached) process.
func (p *Process) SysSocket(domain, typ, proto int) (int, errors.E) {
	fd, err := p.doSyscall(unix.SYS_SOCKET, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		return nil, [6]uint64{
			uint64(domain), //nolint:gosec // domain.
			uint64(typ),    //nolint:gosec // type.
			uint64(proto),  //nolint:gosec // protocol.
		}, nil
	})
	return int(fd), errors.WithMessage(err, "sys socket") //nolint:gosec
}

// SysClose invokes close syscall in the (attached) process.
func (p *Process) SysClose(fd int) errors.E {
	_, err := p.doSyscall(unix.SYS_CLOSE, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		return nil, [6]uint64{
			uint64(fd), //nolint:gosec // fd.
		}, nil
	})
	return errors.WithMessage(err, "sys close")
}

// SysListen invokes listen syscall in the (attached) process.
func (p *Process) SysListen(fd, backlog int) errors.E {
	_, err := p.doSyscall(unix.SYS_LISTEN, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		return nil, [6]uint64{
			uint64(fd),      //nolint:gosec // sockfd.
			uint64(backlog), //nolint:gosec // backlog.
		}, nil
	})
	return errors.WithMessage(err, "sys listen")
}

// SysAccept invokes accept syscall in the (attached) process.
func (p *Process) SysAccept(fd, flags int) (int, errors.E) {
	connFd, err := p.doSyscall(unix.SYS_ACCEPT4, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		return nil, [6]uint64{
			uint64(fd),    //nolint:gosec // sockfd.
			0,             // addr.
			0,             // addrlen.
			uint64(flags), //nolint:gosec // flags.
		}, nil
	})
	return int(connFd), errors.WithMessage(err, "sys accept") //nolint:gosec
}

// SysDup3 invokes dup3 syscall in the (attached) process.
func (p *Process) SysDup3(oldFd, newFd int) errors.E {
	_, err := p.doSyscall(unix.SYS_DUP3, func(_ uint64) ([]byte, [6]uint64, errors.E) {
		return nil, [6]uint64{
			uint64(oldFd), //nolint:gosec // oldfd.
			uint64(newFd), //nolint:gosec // newfd.
			0,             // flags.
		}, nil
	})
	return errors.WithMessage(err, "sys dup3")
}

// SysConnectUnix invokes connect syscall in the (attached) process for AF_UNIX socket path.
//
// If path starts with @, it is replaced with null character to connect to an abstract unix domain socket.
func (p *Process) SysConnectUnix(fd int, path string) errors.E {
	return p.connectOrBindUnix(unix.SYS_CONNECT, "connect", fd, path)
}

// SysBindUnix invokes bind syscall in the (attached) process for AF_UNIX socket path.
//
// If path starts with @, it is replaced with null character to bind to an abstract unix domain socket.
func (p *Process) SysBindUnix(fd int, path string) errors.E {
	return p.connectOrBindUnix(unix.SYS_BIND, "bind", fd, path)
}

// Both connect and bind system calls accept the same arguments, so we have one method for both.
func (p *Process) connectOrBindUnix(call int, name string, fd int, path string) errors.E {
	_, err := p.doSyscall(call, func(start uint64) ([]byte, [6]uint64, errors.E) {
		if path == "" {
			return nil, [6]uint64{}, errors.WithDetails(ErrInvalidPath, "path", path)
		}
		buf := new(bytes.Buffer)
		// We build unix.RawSockaddrUnix in the buffer.
		// Family field.
		err := binary.Write(buf, nativeEndian, uint16(unix.AF_UNIX))
		if err != nil {
			return nil, [6]uint64{}, errors.WithStack(err)
		}
		pathBytes := []byte(path)
		abstract := false
		// If it starts with @, it is an abstract unix domain socket.
		// We change @ to a null character.
		switch pathBytes[0] {
		case '@':
			pathBytes[0] = 0
			abstract = true
		case 0:
			abstract = true
		}
		// Path field.
		err = binary.Write(buf, nativeEndian, pathBytes)
		if err != nil {
			return nil, [6]uint64{}, errors.WithStack(err)
		}
		if !abstract {
			// If not abstract, then write a null character.
			err = binary.Write(buf, nativeEndian, uint8(0))
			if err != nil {
				return nil, [6]uint64{}, errors.WithStack(err)
			}
		}
		if uint64(buf.Len()) > uint64(unsafe.Sizeof(unix.RawSockaddrUnix{})) { //nolint:exhaustruct,gosec
			return nil, [6]uint64{}, errors.WithDetails(ErrInvalidPath, "path", path)
		}
		payload := buf.Bytes()
		return payload, [6]uint64{
			uint64(fd),           //nolint:gosec // sockfd.
			start,                // addr.
			uint64(len(payload)), // addrlen.
		}, nil
	})
	return errors.WithMessagef(err, "sys %s unix", name)
}

// SysSendmsg invokes sendmsg syscall in the (attached) process.
func (p *Process) SysSendmsg(fd int, iov, control []byte, flags int) (int, int, errors.E) {
	var payload []byte
	res, err := p.doSyscall(unix.SYS_SENDMSG, func(start uint64) ([]byte, [6]uint64, errors.E) {
		offset, pl, err := newMsghdr(start, iov, control)
		if err != nil {
			return nil, [6]uint64{}, err
		}
		payload = pl
		return payload, [6]uint64{
			uint64(fd),     //nolint:gosec // sockfd.
			start + offset, // msg.
			uint64(flags),  //nolint:gosec // flags.
		}, nil
	})
	if err != nil {
		return int(res), 0, errors.WithMessage(err, "sys sendmsg") //nolint:gosec
	}
	return int(res), len(control), nil //nolint:gosec
}

// SysRecvmsg invokes recvmsg syscall in the (attached) process.
//
//nolint:mnd
func (p *Process) SysRecvmsg(fd int, iov, control []byte, flags int) (int, int, int, errors.E) {
	var payload []byte
	res, errE := p.doSyscall(unix.SYS_RECVMSG, func(start uint64) ([]byte, [6]uint64, errors.E) {
		offset, pl, err := newMsghdr(start, iov, control)
		if err != nil {
			return nil, [6]uint64{}, err
		}
		payload = pl
		return payload, [6]uint64{
			uint64(fd),     //nolint:gosec // sockfd.
			start + offset, // msg.
			uint64(flags),  //nolint:gosec // flags.
		}, nil
	})
	if errE != nil {
		return int(res), 0, 0, errors.WithMessage(errE, "sys recvmsg") //nolint:gosec
	}
	buf := bytes.NewReader(payload)
	err := binary.Read(buf, nativeEndian, iov) // unix.Iovec.Base.
	if err != nil {
		return int(res), 0, 0, errors.WithMessage(err, "sys recvmsg") //nolint:gosec
	}
	err = binary.Read(buf, nativeEndian, control) // unix.Msghdr.Control.
	if err != nil {
		return int(res), 0, 0, errors.WithMessage(err, "sys recvmsg") //nolint:gosec
	}
	_, _ = io.CopyN(io.Discard, buf, 8) // unix.Iovec.Base field.
	_, _ = io.CopyN(io.Discard, buf, 8) // unix.Iovec.Len field.
	_, _ = io.CopyN(io.Discard, buf, 8) // Name field.
	_, _ = io.CopyN(io.Discard, buf, 4) // Namelen field.
	_, _ = io.CopyN(io.Discard, buf, 4) // Pad_cgo_0 field.
	_, _ = io.CopyN(io.Discard, buf, 8) // Iov field.
	_, _ = io.CopyN(io.Discard, buf, 8) // Iovlen field.
	_, _ = io.CopyN(io.Discard, buf, 8) // Control field.
	var controln uint64
	err = binary.Read(buf, nativeEndian, &controln) // Controllen field.
	if err != nil {
		return int(res), 0, 0, errors.WithMessage(err, "sys recvmsg") //nolint:gosec
	}
	var recvflags int32
	err = binary.Read(buf, nativeEndian, &recvflags) // Flags field.
	if err != nil {
		return int(res), 0, 0, errors.WithMessage(err, "sys recvmsg") //nolint:gosec
	}
	return int(res), int(controln), int(recvflags), nil //nolint:gosec
}

// doSyscall runs a system call in the main thread of the attached process.
func (p *Process) doSyscall(call int, args func(start uint64) ([]byte, [6]uint64, errors.E)) (uint64, errors.E) {
	if !p.attached {
		return errorReturn, errors.WithDetails(ErrProcessNotAttached, "pid", p.Pid)
	}
	return p.syscall(call, args)
}

// syscall runs a system call in the main thread of the process and returns its result.
//
// The payload returned from args is written to the private working memory at start (the address
// passed to args) before the system call and read back into the payload after it.
// If the system call fails, errorReturn is returned with errno as error.
func (p *Process) syscall(call int, args func(start uint64) ([]byte, [6]uint64, errors.E)) (uint64, errors.E) {
	payload, arguments, errE := args(p.memoryAddress)
	if errE != nil {
		errors.Details(errE)["call"] = call
		return errorReturn, errE
	}

	if len(payload) > 0 {
		// Private working memory is not available while it is being allocated.
		available := uint64(0)
		if p.memoryAddress != 0 {
			available = p.memorySize()
		}
		if uint64(len(payload)) > available {
			return errorReturn, errors.WithDetails(
				ErrOutOfMemory,
				"call", call,
				"payload", len(payload),
				"available", available,
			)
		}

		errE = p.writeData(uintptr(p.memoryAddress), payload)
		if errE != nil {
			errors.Details(errE)["call"] = call
			return errorReturn, errE
		}
	}

	result, errE := p.executeSyscall(call, arguments)
	if errE != nil {
		errors.Details(errE)["call"] = call
		return errorReturn, errE
	}

	if r := int64(result); r < 0 && r >= -maxErrno { //nolint:gosec
		return errorReturn, errors.WithDetails(
			unix.Errno(-r),
			"call", call,
		)
	}

	if len(payload) > 0 {
		var newPayload []byte
		newPayload, errE = p.readData(uintptr(p.memoryAddress), len(payload))
		if errE != nil {
			errors.Details(errE)["call"] = call
			return errorReturn, errE
		}
		copy(payload, newPayload)
	}

	return result, nil
}

// executeSyscall runs the system call with number call and arguments args in the main thread
// of the process and returns the result register.
//
// The syscall instruction is temporarily written at p.syscallAddress and the original code is restored
// afterwards. This is safe because all threads of the process are stopped.
func (p *Process) executeSyscall(call int, args [6]uint64) (result uint64, errE errors.E) { //nolint:nonamedreturns
	originalCode, errE := p.readData(uintptr(p.syscallAddress), len(syscallInstruction))
	if errE != nil {
		return errorReturn, errE
	}
	defer func() {
		errE = errors.Join(errE, p.writeData(uintptr(p.syscallAddress), originalCode))
	}()

	errE = p.writeData(uintptr(p.syscallAddress), syscallInstruction[:])
	if errE != nil {
		return errorReturn, errE
	}

	regs := newSyscallRegs(&p.regs, p.syscallAddress, call, args)
	errE = p.run(&regs)
	if errE != nil {
		return errorReturn, errE
	}

	return getSyscallResultReg(&regs), nil
}

// run runs the main thread of the process with registers regs until it reaches a breakpoint and updates regs
// to registers at the breakpoint. Afterwards, the original registers and signal mask of the thread are restored.
func (p *Process) run(regs *processRegs) (errE errors.E) { //nolint:nonamedreturns
	// No signal handler should run while the thread runs with our registers.
	errE = ptraceSetSigmask(p.Pid, syscallSigmask)
	if errE != nil {
		return errE
	}
	defer func() {
		errE = errors.Join(errE, p.restoreMainThread())
	}()

	errE = setProcessRegs(p.Pid, regs)
	if errE != nil {
		return errE
	}

	err := unix.PtraceCont(p.Pid, 0)
	if err != nil {
		return errors.WithMessage(err, "ptrace cont")
	}

	errE = p.waitBreakpoint()
	if errE != nil {
		return errE
	}

	*regs, errE = getProcessRegs(p.Pid)
	return errE
}

// waitBreakpoint waits for the main thread of the process to reach the breakpoint.
//
// If the thread stops because of SIGSTOP (which cannot be blocked), the signal is suppressed so that
// the thread continues to the breakpoint, and p.stopSignal is set so that the process is stopped again
// when detaching. Any other stop is an error.
func (p *Process) waitBreakpoint() errors.E {
	for {
		status, errE := waitThread(p.Pid)
		if errE != nil {
			return errE
		}
		if !status.Stopped() {
			return errors.WithDetails(
				ErrUnexpectedWaitStatus,
				"exitStatus", status.ExitStatus(),
				"signal", int(status.Signal()),
			)
		}

		stopSignal := status.StopSignal()
		if stopSignal == unix.SIGSTOP {
			p.stopSignal = unix.SIGSTOP
			err := unix.PtraceCont(p.Pid, 0)
			if err != nil {
				return errors.WithMessage(err, "ptrace cont")
			}
			continue
		}

		if stopSignal == unix.SIGTRAP && ptraceEvent(status) == 0 {
			var info unix.Siginfo
			info, errE = ptraceGetSiginfo(p.Pid)
			if errE != nil {
				return errE
			}
			if info.Code == breakpointSiCode {
				return nil
			}
		}

		return errors.WithDetails(
			ErrUnexpectedWaitStatus,
			"stopSignal", int(stopSignal),
			"event", ptraceEvent(status),
		)
	}
}

// restoreMainThread restores the original registers and signal mask of the main thread of the process.
func (p *Process) restoreMainThread() errors.E {
	errE := setProcessRegs(p.Pid, &p.regs)
	return errors.Join(errE, ptraceSetSigmask(p.Pid, p.sigmask))
}

// Syscall invokes a syscall with given arguments and returns its return value.
//
// Arguments are returned from the args callback and can be provided through a byte slice or through
// 6 uint64 arguments. The byte slice is copied to the (attached) process memory (into allocated
// private working memory) at start and you can then reference that memory through 6 uint64 arguments.
// After the syscall returns, the memory is copied back into the byte slice.
//
// Return value is -1 on error and a corresponding errno value is returned as error.
func (p *Process) Syscall(call int, args func(start uint64) ([]byte, [6]uint64, errors.E)) (uint64, errors.E) {
	return p.doSyscall(call, args)
}

// Read from the memory of the process.
func (p *Process) readData(address uintptr, length int) ([]byte, errors.E) {
	data := make([]byte, length)
	n, err := unix.PtracePeekData(p.Pid, address, data)
	if err != nil {
		return nil, errors.WithMessage(err, "ptrace peekdata")
	}
	if n != length {
		return nil, errors.WithDetails(
			ErrUnexpectedRead,
			"expected", length,
			"read", n,
		)
	}
	return data, nil
}

// Write into the memory of the process.
func (p *Process) writeData(address uintptr, data []byte) errors.E {
	n, err := unix.PtracePokeData(p.Pid, address, data)
	if err != nil {
		return errors.WithMessage(err, "ptrace pokedata")
	}
	if n != len(data) {
		return errors.WithDetails(
			ErrUnexpectedWrite,
			"expected", len(data),
			"written", n,
		)
	}
	return nil
}

// EqualFds returns true if both file descriptors (of this process) refer to the same open file description.
//
// This is the case when one file descriptor is a duplicate of the other, e.g., made with dup, inherited
// from a parent process, or duplicated from another process with GetFds. It uses kcmp.
//
// If kcmp is not permitted (e.g., by the default seccomp profile of Docker without CAP_SYS_PTRACE, see
// https://github.com/moby/moby/issues/45621) or not available, it compares device and inode numbers of
// files instead, so it returns true also for different open file descriptions of the same file.
func EqualFds(fd1, fd2 int) (bool, errors.E) {
	pid := os.Getpid()
	return equalFds(pid, fd1, pid, fd2)
}

// equalFds returns true if file descriptor fd1 in the process with PID pid1 and file descriptor fd2
// in the process with PID pid2 refer to the same open file description. If kcmp is not permitted or
// not available, it returns true if they refer to the same file.
func equalFds(pid1, fd1, pid2, fd2 int) (bool, errors.E) {
	equal, errE := kcmpFile(pid1, fd1, pid2, fd2)
	// The default seccomp profile of Docker (and containerd) blocks kcmp without CAP_SYS_PTRACE, even
	// though it allows ptrace. See: https://github.com/moby/moby/issues/45621
	if errors.Is(errE, unix.EPERM) || errors.Is(errE, unix.ENOSYS) {
		return sameFile(pid1, fd1, pid2, fd2)
	}
	return equal, errE
}

// sameFile returns true if file descriptor fd1 in the process with PID pid1 and file descriptor fd2
// in the process with PID pid2 refer to the same file.
func sameFile(pid1, fd1, pid2, fd2 int) (bool, errors.E) {
	stat1, errE := statFd(pid1, fd1)
	if errE != nil {
		return false, errE
	}
	stat2, errE := statFd(pid2, fd2)
	if errE != nil {
		return false, errE
	}
	return stat1.Dev == stat2.Dev && stat1.Ino == stat2.Ino && stat1.Rdev == stat2.Rdev, nil
}

// statFd returns the status of the file which file descriptor fd in the process with PID pid refers to.
func statFd(pid, fd int) (unix.Stat_t, errors.E) {
	var stat unix.Stat_t
	if pid == os.Getpid() {
		err := unix.Fstat(fd, &stat)
		if err != nil {
			errE := errors.WithMessage(err, "fstat")
			errors.Details(errE)["fd"] = fd
			return stat, errE
		}
		return stat, nil
	}

	path := "/proc/" + strconv.Itoa(pid) + "/fd/" + strconv.Itoa(fd)
	err := unix.Stat(path, &stat)
	if err != nil {
		errE := errors.WithMessage(err, "stat")
		errors.Details(errE)["path"] = path
		return stat, errE
	}
	return stat, nil
}
