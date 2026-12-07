package pcontrol_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"gitlab.com/tozd/go/pcontrol"
)

// When this environment variable is set, the test binary runs as a busy multi-threaded process.
const busyEnv = "PCONTROL_TEST_BUSY"

// Number of pairs of goroutines exchanging values in the busy process.
const busyPairs = 8

func TestMain(m *testing.M) {
	if os.Getenv(busyEnv) != "" {
		busy()
	}
	os.Exit(m.Run())
}

// busy keeps many threads busy and never returns.
func busy() {
	runtime.GOMAXPROCS(busyPairs)
	for range busyPairs {
		a, b := make(chan int), make(chan int)
		go func() {
			for v := range a {
				b <- v
			}
		}()
		go func() {
			for {
				a <- 1
				<-b
			}
		}()
	}
	select {}
}

// readState returns the state field of /proc/<pid>/stat (or /proc/<pid>/task/<tid>/stat) file at path.
func readState(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return "", err //nolint:wrapcheck
	}
	// The state follows the command name, which is in parentheses and can contain spaces.
	fields := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
	if len(fields) == 0 {
		return "", io.ErrUnexpectedEOF
	}
	return fields[0], nil
}

// threadStates returns states of all threads of the process with PID pid.
func threadStates(t *testing.T, pid int) map[int]string {
	t.Helper()

	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	require.NoError(t, err)
	states := map[int]string{}
	for _, entry := range entries {
		tid, err := strconv.Atoi(entry.Name())
		require.NoError(t, err)
		state, err := readState(fmt.Sprintf("/proc/%d/task/%d/stat", pid, tid))
		require.NoError(t, err)
		states[tid] = state
	}
	return states
}

// requireStopped requires that the process with PID pid becomes and stays stopped by job control.
func requireStopped(t *testing.T, pid int) {
	t.Helper()

	path := fmt.Sprintf("/proc/%d/stat", pid)
	stopped := func() bool {
		state, err := readState(path)
		return err == nil && state == "T"
	}
	require.Eventually(t, stopped, 5*time.Second, 10*time.Millisecond)
	require.Never(t, func() bool { return !stopped() }, 200*time.Millisecond, 10*time.Millisecond)
}

// waitBlockedInRead waits until the process with PID pid is blocked in the read system call,
// i.e., it has started and is waiting for input.
func waitBlockedInRead(t *testing.T, pid int) {
	t.Helper()

	path := fmt.Sprintf("/proc/%d/syscall", pid)
	read := strconv.Itoa(unix.SYS_READ)
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(path) //nolint:gosec
		if err != nil {
			return false
		}
		fields := strings.Fields(string(data))
		return len(fields) > 0 && fields[0] == read
	}, 5*time.Second, 10*time.Millisecond)
}

// startSleep starts a process which sleeps until it is killed.
func startSleep(t *testing.T) *exec.Cmd {
	t.Helper()

	cmd := exec.Command("/bin/sleep", "infinity") //nolint:noctx
	e := cmd.Start()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return cmd
}

func TestNewMsghdr(t *testing.T) {
	t.Parallel()

	iov := []byte{1, 2, 3}
	control := []byte{4, 5, 6}
	offset, data, err := pcontrol.TestingNewMsghdr(42, iov, control)
	require.NoError(t, err, "% -+#.1v", err)
	assert.Equal(t, uint64(22), offset)
	assert.Equal(t, []byte{
		0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x2a, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x3, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x30, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2d, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x3, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0,
	}, data)
}

func TestSysGetpid(t *testing.T) {
	t.Parallel()

	cmd := startSleep(t)

	p := pcontrol.Process{
		Pid: cmd.Process.Pid,
	}
	err := p.Attach()
	require.NoError(t, err, "% -+#.1v", err)
	t.Cleanup(func() {
		errE := p.Detach()
		require.NoError(t, errE, "% -+#.1v", errE)
	})

	pid, err := p.SysGetpid()
	require.NoError(t, err, "% -+#.1v", err)
	assert.Equal(t, cmd.Process.Pid, pid)
}

func ExampleProcess_SysGetpid() {
	cmd := exec.Command("/bin/sleep", "infinity") //nolint:noctx
	e := cmd.Start()
	if e != nil {
		panic(e)
	}
	defer cmd.Process.Wait() //nolint:errcheck
	defer cmd.Process.Kill() //nolint:errcheck

	p := pcontrol.Process{
		Pid: cmd.Process.Pid,
	}
	err := p.Attach()
	if err != nil {
		panic(err)
	}
	defer func() {
		err = p.Detach()
		if err != nil {
			panic(err)
		}
	}()

	pid, err := p.SysGetpid()
	if err != nil {
		panic(err)
	}
	fmt.Println(cmd.Process.Pid == pid)
	// Output: true
}

func TestNotAttached(t *testing.T) {
	t.Parallel()

	p := pcontrol.Process{
		Pid: os.Getpid(),
	}

	_, errE := p.SysGetpid()
	require.EqualError(t, errE, "sys getpid: process not attached")

	errE = p.SetFd(0, 0)
	require.EqualError(t, errE, "process not attached")

	_, errE = p.GetFds([]int{0})
	require.EqualError(t, errE, "process not attached")

	errE = p.Detach()
	require.EqualError(t, errE, "process not attached")
}

func TestInvalidPath(t *testing.T) {
	t.Parallel()

	cmd := startSleep(t)

	p := pcontrol.Process{
		Pid: cmd.Process.Pid,
	}
	errE := p.Attach()
	require.NoError(t, errE, "% -+#.1v", errE)
	t.Cleanup(func() {
		err := p.Detach()
		require.NoError(t, err, "% -+#.1v", err)
	})

	errE = p.SysBindUnix(0, "")
	require.EqualError(t, errE, "sys bind unix: invalid unix socket path")

	errE = p.SysConnectUnix(0, strings.Repeat("a", 200))
	require.EqualError(t, errE, "sys connect unix: invalid unix socket path")
}

// startBusy starts the test binary as a busy multi-threaded process and returns its PID
// and the path of the file with its stderr.
func startBusy(t *testing.T) (int, string) {
	t.Helper()

	// The process writes its stderr directly into the file, so that we can read it in the case of a crash.
	stderr, e := os.Create(t.TempDir() + "/stderr")
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stderr.Close()
	})

	cmd := exec.Command(os.Args[0]) //nolint:noctx,gosec
	cmd.Env = append(os.Environ(), busyEnv+"=1")
	cmd.Stderr = stderr
	e = cmd.Start()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := cmd.Process.Pid

	// We wait for the process to start its threads.
	require.Eventually(t, func() bool {
		entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		return err == nil && len(entries) >= busyPairs/2
	}, 10*time.Second, 10*time.Millisecond)

	return pid, stderr.Name()
}

func TestAttachMultiThreaded(t *testing.T) {
	t.Parallel()

	pid, stderrPath := startBusy(t)

	for range 200 {
		p := pcontrol.Process{
			Pid: pid,
		}
		errE := p.Attach()
		require.NoError(t, errE, "% -+#.1v", errE)

		for tid, state := range threadStates(t, pid) {
			assert.Equal(t, "t", state, "thread %d", tid)
		}

		syscallPid, errE := p.SysGetpid()
		require.NoError(t, errE, "% -+#.1v", errE)
		assert.Equal(t, pid, syscallPid)

		errE = p.Detach()
		require.NoError(t, errE, "% -+#.1v", errE)
	}

	state, e := readState(fmt.Sprintf("/proc/%d/stat", pid))
	require.NoError(t, e)
	if !assert.NotEqual(t, "Z", state) {
		output, e := os.ReadFile(stderrPath) //nolint:gosec
		require.NoError(t, e)
		t.Log(string(output))
	}
}

func TestAttachStoppedMultiThreaded(t *testing.T) {
	t.Parallel()

	pid, _ := startBusy(t)

	e := unix.Kill(pid, unix.SIGSTOP)
	require.NoError(t, e)
	requireStopped(t, pid)

	p := pcontrol.Process{
		Pid: pid,
	}
	errE := p.Attach()
	require.NoError(t, errE, "% -+#.1v", errE)

	for tid, state := range threadStates(t, pid) {
		assert.Equal(t, "t", state, "thread %d", tid)
	}

	syscallPid, errE := p.SysGetpid()
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.Equal(t, pid, syscallPid)

	errE = p.Detach()
	require.NoError(t, errE, "% -+#.1v", errE)

	requireStopped(t, pid)
}

func TestAttachStoppedProcess(t *testing.T) {
	t.Parallel()

	cmd := startSleep(t)
	pid := cmd.Process.Pid

	e := unix.Kill(pid, unix.SIGSTOP)
	require.NoError(t, e)
	requireStopped(t, pid)

	p := pcontrol.Process{
		Pid: pid,
	}
	errE := p.Attach()
	require.NoError(t, errE, "% -+#.1v", errE)

	syscallPid, errE := p.SysGetpid()
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.Equal(t, pid, syscallPid)

	errE = p.Detach()
	require.NoError(t, errE, "% -+#.1v", errE)

	requireStopped(t, pid)
}

func TestSIGSTOPWhileAttached(t *testing.T) {
	t.Parallel()

	cmd := startSleep(t)
	pid := cmd.Process.Pid

	p := pcontrol.Process{
		Pid: pid,
	}
	errE := p.Attach()
	require.NoError(t, errE, "% -+#.1v", errE)

	e := unix.Kill(pid, unix.SIGSTOP)
	require.NoError(t, e)

	syscallPid, errE := p.SysGetpid()
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.Equal(t, pid, syscallPid)

	errE = p.Detach()
	require.NoError(t, errE, "% -+#.1v", errE)

	requireStopped(t, pid)
}

func TestEqualFds(t *testing.T) {
	t.Parallel()

	r, w, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})

	// kcmp might not be permitted (e.g., inside a Docker container) and then EqualFds compares files.
	pid := os.Getpid()
	_, errE := pcontrol.TestingKcmpFile(pid, int(w.Fd()), pid, int(w.Fd()))
	kcmpPermitted := !errors.Is(errE, unix.EPERM) && !errors.Is(errE, unix.ENOSYS)
	if kcmpPermitted {
		require.NoError(t, errE, "% -+#.1v", errE)
	}

	equal, errE := pcontrol.EqualFds(int(w.Fd()), int(w.Fd()))
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.True(t, equal)

	// Both ends of a pipe are different open file descriptions of the same pipe.
	equal, errE = pcontrol.EqualFds(int(r.Fd()), int(w.Fd()))
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.Equal(t, !kcmpPermitted, equal)

	d, e := unix.Dup(int(w.Fd()))
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = unix.Close(d)
	})

	equal, errE = pcontrol.EqualFds(int(w.Fd()), d)
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.True(t, equal)

	// Opening the same file twice makes different open file descriptions of the same file.
	f1, e := os.Open("/dev/null")
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = f1.Close()
	})
	f2, e := os.Open("/dev/null")
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = f2.Close()
	})

	equal, errE = pcontrol.EqualFds(int(f1.Fd()), int(f2.Fd()))
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.Equal(t, !kcmpPermitted, equal)

	equal, errE = pcontrol.EqualFds(int(f1.Fd()), int(w.Fd()))
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.False(t, equal)

	_, errE = pcontrol.EqualFds(-1, int(w.Fd()))
	if kcmpPermitted {
		require.EqualError(t, errE, "kcmp: bad file descriptor")
	} else {
		require.EqualError(t, errE, "fstat: bad file descriptor")
	}
}

func TestSameFile(t *testing.T) {
	t.Parallel()

	r, w, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = r.Close()
		_ = w.Close()
	})

	cmd := exec.Command("/bin/sleep", "infinity") //nolint:noctx
	cmd.Stdout = w
	e = cmd.Start()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	pid := os.Getpid()

	same, errE := pcontrol.TestingSameFile(pid, int(r.Fd()), pid, int(w.Fd()))
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.True(t, same)

	same, errE = pcontrol.TestingSameFile(pid, int(w.Fd()), cmd.Process.Pid, 1)
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.True(t, same)

	// Stdin of the process is /dev/null.
	same, errE = pcontrol.TestingSameFile(pid, int(w.Fd()), cmd.Process.Pid, 0)
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.False(t, same)
}

func TestAcceptFrom(t *testing.T) {
	t.Parallel()

	listener, address, errE := pcontrol.TestingListenUnix()
	require.NoError(t, errE, "% -+#.1v", errE)
	t.Cleanup(func() {
		_ = unix.Close(listener)
	})

	connect := func() {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = unix.Close(fd)
		})
		err = unix.Connect(fd, &unix.SockaddrUnix{Name: address})
		require.NoError(t, err)
	}

	// The connection is from this process and not from the process with PID 0, so it is closed.
	connect()
	_, errE = pcontrol.TestingAcceptFrom(listener, 0)
	require.EqualError(t, errE, "no connection from process")

	connect()
	connection, errE := pcontrol.TestingAcceptFrom(listener, os.Getpid())
	require.NoError(t, errE, "% -+#.1v", errE)
	_ = unix.Close(connection)
}

func startProcess(t *testing.T) (*exec.Cmd, *os.File, *os.File, *os.File, *os.File, *os.File, *os.File, *os.File) {
	t.Helper()

	stdin, stdinWriter, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = stdinWriter.Close()
	})

	stdout1, stdoutWriter1, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdout1.Close()
		_ = stdoutWriter1.Close()
	})

	stderr1, stderrWriter1, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stderr1.Close()
		_ = stderrWriter1.Close()
	})

	stdout2, stdoutWriter2, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdout2.Close()
		_ = stdoutWriter2.Close()
	})

	stderr2, stderrWriter2, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stderr2.Close()
		_ = stderrWriter2.Close()
	})

	cmd := exec.Command("/bin/bash", "-c", "read; echo end") //nolint:noctx
	cmd.Stdin = stdin
	cmd.Stdout = stdoutWriter1
	cmd.Stderr = stderrWriter1
	e = cmd.Start()
	require.NoError(t, e)

	// Bash might have other file descriptors open while it is starting.
	waitBlockedInRead(t, cmd.Process.Pid)

	return cmd, stdinWriter, stdoutWriter1, stderrWriter1, stdoutWriter2, stderrWriter2, stdout2, stderr2
}

func TestGetFds(t *testing.T) {
	t.Parallel()

	cmd, stdinWriter, stdoutWriter1, stderrWriter1, stdoutWriter2, stderrWriter2, stdout2, stderr2 := startProcess(t)

	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}

		_ = stdinWriter.Close()
		_ = stdoutWriter1.Close()
		_ = stderrWriter1.Close()
		_ = stdoutWriter2.Close()
		_ = stderrWriter2.Close()
		_ = stdout2.Close()
		_ = stderr2.Close()
	})

	p := pcontrol.Process{
		Pid: cmd.Process.Pid,
	}
	err := p.Attach()
	require.NoError(t, err, "% -+#.1v", err)
	t.Cleanup(func() {
		errE := p.Detach()
		require.NoError(t, errE, "% -+#.1v", errE)
	})

	// File descriptor 3 is not open in the process.
	hostFds, err := p.GetFds([]int{1, 2, 3})
	require.NoError(t, err, "% -+#.1v", err)
	require.Len(t, hostFds, 3)
	t.Cleanup(func() {
		for _, fd := range hostFds {
			if fd != -1 {
				_ = unix.Close(fd)
			}
		}
	})

	equal, err := pcontrol.EqualFds(hostFds[0], int(stdoutWriter1.Fd()))
	require.NoError(t, err, "% -+#.1v", err)
	assert.True(t, equal)

	equal, err = pcontrol.EqualFds(hostFds[1], int(stderrWriter1.Fd()))
	require.NoError(t, err, "% -+#.1v", err)
	assert.True(t, equal)

	assert.Equal(t, -1, hostFds[2])
}

func TestSetFd(t *testing.T) {
	t.Parallel()

	cmd, stdinWriter, stdoutWriter1, stderrWriter1, stdoutWriter2, stderrWriter2, stdout2, stderr2 := startProcess(t)

	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}

		_ = stdinWriter.Close()
		_ = stdoutWriter1.Close()
		_ = stderrWriter1.Close()
		_ = stdoutWriter2.Close()
		_ = stderrWriter2.Close()
		_ = stdout2.Close()
		_ = stderr2.Close()
	})

	p := pcontrol.Process{
		Pid: cmd.Process.Pid,
	}
	err := p.Attach()
	require.NoError(t, err, "% -+#.1v", err)
	attached := true
	t.Cleanup(func() {
		if attached {
			errE := p.Detach()
			require.NoError(t, errE, "% -+#.1v", errE)
		}
	})

	err = p.SetFd(int(stdoutWriter2.Fd()), 1)
	require.NoError(t, err, "% -+#.1v", err)
	err = p.SetFd(int(stderrWriter2.Fd()), 2)
	require.NoError(t, err, "% -+#.1v", err)

	err = p.Detach()
	require.NoError(t, err, "% -+#.1v", err)
	attached = false

	_, _ = stdinWriter.WriteString("\n")

	_, _ = cmd.Process.Wait()
	waited = true

	_ = stdoutWriter1.Close()
	_ = stderrWriter1.Close()
	_ = stdoutWriter2.Close()
	_ = stderrWriter2.Close()

	sout, e := io.ReadAll(stdout2)
	require.NoError(t, e)

	serr, e := io.ReadAll(stderr2)
	require.NoError(t, e)

	assert.Equal(t, []byte("end\n"), sout)
	assert.Equal(t, []byte{}, serr)
}

// setFdAndRun starts bash with script, waits until the script reads from stdin, sets processFd
// in the process to a new pipe with SetFd, and returns what the script writes into the pipe.
func setFdAndRun(t *testing.T, script string, processFd int) []byte {
	t.Helper()

	stdin, stdinWriter, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = stdinWriter.Close()
	})

	output, outputWriter, e := os.Pipe()
	require.NoError(t, e)
	t.Cleanup(func() {
		_ = output.Close()
		_ = outputWriter.Close()
	})

	cmd := exec.Command("/bin/bash", "-c", script) //nolint:noctx,gosec
	cmd.Stdin = stdin
	e = cmd.Start()
	require.NoError(t, e)
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	pid := cmd.Process.Pid

	waitBlockedInRead(t, pid)
	_, e = os.Lstat(fmt.Sprintf("/proc/%d/fd/%d", pid, processFd))
	require.ErrorIs(t, e, os.ErrNotExist)

	p := pcontrol.Process{
		Pid: pid,
	}
	errE := p.Attach()
	require.NoError(t, errE, "% -+#.1v", errE)
	attached := true
	t.Cleanup(func() {
		if attached {
			err := p.Detach()
			require.NoError(t, err, "% -+#.1v", err)
		}
	})

	errE = p.SetFd(int(outputWriter.Fd()), processFd)
	require.NoError(t, errE, "% -+#.1v", errE)

	hostFds, errE := p.GetFds([]int{processFd})
	require.NoError(t, errE, "% -+#.1v", errE)
	require.Len(t, hostFds, 1)
	equal, errE := pcontrol.EqualFds(hostFds[0], int(outputWriter.Fd()))
	_ = unix.Close(hostFds[0])
	require.NoError(t, errE, "% -+#.1v", errE)
	assert.True(t, equal)

	errE = p.Detach()
	require.NoError(t, errE, "% -+#.1v", errE)
	attached = false

	_ = outputWriter.Close()
	_, _ = stdinWriter.WriteString("\n")

	_, _ = cmd.Process.Wait()
	waited = true

	out, e := io.ReadAll(output)
	require.NoError(t, e)
	return out
}

func TestSetFdNotOpen(t *testing.T) {
	t.Parallel()

	// The process closes its stdout which we then set.
	out := setFdAndRun(t, "exec 1>&-; read; echo end", 1)
	assert.Equal(t, []byte("end\n"), out)
}

func TestSetFdNew(t *testing.T) {
	t.Parallel()

	// The process has file descriptors 0, 1, and 2 open. The socket used by SetFd is given file descriptor 3
	// and the received file descriptor is then given file descriptor 4, the one which we set.
	out := setFdAndRun(t, "read; echo end >&4", 4)
	assert.Equal(t, []byte("end\n"), out)
}
