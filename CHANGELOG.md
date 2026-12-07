# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.1] - 2026-12-07

### Changed

- Failing to suspend seccomp filters of the process is not logged as a warning anymore.

## [0.5.0] - 2026-12-07

### Changed

- Go 1.27 or newer is required.
- Linux 3.11 or newer is required.
- `Attach` stops all threads of the process (and not just the main thread) until `Detach`.
- System calls run with all signals but `SIGTRAP` blocked, so signals sent to the process while
  it is attached are handled after `Detach`.
- Seccomp filters are suspended for system calls run in the process, if permitted.
- `EqualFds` compares open file descriptions (using `kcmp`) instead of files. If `kcmp` is not permitted
  (e.g., by the default seccomp profile of Docker without `CAP_SYS_PTRACE`), it compares files.
- `SetFd` verifies that the file descriptor has been set.
- On error, `GetFds` closes file descriptors duplicated so far and returns `nil`.
- Abstract unix domain socket addresses used by `GetFds` and `SetFd` are `@pcontrol-<pid>-<random>`.
- Private working memory allocated in the process is not executable anymore.

### Fixed

- Attaching to a multi-threaded process could crash it.
- Attaching to a process stopped by job control did not finish.
- An active rseq critical section of the main thread of the process continued after `Detach` instead of being
  aborted (fixed on Linux 5.13 or newer).
- `GetFds` and `SetFd` accepted a connection to their abstract unix domain socket from any process,
  which could then receive file descriptors.
- `GetFds` and `SetFd` blocked forever if the process could not connect to their abstract unix domain socket.
- `SetFd` closed the file descriptor it set if it was not open in the process before.
- `GetFds` returned an internal socket instead of -1 for a file descriptor not open in the process.
- `SetFd` panicked if no file descriptor was received.
- `SysBindUnix` and `SysConnectUnix` panicked on an empty or too long path.
- A short write to process memory returned `ErrUnexpectedRead` instead of `ErrUnexpectedWrite`.

## [0.4.0] - 2024-09-06

### Changed

- Go 1.23 or newer is required.

## [0.3.0] - 2023-09-20

### Changed

- More consistent returned errors.

## [0.2.0] - 2023-08-31

### Added

- Support for ARM64 (AArch64) architecture.

## [0.1.0] - 2023-06-20

### Added

- First public release.

[unreleased]: https://gitlab.com/tozd/go/pcontrol/-/compare/v0.5.1...main
[0.5.1]: https://gitlab.com/tozd/go/pcontrol/-/compare/v0.5.0...v0.5.1
[0.5.0]: https://gitlab.com/tozd/go/pcontrol/-/compare/v0.4.0...v0.5.0
[0.4.0]: https://gitlab.com/tozd/go/pcontrol/-/compare/v0.3.0...v0.4.0
[0.3.0]: https://gitlab.com/tozd/go/pcontrol/-/compare/v0.2.0...v0.3.0
[0.2.0]: https://gitlab.com/tozd/go/pcontrol/-/compare/v0.1.0...v0.2.0
[0.1.0]: https://gitlab.com/tozd/go/pcontrol/-/tags/v0.1.0

<!-- markdownlint-disable-file MD024 -->
