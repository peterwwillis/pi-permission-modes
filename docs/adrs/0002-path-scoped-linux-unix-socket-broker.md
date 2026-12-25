# ADR 0002: Path-scoped Linux Unix socket access with a seccomp-notify broker

## Status

Accepted

## Date

2026-12-25

## Context

`@anthropic-ai/sandbox-runtime` blocks every `AF_UNIX` socket inside the
Linux sandbox with seccomp. `sandbox.allowUnixSockets` works on macOS
(Seatbelt matches paths) but does nothing on Linux, because a static seccomp
filter cannot read the socket path behind a `connect()` pointer.

See [the research notes](../research/path-scoped-unix-sockets.md) for the
upstream issue, the reference implementation, red-team findings, and what
runtime 0.0.81 exposes.

The options were:

- Mount masking: a denylist, not an allowlist. Rejected.
- Landlock `RESOLVE_UNIX`: correct and unprivileged, but only merged as ABI 9
  and not in released kernels. Keep as the future replacement.
- cgroup eBPF: needs privileges and kernel >= 6.7. Rejected for a stock
  unprivileged install.
- seccomp-notify broker: unprivileged, kernel ~5.9+, and it puts a userspace
  component in the connect path. Chosen.

Runtime 0.0.81 already accepts `bwrapPath` and
`seccomp.applyPath` / `seccomp.argv0`, so the extension can insert the broker
without forking the runtime.

## Decision

Use a seccomp-notify broker on Linux, implemented inside this extension, and
retire it when Landlock `RESOLVE_UNIX` reaches the supported kernel floor.

### Integration with the runtime

- Set `bwrapPath` to the broker executable (supervisor role) and
  `seccomp.applyPath` to the same executable with
  `seccomp.argv0: "pi-sock-loader"` (loader role). One binary serves both
  roles; it dispatches on the `ARGV0` environment variable.
- The supervisor wrapper reads its per-command policy from environment
  variables set by the extension at spawn time (`PI_SOCK_ALLOW_0..N`,
  `PI_SOCK_NET`, `PI_SOCK_REAL_BWRAP`, optional `PI_SOCK_LOG`). It strips
  those variables before `exec` of the real `bwrap`.
- When the allowlist is empty, the supervisor `exec`s the real `bwrap`
  directly. The loader applies the stock filter set. Default behavior and
  cost stay as before.
- When the allowlist is not empty, the supervisor creates a handoff socket,
  inserts `--bind <sock> <sock> --setenv PI_SOCK_HANDOFF <sock>` immediately
  before the `--` separator in the bwrap arguments (also valid with
  `--args <fd>`), forks, and mediates notifications as the parent. It unlinks
  the socket after one accepted connection and verifies the received fd is a
  seccomp notify fd.
- The loader keeps the runtime 0.0.81 duties: nested user/PID/mount
  namespaces, `SRT_ALLOW_NESTED_USERNS`, namespace-block filter, `AF_VSOCK`
  and `io_uring` blocks, and the `SRT_OBSERVE_SOCK` write-event JSON stream.
  In broker mode it adds `connect -> USER_NOTIF`, removes the blanket
  `socket(AF_UNIX)` block, keeps `socket(AF_UNIX, SOCK_DGRAM)` blocked, and
  sends the listener fd to the supervisor.
- The kernel allows only one `NEW_LISTENER` filter per process (multiple
  listeners return `EBUSY`; tested on Linux 7.0). When the write observer and
  the connect trap are both active, the loader installs one combined filter;
  the supervisor handles both: write-intent syscalls get `CONTINUE` plus a
  JSON event, `connect()` is mediated and never gets `CONTINUE`.

### The compiled executable

- The reference implementation is a small Rust program, source under
  `native/pi-sock-broker/`. It is built for `x86_64-unknown-linux-musl` and
  `aarch64-unknown-linux-musl` with `+crt-static`, producing static-pie or
  static ELF binaries that need no distribution libraries. musl is MIT
  licensed, which avoids glibc's LGPL static-linking relinking duties and
  also makes the binaries smaller (about 470 KB x86_64 and 410 KB aarch64
  uncompressed).
- The binaries ship in the core npm package under
  `bin/linux-x64/pi-sock-broker` and `bin/linux-arm64/pi-sock-broker` (no
  separate platform package). They are not committed to git: CI builds and
  verifies both, and the release workflow builds them from the release
  commit before `npm publish` packs `bin/`. `build.sh` accepts the target
  architecture and uses Rust's bundled `rust-lld` for cross-links;
  `verify.sh` checks both files are executable and have no dynamic
  interpreter or `NEEDED` shared libraries.
- The global config may point to an alternative executable with the top-level
  key `unixSocketBroker` (absolute path, global config only). A project config
  cannot set it. The alternative must implement the same two-role contract:
  - invoked as `bwrapPath`: read `PI_SOCK_*`, wrap real `bwrap`, supervise;
  - invoked with `ARGV0=pi-sock-loader`: act as the `apply-seccomp`
    replacement and connect to `PI_SOCK_HANDOFF`.
- The extension probes the kernel for the needed features (`SECCOMP_RET_USER_NOTIF`,
  `pidfd_getfd`, `NOTIF_ADDFD`, `yama.ptrace_scope <= 1`) and falls back to
  the stock runtime helper with one warning when they are missing.

### Mediation policy

- `AF_UNIX`: byte-exact match of an absolute `sun_path` against the resolved
  allowlist. Relative and abstract paths are denied. The supervisor
  authenticates the request with the captured fd's `SO_DOMAIN` / `SO_TYPE`,
  reads the `sockaddr` once, connects from the host namespace, injects the
  connected fd with `ADDFD` (`SETFD`), and never uses `CONTINUE` for
  `connect()`.
- Allowlist entries are pinned by `(st_dev, st_ino)` at supervisor start.
  The supervisor opens the path with `O_PATH | O_NOFOLLOW`, checks that it is
  still a socket with the pinned identity, and connects through
  `/proc/self/fd/<fd>`. The extension drops entries under a sandbox-writable
  root with a warning (the sandbox could replace the socket file).
- TID resolution uses `PIDFD_THREAD` when the kernel supports it; otherwise
  TID -> TGID with the `/proc/<tid>/status` ownership check and `kcmp` to
  reject private fd tables.
- `AF_INET` / `AF_INET6`: the supervisor emulates `connect()` on the captured
  fd (so the socket stays in the sandbox netns) and returns the real result
  or errno.
  - Filtered network (private netns): allow loopback (`127.0.0.0/8`, `::1`,
    IPv4-mapped loopback) only. This covers the in-sandbox `socat` proxy
    endpoints and local servers.
  - Open network (no netns isolation): allow all INET/INET6 connects, which
    matches the existing behavior.
- Other families: deny.

### Documentation and UI

- `sandbox.allowUnixSockets` is no longer documented as macOS-only. The
  Linux behavior, kernel/arch limits, and the global executable override are
  documented in `docs/sandbox.md` and `docs/configuration.md`.
- `/sandbox` shows the resolved sockets on Linux when the broker is active,
  and shows the fallback message when it is not.

## Alternatives considered

- **Fork or patch the runtime.** The runtime already has the two hooks
  (`bwrapPath`, `seccomp.applyPath`), so a fork adds maintenance cost. We
  keep the runtime version pinned and use the hooks. Upstream can adopt the
  mechanism later.
- **Ship the implementation in C like the reference.** The reference loader
  is C and does not implement the runtime's newer namespace and write-observer
  duties. Rust gives a safer memory-handling baseline for the supervisor's
  attacker-facing parsers and matches the extension's build tooling.
- **Always run the supervisor.** Costs a process and a handoff for every
  command and changes `socket(AF_UNIX)` behavior when no sockets are allowed.
  Running it only when the allowlist is non-empty keeps stock behavior.
- **Allow only the exact proxy endpoints on INET.** Rejected: loopback in a
  filtered netns is already private to the sandbox, and the extension's
  background-shell port relay and local dev servers need loopback connects.
  In an open network the existing sandbox allows all INET connects, and the
  broker must preserve that.
- **Wait for Landlock.** ABI 9 is not in a released kernel. The broker is a
  bridge, and the extension probes for Landlock later when it is available.

## Consequences

- Linux `allowUnixSockets` works for `connect()` to specific absolute socket
  paths. Datagram sockets, abstract sockets, and relative paths stay denied.
- The broker adds a small security-relevant userspace component for commands
  in modes whose allowlist is not empty. It fails closed.
- The loader is a full replacement for the runtime's `apply-seccomp`; it must
  be kept in step with the pinned runtime version (currently 0.0.81). Tests
  cover namespace setup, the write observer, and the stock filter when the
  allowlist is empty.
- Requires kernel ~5.9+, x86_64 or aarch64, and `yama.ptrace_scope <= 1`.
  Other hosts keep the stock behavior with a one-time warning.
- The extension package grows by two small static binaries (x86_64, aarch64)
  plus the Rust source. A global config path can replace the binary without
  rebuilding.
