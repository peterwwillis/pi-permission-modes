# Path-scoped Unix sockets on Linux: research notes

Gathered 2026-12-25. This note records the design research behind the Linux
`allowUnixSockets` broker. The decision record is
[ADR 0002](../adrs/0002-path-scoped-linux-unix-socket-broker.md). The reference
implementation is `native/pi-sock-broker/` (Rust) with the extension wiring in
`src/sock-broker.ts`. Static musl binaries for `linux-x64` and `linux-arm64`
are built in CI into `bin/` and shipped in the core npm package.

## The problem

The Linux sandbox uses seccomp to block `socket(AF_UNIX, ...)` completely. A
seccomp filter sees syscall numbers and register values, never the socket path
behind a pointer. So it cannot tell an ssh-agent socket from `docker.sock`.
`allowUnixSockets` works on macOS (Seatbelt matches paths) but is a no-op on
Linux.

The upstream runtime issue is
[anthropics/sandbox-runtime#343](https://github.com/anthropics/sandbox-runtime/issues/343)
(open, retrieved 2026-12-25). It links a reference implementation:
[jmaccoby/unix-socket-allowlist-sandbox](https://github.com/jmaccoby/unix-socket-allowlist-sandbox)
(retrieved 2026-12-25).

## The four mechanisms the reference compares

From the reference's
[`docs/design-space-analysis.md`](https://github.com/jmaccoby/unix-socket-allowlist-sandbox/blob/main/docs/design-space-analysis.md)
and [`docs/threat-model.md`](https://github.com/jmaccoby/unix-socket-allowlist-sandbox/blob/main/docs/threat-model.md):

| Mechanism | Path allowlist | Privilege | Kernel floor | Notes |
|---|---|---|---|---|
| Mount masking (tmpfs over socket dirs) | no, it is a denylist | unprivileged | any | Cannot express "only these paths". |
| Landlock `RESOLVE_UNIX` | yes | unprivileged | ~7.1 (ABI 9, unreleased) | Best end state, not deployable yet. |
| cgroup eBPF `connect_unix` | yes | privileged (`CAP_BPF`, `CAP_NET_ADMIN`) | >= 6.7 | Needs managed cgroup. |
| seccomp-notify broker | yes | unprivileged | ~5.9+ | Userspace component in the connect path. |

The reference implements the mount prototype (to show its limit) and the
seccomp-notify broker. It red-teamed the broker in three passes.

## How the reference broker works

Sources:
[`options/seccomp-notify/README.md`](https://github.com/jmaccoby/unix-socket-allowlist-sandbox/blob/main/options/seccomp-notify/README.md),
`cc-seccomp-supervisor.c`, `cc-seccomp-loader.c`, and the red-team findings
under `options/seccomp-notify/red-team/` (all retrieved 2026-12-25).

1. The sandbox runs `bwrap` per command. A shim makes the parent of `bwrap` a
   host-side **supervisor**, so the supervisor is an ancestor of the sandboxed
   command (required by default `yama.ptrace_scope <= 1`).
2. A **loader** inside the sandbox replaces `apply-seccomp`. Before installing
   its filter it connects to a handoff AF_UNIX socket bound into the sandbox
   and sends the seccomp listener fd to the supervisor with `SCM_RIGHTS`.
3. The filter routes `connect()` to `SECCOMP_RET_USER_NOTIF`. The supervisor
   receives each notification and:
   - captures the target's socket fd with `pidfd_getfd`;
   - reads the authoritative family and type from the captured fd with
     `SO_DOMAIN` and `SO_TYPE`;
   - reads the `sockaddr` once from `/proc/<pid>/mem` while the task is frozen,
     and uses `SECCOMP_IOCTL_NOTIF_ID_VALID`;
   - for `AF_UNIX`: requires `sun_family == AF_UNIX`, byte-exact matches
     `sun_path` against the allowlist, opens a host socket of the same type,
     connects it to the real socket, injects it over the target's socket fd
     with `SECCOMP_IOCTL_NOTIF_ADDFD` (`SECCOMP_ADDFD_FLAG_SETFD`), and replies
     with value 0. A miss replies `-EACCES`.
   - for `AF_INET` / `AF_INET6`: emulates the connect on the captured fd (the
     socket keeps its own network namespace) and returns the real result or
     errno.
4. It **never** uses `SECCOMP_USER_NOTIF_FLAG_CONTINUE`. Red-team pass 1
   found a `dup3` race: `CONTINUE` re-resolves the fd number after the check,
   allowing a swap from an INET socket to an AF_UNIX socket addressed to
   `docker.sock` (about 16% success in the reference test). Allowing is done
   only with `ADDFD` (UNIX) or a connect on the captured fd (INET).

## What the reference red-team changed

From `red-team/pass1-findings.md`, `pass2-emulate-findings.md`, and
`pass3-so-domain-findings.md`:

- Foreign syscall ABIs (i386 `int 0x80`, x32) must be killed by the filter,
  not allowed. A hand-built BPF filter missed this; the stock runtime's
  libseccomp filter gets `BADARCH -> KILL` for free.
- `SOCK_DGRAM` must not be creatable for `AF_UNIX`, or `sendto` can target a
  path without `connect`. The reference blocks `socket(AF_UNIX, SOCK_DGRAM)`.
- `AF_VSOCK` and `io_uring` must stay blocked.
- The decision log must escape control bytes and quotes (log injection).
- `seccomp_notif.pid` is a thread TID. On kernels before 6.9 (no
  `PIDFD_THREAD`) the supervisor resolves TID to TGID, checks the worker with
  `kcmp(KCMP_FILE)` to detect a private fd table, and fails closed on a
  mismatch. Kernels >= 6.9 use a thread-directed pidfd.
- The supervisor reads the `sockaddr` once and validates the family against
  the authoritative `SO_DOMAIN`; it never re-reads before acting.

Kernel floor from the reference: `SECCOMP_RET_USER_NOTIF` (5.0),
`pidfd_getfd` (5.6), `SECCOMP_IOCTL_NOTIF_ADDFD` (5.9), so about 5.9+.

## What our runtime 0.0.81 provides

Checked in the installed package `@anthropic-ai/sandbox-runtime` 0.0.81 and its
upstream sources at tag `v0.0.81` (retrieved 2026-12-25):

- Config schema has `bwrapPath` (absolute path to the bwrap binary) and
  `seccomp.applyPath` / `seccomp.argv0` (replace or shell-prefix the helper).
  `SandboxManager` reads both from the session config and passes them into
  `wrapCommandWithSandboxLinux`.
- The wrapper command shape is `bwrap ... -- <shell> -c <script>`. When the
  network is filtered, the script starts `socat` relays on `127.0.0.1:3128`
  and `127.0.0.1:1080` first, then runs `apply-seccomp <shell> -c <command>`.
- When there are too many mount arguments, the runtime moves the mount slice
  into an args file and passes it with `--args <fd>`, but the trailing
  `-- <shell> -c <command>` stays on the bwrap command line. A wrapper can
  always insert options immediately before the `--` separator.
- `SandboxManager.getLinuxHttpSocketPath()` and `getLinuxSocksSocketPath()`
  expose the bridge socket paths.
- `networkFiltered(profile)` in `src/sandbox.ts` matches when the runtime
  will create a private netns and the proxy.
- `updateConfig()` swaps the runtime config in place on mode changes, but our
  broker path and loader path can stay constant, so no restart is needed.

### Stock `apply-seccomp` duties in 0.0.81

Source:
[`vendor/seccomp-src/apply-seccomp.c`](https://github.com/anthropics/sandbox-runtime/blob/v0.0.81/vendor/seccomp-src/apply-seccomp.c)
and [`vendor/seccomp-src/seccomp-unix-block.c`](https://github.com/anthropics/sandbox-runtime/blob/v0.0.81/vendor/seccomp-src/seccomp-unix-block.c)
(retrieved 2026-12-25), plus the installed prebuilt helpers.

The runtime helper is more than the reference loader:

- Creates nested PID and mount namespaces. If it lacks `CAP_SYS_ADMIN` it
  first creates a nested user namespace, writes `setgroups`, `uid_map`,
  `gid_map`, then unshares again. Aborts on any failure.
- Sets `PR_SET_DUMPABLE=0` in both outer and inner halves, mounts a fresh
  `/proc`, sets `user.max_user_namespaces=0` when a userns was made, clears
  ambient capabilities.
- Outer stub applies the `namespaces` filter (unless
  `SRT_ALLOW_NESTED_USERNS=1`) and relays the worker's exit status.
- Worker installs a passive write observer filter with
  `SECCOMP_FILTER_FLAG_NEW_LISTENER` when `SRT_OBSERVE_SOCK` is set. The outer
  stub receives the listener over a pre-fork socketpair, answers every write
  notification with `CONTINUE`, and emits JSON lines to `SRT_OBSERVE_SOCK`
  (paths read with `process_vm_readv`, relative paths resolved through
  `/proc/<pid>/cwd` or `/proc/<pid>/fd/<n>`).
- Static filters block `socket(AF_UNIX)`, `socket(AF_VSOCK)`, `io_uring_*`,
  and (unless allowed) namespace syscalls (`unshare`, `clone` with
  NEWUSER/NEWNS, `clone3` -> ENOSYS, `setns`, `mount`, `umount2`,
  `pivot_root`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`,
  `fspick`, `mount_setattr`, `open_tree_attr`).
- The kernel allows one `NEW_LISTENER` seccomp filter per process: tested on this host (Linux
  7.0.0-1022-oem). A second `SECCOMP_FILTER_FLAG_NEW_LISTENER` filter fails
  with `EBUSY`. The reference loader did not hit this because it did not
  implement the write observer. Our broker must merge the write-observer rules
  and the connect rule into one filter, or keep only one listener.
- The stock helper is invoked as `apply-seccomp` with the command as its
  arguments; it has no handoff socket concept.

## Integration findings in this extension

- `src/config-load.ts` `profileToConfig()` forwards `allowUnixSockets` as
  `network.allowUnixSockets`; the Linux runtime ignores that key.
- `src/sandbox.ts` spawns bash in `createSandboxedBashOps` (both `exec` and
  `startShell`) with `env: ...`. Environment variables set there reach the
  `bwrapPath` wrapper before `exec` of bwrap.
- `runtimeExtrasFor()` adds the runtime package directory to `allowRead` so
  the seccomp helper stays executable under a strict home. Our broker binary
  lives in the extension package directory, so that directory also needs a
  read grant on Linux (unless the executable is replaced by a global config
  path, which must be granted too).
- `bashCustomConfig()` drops `writable` and adds extra `denyRead` per command;
  `seccomp` and `bwrapPath` are read from session config, not per-command
  config.
- Linux test host: kernel `7.0.0-1022-oem`, `yama.ptrace_scope=1`, bwrap and
  gcc present. `connect()` through `/proc/self/fd/<O_PATH fd>` to an AF_UNIX
  socket works on this host, which gives a race-free way to connect to a
  pinned socket inode.

## Risks and constraints

- Userspace component in the connect path. It reads tracee memory and makes
  policy decisions. It must stay small, fail closed, and never `CONTINUE`
  `connect`.
- `allowUnixSockets` entries inside sandbox-writable roots can be replaced by
  the sandbox (for example a socket file swapped for a symlink to
  `docker.sock`). Pin `(st_dev, st_ino)` at supervisor start, connect through
  the pinned fd, and reject entries under sandbox-writable roots in the
  extension.
- The supervisor must start before the sandbox command; the handoff socket
  must be unlinked after one accepted connection and the received fd must be
  validated as a seccomp notify fd.
- Trapping `connect` traps every family. INET emulation is mandatory because
  `CONTINUE` is unsafe.
- Kernel < 5.9 or `yama.ptrace_scope >= 2`: keep the stock helper and warn.
- The bridge to Landlock: when `RESOLVE_UNIX` reaches released kernels, prefer
  it and retire the broker.

## Sources

- Issue: [anthropics/sandbox-runtime#343](https://github.com/anthropics/sandbox-runtime/issues/343), retrieved 2026-12-25.
- Reference repository: [jmaccoby/unix-socket-allowlist-sandbox](https://github.com/jmaccoby/unix-socket-allowlist-sandbox), retrieved 2026-12-25.
  - `docs/design-space-analysis.md`
  - `docs/threat-model.md`
  - `options/seccomp-notify/README.md`
  - `options/seccomp-notify/red-team/pass1-findings.md`
  - `options/seccomp-notify/red-team/pass2-emulate-findings.md`
  - `options/seccomp-notify/red-team/pass3-so-domain-findings.md`
- Upstream runtime helper sources at tag v0.0.81, retrieved 2026-12-25:
  - [vendor/seccomp-src/apply-seccomp.c](https://github.com/anthropics/sandbox-runtime/blob/v0.0.81/vendor/seccomp-src/apply-seccomp.c)
  - [vendor/seccomp-src/seccomp-unix-block.c](https://github.com/anthropics/sandbox-runtime/blob/v0.0.81/vendor/seccomp-src/seccomp-unix-block.c)
- Local package inspection: `node_modules/@anthropic-ai/sandbox-runtime` 0.0.81 (`dist/sandbox/linux-sandbox-utils.js`, `sandbox-config.js`, `sandbox-manager.js`), retrieved 2026-12-25.
