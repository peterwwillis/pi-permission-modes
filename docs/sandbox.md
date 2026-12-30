# Sandbox

The OS sandbox is the real enforcement for the bash tool. It is a separate
layer from the permission policy: the policy decides whether to prompt, the
sandbox limits what a command can do even after you say yes
([modes.md, Two layers](modes.md#two-layers-sandbox-and-permissions)).

When a mode's `sandbox.enabled` is true, every in-project bash command runs
wrapped by `@anthropic-ai/sandbox-runtime`: bubblewrap on Linux (including
WSL2), `sandbox-exec` on macOS, and a separate local account on Windows.

Writes are confined to `allowWrite`. The configured `denyRead` paths are
unreadable. Network traffic goes through a filtering proxy, whatever the
command does.

Only bash is sandboxed. The file tools are policy-gated
([permissions.md](permissions.md)).

## Contents

- [Keys](#keys)
- [How a profile reaches the runtime](#how-a-profile-reaches-the-runtime)
- [Scratch directory](#scratch-directory)
- [Temp directories per platform](#temp-directories-per-platform)
- [Linux glob limitation](#linux-glob-limitation)
- [Violations reported to the model](#violations-reported-to-the-model)
- [Placeholders and masked dotfiles](#placeholders-and-masked-dotfiles)
- [Git worktrees and submodules](#git-worktrees-and-submodules)
- [Inside roots](#inside-roots)
- [Unsandboxed commands](#unsandboxed-commands)
- [Unix sockets](#unix-sockets)
- [Local binding](#local-binding)
- [Strict home](#strict-home)
- [macOS](#macos)
- [Linux](#linux)
- [Windows](#windows)
  - [Reading your profile and the tool roots](#reading-your-profile-and-the-tool-roots)
  - [Install](#install)
  - [Self-check](#self-check)
  - [What the command sees](#what-the-command-sees)
  - [Differences from Linux and macOS](#differences-from-linux-and-macos)
- [Platforms](#platforms)

## Keys

All keys live under a mode's `sandbox` block. The "Project" column says
what a project config may do with the key
([configuration.md, Project config](configuration.md#project-config)).

| Key | Type | Default (stock) | Meaning | Project |
|---|---|---|---|---|
| `enabled` | boolean | true (false in YOLO) | Run bash inside the OS sandbox. `false` runs it unsandboxed; the mode's bash policy still applies | cannot change |
| `writable` | boolean | true (false in Plan) | `false` makes the sandbox read-only: writes fail everywhere, including the project. The session scratch directory stays writable | may set `false` |
| `allowWrite` | string[] | `[".", "/tmp/pi"]` | Writable roots. `.` is the project. The session scratch directory and the runtime's `/tmp/claude` are always added | may remove entries |
| `denyWrite` | string[] | `[]` | Write-denied paths. A `denyWrite` entry wins over `allowWrite` however the two are nested (a project under a denied home is read-only) | may add entries |
| `denyRead` | string[] | credential paths, see below | Unreadable inside the sandbox. Linux masks a file with `/dev/null` and a directory with an empty tmpfs; macOS returns a permission error | may add entries |
| `allowRead` | string[] | `[]` | Readable again inside a `denyRead` region (deny-then-allow; [Strict home](#strict-home)). A more specific `denyRead` or a session block inside a carve-out still wins | may remove entries |
| `network.allowedDomains` | string[] | package registries and GitHub | Hosts bash may reach. `*.example.com` wildcards and an optional `:port` suffix are accepted. Absent means no filtering ([network.md](network.md)) | may remove entries |
| `network.deniedDomains` | string[] | `[]` | Hosts always refused, even when the network is open for the session | may add entries |
| `insideRoots` | string[] | `[]` | Roots the bash escape heuristic treats as inside, for remote paths named in `ssh` commands and the like ([Inside roots](#inside-roots)). Bash only; no file-tool or sandbox access | may remove entries |
| `unsandboxedCommands` | string[] | `[]` | Single simple commands whose command name matches an entry exactly (arguments are allowed) that may run without the OS sandbox, still subject to the normal `bash` policy ([Unsandboxed commands](#unsandboxed-commands)). Global config only; entries run with full user rights | may remove entries |
| `allowUnixSockets` | string[] | `[]` | macOS only. Unix sockets sandboxed bash may connect to, such as `"$SSH_AUTH_SOCK"` for the ssh-agent ([Unix sockets](#unix-sockets)) | may remove entries |
| `askOnBlockedHost` | boolean | true | Prompt live when bash tries a host outside the allowlist. `false` denies silently | may set `false` |
| `allowLocalBinding` | boolean | true | A sandboxed command may listen on local ports and this machine may connect to them while the command runs. On macOS also direct loopback TCP, past the proxy ([Local binding](#local-binding)) | may set `false` |
| `macos.enableWeakerNetworkIsolation` | boolean | unset | macOS only. Allow the `trustd` lookup Go programs need to verify TLS certificates ([macOS](#macos)) | may set `false` |
| `macos.gpu` | boolean | unset | macOS only. Allow GPU/Metal device creation (MLX, Metal) - see [GPU / Metal access](#gpu--metal-access) | may set `false` |
| `linux.allowNestedUserNamespaces` | boolean | unset | Linux only. Let a sandboxed command create user and mount namespaces of its own, for Chromium, Electron, rootless podman ([Linux](#linux)) | may set `false` |
| `linux.allowAllUnixSockets` | boolean | unset | Linux only. Let every sandboxed command connect to every Unix socket the user can access by skipping the runtime's seccomp helper ([Linux](#linux)) | may set `false` |

Paths accept `~` and `$HOME`.

The stock `denyRead` list: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.netrc`,
`~/.git-credentials`, `~/.pypirc`, `~/.gem/credentials`, `~/.vault-token`,
`~/.password-store`, `~/.pi/agent/auth.json`, `~/.pi/agent/oauth.json`.

The runtime has write paths of its own that no config removes: `/tmp/claude`,
`~/.npm/_logs`, `~/.claude/debug`, and on macOS the user's `$TMPDIR` under
`/var/folders`. Only `/tmp/claude` counts as in-bounds for the prompt layer.

## How a profile reaches the runtime

At session start the extension initializes the runtime with the active
mode's profile. `profileToConfig` in `src/config-load.ts` turns the block
above into the runtime's config: `network`, `filesystem.denyRead`,
`allowRead`, `allowWrite`, `denyWrite`.

A mode switch that changes the profile is applied in place on Linux and
macOS. The runtime swaps its config: the proxy reads the allow and deny
lists per request, and filesystem rules compile at the next command.
Commands already running keep their sandbox as it was.

There are two exceptions:

- a switch between a filtered and an unfiltered network restarts the
  runtime once no sandboxed command is running;
- Windows restarts on every change, because its permission entries are
  stamped per session ([Windows](#windows)).

`/sandbox` names how the last switch went.

While background shells run, a switch that restarts asks before it stops
them. A `/reload` hands them to the new extension instance together with
the runtime they run under; a changed profile then waits until the last
shell ends ([shells.md, Lifetime](shells.md#lifetime)).

Per command, the extension adds what only that run needs:

- the read-only switch in Plan mode;
- this session's "Deny and block" paths as extra `denyRead`;
- the git directories of a worktree.

`/sandbox` prints the effective configuration.

The runtime proxies network traffic (HTTP and SOCKS on localhost, with a
per-session auth token only the sandboxed child sees) and enforces the
allowlist there. The sandboxed process has no other route out.

## Scratch directory

Every session gets one scratch directory. The exact path comes from the first
source that is set:

1. `PI_PERMISSION_TMPDIR` (environment variable). This keeps its original
   meaning: it is a base directory, and the sanitized session id is always
   appended as a child directory. `PI_PERMISSION_TMPDIR=/var/scratch` gives
   `/var/scratch/<session-id>`. It does not expand `{sessionId}`: a literal
   `{sessionId}` in the value stays in the path before the appended session
   id. The value is resolved to an absolute path.
2. `scratch.dir` in the global config
   (`~/.pi/agent/permission-mode/permission-mode.json`):
   - Without `{sessionId}`: a fixed path, used exactly as written, with no
     session id appended. `~/some/path` gives `/home/<user>/some/path`, and
     every session uses that same directory.
   - With `{sessionId}`: a template. The token is replaced by the sanitized
     session id, and no other subdirectory is added.
     `~/some/path/sess-{sessionId}` gives
     `/home/<user>/some/path/sess-<session-id>`.
   - Leading `~` and `$HOME` expand. The value must be absolute (or start
     with `~` / `$HOME`) and contain no `..` traversal; an invalid value
     warns and falls back to the next source (the platform default).
3. The platform default, which is a base directory with the session id
   appended:
   - Linux and macOS: `/tmp/pi/<session-id>` (on macOS `/tmp` resolves to
     `/private/tmp`; both spellings are handled).
   - Windows: `<os.tmpdir()>\pi\<session-id>`, normally
     `%TEMP%\pi\<session-id>`.

The `<session-id>` is the safe folder name from `scratchDirName()`: the pi
session id with characters outside `A-Za-z0-9._-` replaced by `_`, leading
dots and underscores removed, or a pid-time name when the session has no id.
A resumed session therefore finds its earlier files.

A project `.pi/permission-mode.json` cannot set `scratch`.

### Creation, permissions and sweep

The directory is created at session start with mode `0700`; missing parent
directories are created too. If the directory already exists as a real
directory owned by you (for example a resumed session or a previous run), it
is reused: its existing files are kept, its mode is set to `0700`, the marker
is written, and its mtime is refreshed. A fixed `scratch.dir` that already
exists is handled the same way.

A symlink, a regular file, or a directory owned by another user is refused
rather than used or followed; a symlink in place of the parent base is
refused too. If creation fails, the session runs without a scratch directory
(with a warning), `TMPDIR` is not pointed at one, background shells are
unavailable, and there is no fallback to another path.

Pi session ids are timestamp plus a random UUID, not sequential, so another
user cannot practically guess an active session's directory name. If another
local user does pre-create the directory name, that only makes creation fail
for that session: their directory is not used. The sanitized session id is
not a secret; it is only a folder name.

With the default `/tmp/pi` base, all sessions on the host share the base,
which is created sticky and world-writable (`1777`) like `/tmp`. The default
Windows base is created normally. A custom `scratch.dir` or
`PI_PERMISSION_TMPDIR` path is not chmodded to `1777`: its parent keeps the
mode it already had.

Each created directory gets a hidden marker file,
`.pi-permission-modes-scratch` (mode `0600`), used by the safe sweep below.
The directory's modification time is refreshed at every session start, so an
active session is not swept by another session. Nothing is deleted at
shutdown: `/reload` and resume find their files again.

At every session start, stale directories untouched for 7 days are removed
(directories only; files and symlinks are never touched), with the current
session directory kept:

- Default `/tmp/pi` base: stale sibling directories under the base are
  removed.
- `PI_PERMISSION_TMPDIR`: keeps its original base-directory behavior; stale
  sibling directories under that base are removed. Do not point it at a
  directory that contains unrelated directories you want to keep.
- `scratch.dir` with `{sessionId}`: only sibling directories whose name
  matches the template's basename pattern and that contain the
  `.pi-permission-modes-scratch` marker are removed. Unrelated directories in
  that parent stay untouched. If `{sessionId}` is in a parent path segment,
  the parent varies per session and no sweep is done.
- `scratch.dir` fixed path: no sweep is done.

### What uses the scratch directory

- The awareness prompt names the exact path in sandboxed modes that allow
  writes, in unsandboxed modes (YOLO), and when the sandbox is unavailable. It
  is not advertised in read-only Plan mode, even though the directory itself
  stays writable there.
- `TMPDIR` inside bash points at the exact directory, for both sandboxed and
  unsandboxed commands. On Windows `TEMP` and `TMP` point there too. The
  sandbox runtime receives the path through `CLAUDE_CODE_TMPDIR` and
  `CLAUDE_TMPDIR`.
- The directory is appended to the active mode's `allowWrite` and counts as
  in-bounds for the prompt layer, even if a config removes `/tmp/pi` from
  `allowWrite`. No shared base directory is implicitly added: only the exact
  session directory is appended. In read-only Plan mode, only that directory
  stays writable, so `mktemp` and Python `tempfile` still work.
- `/sandbox` shows `Scratch dir: <path>` (or `(none)` when creation failed).
- Background shells keep their files under `<scratch>/shells/<id>/`
  ([shells.md](shells.md#background-shells)). Auto mode writes its verdict log
  to `<scratch>/verdicts.log` ([auto.md, Auto mode](auto.md#auto-mode)).
  On Linux, `inbound.cjs` is written once per session under the scratch
  directory for background-shell port relaying.

## Temp directories per platform

The runtime always allows writes to its own `/tmp/claude`. On macOS `/tmp`
is `/private/tmp` and both spellings are handled. The per-user macOS temp
dir under `/var/folders` is not writable; `TMPDIR` inside sandboxed bash
points at the session scratch directory instead.

A tool that hardcodes `/tmp` and ignores `TMPDIR` fails silently inside the
sandbox (the kernel denies the write, no prompt). Add `/tmp` to the mode's
`allowWrite` if you need such a tool, at the cost of sharing `/tmp` with
everything else on the host (and set `acknowledgeDefaults` so the
outdated-default warning stays quiet).

On Windows the default scratch base is `%TEMP%\pi`, so the default session
scratch directory is `%TEMP%\pi\<session-id>`; a `PI_PERMISSION_TMPDIR` or
`scratch.dir` override takes effect there as described above. `TMPDIR`,
`TEMP` and `TMP` inside sandboxed bash all point at the resolved session
scratch directory; the `/tmp/pi` entry of the stock `allowWrite` has no
effect there. The sandbox account's own `%TEMP%` is unrelated and invisible
to you.

## Linux glob limitation

The runtime drops glob patterns from `allowWrite`, `denyRead`, and
`denyWrite` on Linux; use literal paths there (macOS supports globs). A path
whose name happens to contain glob characters (`[wip] app`) is matched
literally too, since runtime 0.0.79.

This applies to the sandbox lists, not the `permission` policy globs, which
the extension matches itself.

## Violations reported to the model

When a sandboxed command tries to write outside the writable roots or to
reach a host the allowlist refused, its output ends with a
`<sandbox_violations>` block naming the path or host, so the model can adjust
instead of guessing.

Linux reports refused write attempts. A denied read returns nothing: there
is no failing syscall to observe. macOS reports both through the system
sandbox log.

The Linux report is best effort. It can list a write that landed in the
throwaway tmpfs over a read-denied directory. It misses Plan mode's
read-only refusals. After an in-place mode switch it still judges writes by
the lists of the mode the runtime was started with (the paths that changed
are reported as before the switch, or not at all).

Two kinds of line are dropped: `/dev` and `/proc` lines, and
`mach-lookup com.apple.GSSCred` lines (libpq's per-connection GSSAPI probe,
transparently recovered via password-auth fallback), in both the real
`process(pid) deny(1)` seatbelt shape and the normalized one. Other
`mach-lookup` lines and all `network-outbound` lines are kept.

A refused host that you could still allow is followed by a hint naming it
([network.md, Requesting access](network.md#requesting-access)).

## Placeholders and masked dotfiles

The runtime write-protects a fixed set of dotfiles and directories at the
project root: `.git/hooks`, `.gitconfig`, `.gitmodules`, shell rc files,
`.ripgreprc`, `.mcp.json`, `.vscode`, `.idea`, `.claude/{commands,agents}`.

When one is absent, it blocks the path by mounting `/dev/null` over the
first missing component. Because the project is writable, bubblewrap
materializes that mount point as a 0-byte read-only file. The runtime
removes these once no sandboxed command runs, and re-covers leftovers of a
crashed session on its next run.

Inside the sandbox those masks are character devices. So `git status` lists
them as untracked, and `git add -A` at the root fails with "can only add
regular files"
([troubleshooting.md](troubleshooting.md#git-add-fails-on-masked-dotfiles)).

Every existing ancestor of a protected path is a mount point inside the
sandbox on Linux. Renaming or removing such a directory from a sandboxed
command fails with `EBUSY`, and `rm -rf` of a nested repository leaves its
`.git/hooks` and the pinned directories behind. Run the removal outside the
sandbox (it prompts) if you mean it.

## Git worktrees and submodules

A project whose `.git` is a file (a worktree or a submodule) sandboxes
normally. The real git directory lies outside the project, so the extension
makes it and the shared common directory writable inside the sandbox, with
their `hooks`, `config`, and pointer files write-denied. It says so at
session start; `/sandbox` lists them.

The `.git` file is trusted only for a layout git itself creates:

- a worktree whose git dir points back at this `.git` file, or
- a submodule whose `core.worktree` is this project.

Anything else grants nothing. In Plan mode the git directories stay
read-only.

## Inside roots

The bash analysis reads every path-like argument as a local path. So
`ssh nas ls /mnt/user` prompts as an escape to `/mnt/user`, and approving it
runs the command unsandboxed. Exempting `ssh` arguments wholesale would hide
`ssh -i ~/.ssh/key` and the local side of `scp`.

`sandbox.insideRoots` names the roots instead:

```jsonc
"sandbox": { "insideRoots": ["/mnt/user", "/srv/backup"] }
```

A path under one of them is not an escape. The command neither prompts for
it nor runs unsandboxed; it runs inside the sandbox like any in-project
command. So a local write there is still refused by the sandbox, and a
local read is as allowed as any other read.

The file tools do not see the list (a `read` of `/mnt/user/x` still prompts
as outside the project). Nothing is forwarded to the runtime. Modes with
`sandbox.enabled: false` skip the escape heuristic anyway.

Literal paths, `~` expands, globs are ignored. Global config only: a project
may remove entries, never add one. `/sandbox` lists the roots.

## Unsandboxed commands

Some local tools need a resource the OS sandbox refuses, such as a Unix
socket for a CLI that talks to a background service. Approving a generic
out-of-project escape is too broad for this, because it also runs arbitrary
other commands unsandboxed. `sandbox.unsandboxedCommands` lists single
commands that may run without the OS sandbox:

```jsonc
"sandbox": {
  "unsandboxedCommands": ["docker"]
}
```

Only a single, simple command whose command name matches an entry exactly
qualifies; command-line arguments are allowed, and the match is on the
command head only. Entries without `/` match only a bare command name with no
path separator, so `./docker`, `/tmp/docker` and a path-spoofed copy do not
match. Entries with `/` match that exact absolute or `~`-expanded head path. Any
chain (`&&`, `||`, `;`), pipe, subshell, command or process substitution,
backtick, heredoc, redirection, leading `NAME=value` assignment, glob,
variable in the head, or unknown/unparseable line makes the command
ineligible. The head is matched exactly: `env docker` matches `env`, not
`docker`. Any listed command is allowed, whether it is a compiled program or
an interpreted program (`sh`, `bash`, `python3`, `node`, ...).

This bypasses only the OS sandbox. The normal `bash` policy applies first:
`deny` blocks the command, `ask` prompts as a normal policy ask (and runs it
unsandboxed once approved), and `allow` lets the matched command run
unsandboxed without the generic escape or sandbox-unavailable prompt. A
chain containing an approved command plus anything else does not inherit the
bypass.

The security trade-off is deliberate: every listed entry runs with your full
user rights, outside every sandbox boundary (filesystem, network and kernel
restrictions). List only exact commands you trust for that, and never anything
the sandbox can write to or replace: a writable program is a way to turn the
entry into arbitrary commands. A shell, interpreter or wrapper entry lets it
run other commands unsandboxed. The list is global config only; a project
config may remove entries, never add one. `/sandbox` lists the entries.

## Unix sockets

The sandbox refuses every Unix socket connection on macOS, the ssh-agent's
included. So git over SSH fails even when the keys live in the agent and
`~/.ssh` stays masked. `sandbox.allowUnixSockets` lists sockets a sandboxed
command may connect to (forwarded as the runtime's `network.allowUnixSockets`,
a Seatbelt `subpath` rule):

```jsonc
"sandbox": {
  "allowUnixSockets": ["$SSH_AUTH_SOCK"],
  "allowRead": ["~/.ssh/config", "~/.ssh/known_hosts"]
}
```

- The entry `$SSH_AUTH_SOCK` is the agent socket pi was started with (the
  launchd path changes with every login, so a literal path goes stale).
- `~` and `$HOME` expand, and every entry is resolved to its real path
  (`/var/run` is `/private/var/run`).
- An entry that is relative, unset or missing is dropped.

With the agent open and the host on the allowlist, git over SSH
authenticates through the agent and reaches the host through the proxy. The
`allowRead` carve-outs above let ssh read its host aliases and known hosts
while the keys stay masked. Plain `ssh host cmd` still cannot connect, since
only git's ssh is routed through the proxy.

The trade-off: any sandboxed command can then use every key loaded in the
agent, towards any host on the allowlist. Load only the keys you want
reachable from the sandbox, or use HTTPS with a scoped token
([network.md, Git authentication](network.md#git-authentication)).

macOS can filter Unix sockets by path: Seatbelt emits `subpath` rules for
the named sockets. Linux uses a seccomp BPF filter that blocks every
`socket(AF_UNIX, ...)` call as a whole and cannot filter by path, so the
runtime ignores `network.allowUnixSockets` there. That is why the Linux-only,
all-or-nothing `sandbox.linux.allowAllUnixSockets` switch exists
([Linux](#linux)); macOS already has the narrower
`sandbox.allowUnixSockets` list.

Linux and Windows ignore the key. Global config only: a project may remove
entries, never add one. `/sandbox` lists the resolved sockets.

## Local binding

`sandbox.allowLocalBinding` says whether a sandboxed command may listen on a
local port and whether this machine may connect to it while the command
runs: a dev server under test, a preview you open in the browser.

It is on unless set. A project config may set it to `false`, never back to
`true`. Version 2.5.0 spelled it `macos.allowLocalBinding` inside the
`sandbox` block; that spelling is still read, and an explicit top-level
value wins over it.

What it does differs per platform:

- **macOS.** The profile otherwise allows direct TCP only to the proxy's own
  ports, so nothing can listen and a raw TCP client that does not speak
  proxy protocols (`libpq`, database CLIs) cannot reach a loopback service.
  The key maps to the runtime's `network.allowLocalBinding`: sandboxed bash
  may bind or accept on local ports and connect to loopback directly; every
  other host still goes through the allowlist. The runtime cannot separate
  the two, so turning it on opens loopback services without a prompt.
  Costs:
  - loopback services are not sandboxed (a Postgres with `trust`
    authentication on loopback, the `initdb` default, is passwordless
    superuser access for any sandboxed command, so give the agent its own
    role and password);
  - bind and inbound are allowed on all interfaces (a `0.0.0.0` dev server
    is reachable from the LAN while it runs; bind `127.0.0.1`);
  - a process that backgrounds itself survives the command on macOS with its
    profile still applied.

  `false` restores the runtime default: no listening, loopback through the
  proxy and its prompt only
  ([troubleshooting.md, macOS loopback services](troubleshooting.md#macos-loopback-services)).
- **Windows.** Loopback is a mode of the installed firewall set, open or
  closed, chosen at `/sandbox install`: open unless every sandboxed mode
  sets the key to `false`. Open, a listener is reachable from this machine
  while the command runs and dies with it; closed, a sandboxed command
  cannot listen and reaches local services through the proxy only. Every
  session gets the installed mode whatever its mode's key says. Selecting
  a mode whose value differs says so once per mode and session, and
  `/sandbox` shows the installed mode
  ([troubleshooting.md, Loopback mode on Windows](troubleshooting.md#loopback-mode-on-windows)).
- **Linux.** The sandbox has a network namespace of its own, so a sandboxed
  command may listen but this machine cannot reach it, whatever the key
  says. Managed jobs will relay declared ports to the host; until then the
  key has no effect on Linux.

Loopback services on this machine are otherwise reached through the proxy
like any other host. `localhost` needs the live prompt's approval once per
session, on every platform
([network.md, Allowlist](network.md#allowlist)).

## Strict home

Reads outside the project are deny-listed, not allow-listed. The sandbox
blocks only `denyRead` and lets everything else under `~` be read so
toolchains work.

`allowRead` turns that around for a mode: deny the whole home directory, then
re-open only what the toolchain needs. Paste into a mode's `sandbox` and trim
the list:

```jsonc
"denyRead": ["~"],
"allowRead": [".", "/tmp/pi", "~/.gitconfig",
              "~/.cache", "~/.config", "~/.local", "~/.npm", "~/.nvm",
              "~/.cargo", "~/.rustup", "~/go", "~/.pyenv", "~/.gem"]
```

- Keep `.` in the list: a read-only mode (Plan) does not re-expose the
  project through `allowWrite`, and without it the project itself reads as
  empty.
- Keep `~/.gitconfig`, or every `git commit` inside the sandbox fails with
  "Author identity unknown" (the sandbox reports the file as absent, not as
  denied).
- The extension re-opens its own runtime directory automatically (the
  sandbox's seccomp helper lives there). The interpreter that runs pi does
  not need to be listed, only what the agent's commands execute (`~/.nvm`,
  `~/.cargo`, a venv outside the project).
- Everything under `~` that is not listed reads as absent inside bash (Linux
  mounts an empty directory over it; no error, no prompt), so a tool that
  needs a home path you left out fails silently. `/sandbox` shows the lists,
  and the awareness section tells the model what is masked.
- `~/.config` and `~/.local` are where most CLIs keep both their settings and
  their tokens. Leave them out only if the agent never needs those tools.
- A more specific `denyRead` or a session block inside a carve-out still
  wins. A project config may remove carve-outs, never add them.
- `~/.pi/agent/auth.json` in the default `denyRead` means a `pi` started from
  inside sandboxed bash cannot authenticate. Remove it if you spawn nested pi
  sessions that way.

## macOS

One switch the runtime offers only on macOS, under `sandbox.macos` with the
runtime's own name.

It is off unless set, accepted but without effect on Linux and Windows, and
settable only in the global config: a project may turn it off, never on.
Enable it for one mode (a custom "Build + cloud" mode, say) rather than for
every sandboxed mode.

```jsonc
"sandbox": {
  "macos": { "enableWeakerNetworkIsolation": true }
}
```

**`enableWeakerNetworkIsolation`.** On macOS, Go programs verify TLS
certificates through the system's `trustd` daemon over Mach IPC, not through
a certificate file. So `SSL_CERT_FILE` changes nothing, and the profile's
denial of that lookup makes `gh`, `kubectl`, `terraform`, and `gcloud` fail
with `x509: OSStatus -26276`. The switch allows the lookup.

Cost: `trustd` fetches revocation and issuer URLs named in the certificates
it is handed, outside the proxy and its allowlist, so a sandboxed process
can move data out through a crafted certificate. The runtime calls the
switch "weaker network isolation" for that reason
([troubleshooting.md, macOS Go TLS](troubleshooting.md#macos-go-tls)).

`/sandbox` shows the switch; off macOS it says "no effect here". The
awareness section tells the model about the Go TLS limit while it is off.

### GPU / Metal access

**`gpu` (`sandbox.macos.gpu`).** Creating a Metal device (Apple Silicon),
what MLX, Metal compute and GPU-accelerated transcription/TTS need, takes two
system rights the stock profile denies: `iokit-open` on the GPU driver's
user-client (`AGXDeviceUserClient`) and a `mach-lookup` on
`com.apple.windowserver.active`, the daemon that arbitrates the GPU. The
switch allows the WindowServer lookup in the runtime config (`allowMachLookup`).

⚠️ Known limitation: the `iokit-open AGXDeviceUserClient` line has no hook in
the runtime yet - it is hard-coded out of the generated profile, so Metal
device creation still fails with `No Metal device available` until
`@anthropic-ai/sandbox-runtime` grows an equivalent option. The switch is
wired now so the runtime change lands as a one-line follow-up.

Cost of the lookup: anything sandboxed can talk to WindowServer; treat it as
part of the GPU driver's attack surface. Activate only for ML workloads in
this sandbox, and only in global config - a project may set `false`, never
`true`.

```jsonc
"sandbox": {
  "macos": { "gpu": true }
}
```

## Inside roots

The bash analysis reads every path-like argument as a local path, so
`ssh nas ls /mnt/user` prompts as an escape to `/mnt/user`, and approving it
runs the command unsandboxed. Exempting `ssh` arguments wholesale would hide
`ssh -i ~/.ssh/key` and the local side of `scp`. `sandbox.insideRoots` names
the roots instead:

```jsonc
"sandbox": { "insideRoots": ["/mnt/user", "/srv/backup"] }
```

A path under one of them is not an escape: the command neither prompts for
it nor runs unsandboxed, it runs inside the sandbox like any in-project
command, so a local write there is still refused by the sandbox and a local
read is as allowed as any other read. The file tools do not see the list (a
`read` of `/mnt/user/x` still prompts as outside the project), nothing is
forwarded to the runtime, and modes with `sandbox.enabled: false` skip the
escape heuristic anyway. Literal paths, `~` expands, globs are ignored.
Global config only: a project may remove entries, never add one. `/sandbox`
lists the roots.

## Linux

A sandboxed command has a network namespace of its own, with its own
loopback. A server it starts is unreachable from this machine, and a
background shell's server is reached through bash's `expose` parameter,
which relays ports into the shell
([shells.md, Network](shells.md#network)).

For that relay the directory of the node binary that runs pi is readable
inside the sandbox in every mode (next to the runtime's own package).

Two switches the runtime offers only on Linux, under `sandbox.linux` with the
runtime's own names. Same rules as the macOS block: off unless set, accepted
but without effect elsewhere, global config only (a project may turn one off,
never on).

```jsonc
"sandbox": {
  "linux": { "allowNestedUserNamespaces": true }
}
```

**`allowNestedUserNamespaces`.** Since runtime 0.0.80 a sandboxed command
stays in the namespaces made for it. It cannot create a user namespace or a
mount namespace of its own. Programs that sandbox themselves that way stop
working inside the sandbox:

- Chromium and Electron (so Playwright and Puppeteer with the bundled
  browsers);
- rootless podman and buildah;
- a nested bubblewrap;
- `unshare -r`.

They fail with `EPERM` on the `unshare` or `clone` call, and the message
rarely names the cause. The switch lifts the restriction for the mode.

Cost: a process that can build its own user and mount namespaces has more of
the kernel's attack surface available to it. The bubblewrap profile, the
write bounds, the masked reads and the network allowlist still apply.

Where the program offers it, running it without its own sandbox
(`chromium --no-sandbox`, Playwright's `chromiumSandbox: false`) needs no
switch. The OS sandbox contains it either way.

```jsonc
"sandbox": {
  "linux": { "allowAllUnixSockets": true }
}
```

**`allowAllUnixSockets`.** Off unless set. This switch is Linux-only because
Linux's seccomp filter cannot limit Unix sockets by path; macOS already has
the path-scoped `sandbox.allowUnixSockets` list
([Unix sockets](#unix-sockets)), and this Linux switch is never emitted in
the macOS runtime config. Linux normally refuses every
`socket(AF_UNIX, ...)` call, so applications that use a Unix socket fail with
`EPERM`: the 1Password CLI (its desktop-app support), ssh-agent clients,
D-Bus clients, and the Docker CLI among them
([troubleshooting.md, Unix sockets on Linux](troubleshooting.md#unix-sockets-on-linux)).
The switch tells the runtime to skip that seccomp filter, so every sandboxed
command can connect to every Unix socket the user can access: the 1Password
desktop support socket, the ssh-agent, D-Bus and desktop services, and the
Docker socket. Membership in the `docker` group makes this root-equivalent.
On Linux the runtime notes that this also unblocks VM sockets (`AF_VSOCK`).
Because the runtime skips its seccomp helper, the Linux write-violation
observer and the seccomp namespace restriction are not active either.

The bubblewrap profile, writable paths, masked reads and the network
allowlist still apply, but the kernel-level Unix-socket boundary is gone.
Apps still need their ordinary writable state paths; the 1Password CLI, for
example, may need write access to its runtime pid file. Use this switch only
in an explicit custom mode that needs one of these tools, never in the stock
Build mode, and turn it off when that mode is not in use.

The namespace restriction is enforced by the seccomp helper, or by bubblewrap
0.8 and newer when it is not installed setuid. Where neither applies, nothing
limits namespaces and the runtime says so under `SRT_DEBUG`
([troubleshooting.md, nested sandboxes on Linux](troubleshooting.md#nested-sandboxes-on-linux)).

## Windows

On native Windows the sandbox is the runtime's own Windows backend (alpha in
`@anthropic-ai/sandbox-runtime`). It is a different mechanism from bubblewrap
and `sandbox-exec`, with the same profile keys on top:

- Each command runs in Git Bash **as a separate local account**,
  `srt-sandbox`, started through the bundled `srt-win.exe` helper. Anything
  the command spawns, by any route, still carries that account.
- The network allowlist is enforced by a Windows Filtering Platform rule
  keyed on that account. The account can connect only to the extension's
  loopback proxy, which applies the allowlist and the live prompt as on
  Linux. DNS lookups are not fenced (the system resolver answers them),
  connections are.
- The profile becomes NTFS permission entries for that account. They are
  added when the runtime initializes and removed when it resets: `allowWrite`
  grants Modify, `allowRead` grants Read and Execute, `denyRead` and
  `denyWrite` add Deny entries that win over a grant above them.

The account has no rights of its own on your files. So on Windows reads are
what the profile grants, not "everything but the denies".

### Reading your profile and the tool roots

Whether your user profile is among the readable roots is decided at
`/sandbox install`:

- **With the profile read grant (default Yes).** The grant makes the profile
  readable minus its exclusion list (`.ssh`, `.gnupg`, `.aws`, `.azure`,
  `.kube`, `.docker`, `.config\gh`, browser profiles, the Windows credential
  vaults, the local Temp folder), for every sandboxed session on the
  machine. Tools installed for your user alone then run, and npm, pip,
  NuGet, Maven, Gradle and git find your configuration. The grant's
  variables `NPM_CONFIG_USERCONFIG`, `PIP_CONFIG_FILE`, `MAVEN_ARGS`,
  `RUSTUP_HOME` and `CARGO_HOME` point them at your files.
- **Without the grant.** The stock profiles grant read access to the
  per-user tool roots that exist on the machine: `AppData\Local\Programs`,
  npm, pnpm, Volta, fnm, nvm, Scoop, WinGet, pip's user scripts, pyenv, uv,
  `.local\bin`, `go\bin`, `.dotnet\tools`, `.bun\bin`, `.deno\bin`,
  `.cargo\bin`. Such tools still run, and nothing else of your profile.

A mode that sets `allowRead` itself replaces that list. With the grant, an
`allowRead` inside the profile is redundant and left out (a store on the
exclusion list named on purpose is the exception).

HOME inside the sandbox is the sandbox account's either way. Your global git
config and identity travel along (see below).

Denies outside every grant are dropped before they reach the runtime: the
account cannot read there in the first place, and the runtime stamps each
deny's parent folder too. With the grant a deny inside the profile counts
and rides along; one on an excluded store is already in force.

The credential list holds in both cases: the stores are excluded by the
grant, or unreadable with everything else
([troubleshooting.md, Reading your profile on Windows](troubleshooting.md#reading-your-profile-on-windows)).

### Install

Git for Windows (for all users, under Program Files, or readable through the
profile read grant or the mode's `allowRead`) is required, plus one elevated
`/sandbox install` per machine (one UAC prompt). It creates the account and
a random password stored encrypted machine-wide. It also installs the
firewall set, with loopback open unless every sandboxed mode sets
`sandbox.allowLocalBinding` to `false` ([Local binding](#local-binding)).

The install then asks whether your profile should be readable to sandboxed
commands (see above; minutes the first time, with a progress line per
folder). It records the denied paths of your global config's modes that lie
inside the profile as exclusions of that grant, so no session has to write
them.

A new release of the runtime can need the install again: the footer says so
and the sandboxed modes prompt until it ran (in place, one UAC prompt). An
install made with other options asks before it is replaced.

`/sandbox uninstall` removes all of it, the profile read grant and the write
grants kept between sessions included. An install answered No also removes a
profile read grant an earlier install recorded (minutes, and refused while
another pi session runs a sandboxed command).

Until installed, the sandboxed modes prompt before every bash command, as
when the sandbox is unavailable anywhere
([troubleshooting.md, Windows sandbox install](troubleshooting.md#windows-sandbox-install)).

### Self-check

The backend only adds entries for its account, so it is as tight as the
permissions already on the machine.

Before the first command the extension runs a probe inside the sandbox. The
project's parent folder and the drive root must not be writable (a folder
created directly at a drive root grants every local user Modify, so sibling
projects would be writable).

A parent the account cannot read (a project inside your profile) is reported
once but keeps the sandbox active: that is tighter, not weaker. A failed
probe degrades to prompting and says why
([troubleshooting.md, Windows sandbox self-check](troubleshooting.md#windows-sandbox-self-check)).

Folders the profile grants write access to are not probed.

### What the command sees

The sandboxed process starts from the sandbox account's own profile with the
broker's `PATH` and the proxy variables.

The extension adds your shell environment minus the account's identity and
profile paths (`USERNAME`, `USERPROFILE`, `APPDATA`, `HOME`, ...), the temp
and path variables, and the proxy and CA variables the runtime sets. So
`PI_*` and your tool settings arrive as on Linux. `TMPDIR`, `TEMP` and `TMP`
point at the session scratch directory.

Your global git config is copied into the command folder and read as
`GIT_CONFIG_GLOBAL`, since the account has no `.gitconfig` of yours
(withheld by a mode that masks `~/.gitconfig`; your `user.name` and
`user.email` are exported either way). With the profile read grant, the
grant's configuration-file variables come first and these win.

The command runs under a write-restricted token. So Schannel, the TLS stack
of `curl` (both builds, Git for Windows' included), PowerShell's
`Invoke-WebRequest` and .NET cannot complete a TLS handshake inside the
sandbox. git (OpenSSL backend), Node, Python and Go programs work. git and
cargo are told to skip certificate revocation checks, which cannot leave
the fence
([troubleshooting.md, TLS revocation on Windows](troubleshooting.md#tls-revocation-on-windows)).

### Differences from Linux and macOS

- Plan mode (or any `writable: false` mode) re-initializes the runtime on
  the switch instead of dropping writes per command: grants are permission
  entries stamped at initialize time. The switch takes a moment (the
  runtime copies the entries over every granted tree, and pi is blocked
  while it does), so it starts one quiet second after the last cycle step:
  cycling through several modes pays for the last one only. The footer
  says "applying sandbox profile" meanwhile; a bash call that arrives
  during it is refused with "run the command again".
- Write grants on project roots are kept between sessions, so only the first
  session in a project pays for the walk. `/sandbox uninstall` removes them.
- Every change of the runtime profile restarts the runtime here. So while
  background shells run, a switch that changes it asks first (modes with
  the same profile, such as the stock Default and Build, switch without a
  question; [shells.md, Lifetime](shells.md#lifetime)).
- A session block ("Deny and block") still rides along per command: denies
  are the one per-command filesystem change the backend supports.
- Programs installed for your user only are reachable through the install's
  profile read grant, or the tool roots the stock profiles grant without it
  ([troubleshooting.md, Per-user tools on Windows](troubleshooting.md#per-user-tools-on-windows)).
- A project on a mapped network drive or a UNC path is refused
  ([troubleshooting.md, Mapped drive or UNC project on Windows](troubleshooting.md#mapped-drive-or-unc-project-on-windows)).
- Loopback is an install-time mode of the firewall set. Open (the default),
  a sandboxed command can listen on a port and anything on this machine can
  connect to it while the command runs, so a dev server started inside a
  command is reachable from your browser (on Linux the sandbox's loopback is
  its own and it is not). Services on this machine (`localhost`) are
  reached directly, without the proxy or a prompt. Bind servers to
  `127.0.0.1`; one bound to `0.0.0.0` answers on the LAN as far as Windows
  Firewall lets it. Closed, nothing listens and `localhost` goes through the
  proxy like any other host, with the live prompt's approval once per
  session. A mode's `sandbox.allowLocalBinding` cannot switch between the
  two; selecting a mode whose value differs says so
  ([Local binding](#local-binding)).
- Background processes die with the command here too: the runner holds them
  in a job object, so a server has to be started and used within one
  command (`server & sleep 30; curl ...; kill %1`).

`/sandbox` shows the account, the Git Bash in use, the staged helper, the
installed loopback mode and whether your profile is readable. The awareness
section tells the model about the account, what is readable, loopback and
which TLS clients work.

## Platforms

| Platform | Sandbox | Notes |
|---|---|---|
| Linux, WSL2 | bubblewrap plus a seccomp write observer | needs `bubblewrap`, `socat`, `ripgrep` on `PATH`; Ubuntu 24.04 and newer need an AppArmor exception ([troubleshooting.md](troubleshooting.md#bubblewrap-namespaces)); programs that sandbox themselves need the [Linux](#linux) switch |
| macOS | `sandbox-exec` | no extra packages; globs allowed in the path lists; [local binding](#local-binding) opens loopback directly; Go TLS verification needs the [macOS](#macos) switch |
| WSL1 | none | no user namespaces; reported as unsupported, the sandboxed modes prompt instead |
| Windows | the runtime's native backend (alpha): a separate local account, a firewall rule keyed on it, NTFS permission entries | needs Git for Windows and one elevated `/sandbox install`; see [Windows](#windows). Until then the sandboxed modes prompt instead |

When the sandbox is unavailable, Default, Plan, and Build show
`(!) <reason>` in the footer, and in-project bash that would have been
sandboxed prompts for confirmation instead. You are never silently
unprotected.
