# pi-permission-modes

> Fork of [wynainfo/pi-permission-modes](https://github.com/wynainfo/pi-permission-modes) at version 2.7.2, published as `@peterwwillis/pi-permission-modes`. Starting with version 2.8.0, this fork's release numbers diverge from upstream's.

[![CI](https://github.com/peterwwillis/pi-permission-modes/actions/workflows/ci.yml/badge.svg)](https://github.com/peterwwillis/pi-permission-modes/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Switchable, **user-definable** permission modes for the [pi](https://pi.dev)
coding agent. A mode bundles an **OS-level sandbox profile** with an
**allow / ask / deny policy** for every tool the agent has. Five modes ship
by default - **Default -> Plan Mode -> Build -> Auto -> YOLO** - and you can
retune them or add your own.

It is the most complete integration of Anthropic's `sandbox-runtime` for pi,
with the usability work on top: one keystroke switches the mode, network
prompts pause the command instead of failing it, the model is told its
boundaries so it works within them, and every blocked step points at the
documentation that explains it. **Linux** (including WSL2), **macOS** and
**Windows** are supported.

![pi in Build mode asking before a read outside the project: Allow once, Allow for session, Deny, Deny and block; the footer shows the sandboxed mode, the filtered network and two background shells](https://raw.githubusercontent.com/peterwwillis/pi-permission-modes/main/misc/screenshot-pi-permission-modes.png)

The complete reference lives in [`docs/`](docs/index.md) and ships with the
extension, so the agent can read it too. [SECURITY.md](SECURITY.md) has the
threat model, [CHANGELOG.md](CHANGELOG.md) the releases, and
[CONTRIBUTING.md](CONTRIBUTING.md) how to hack on it and how CI and automated
releases work.

## Quick start

```bash
pi install npm:@peterwwillis/pi-permission-modes
```

On **Linux** (including **WSL2**) the sandbox also needs three system packages
on `PATH`:

```bash
# Debian / Ubuntu / WSL2
sudo apt install -y bubblewrap socat ripgrep
```

## Verify

1. Start pi in any project - the footer shows a mode indicator, e.g. `Default`.
2. Switch to Build (`alt+m` until `Build`, or `/perm build`):
   - sandbox active -> `Build (sandboxed in project dir)`;
   - otherwise -> `Build (!) sandbox-runtime missing ...` plus a fix-it notification.
3. `/sandbox` prints the active sandbox configuration (or why it's unavailable).

## Install

`pi install` fetches the package and runs `npm install` for you, so
`@anthropic-ai/sandbox-runtime` comes along automatically; the pi SDK is
provided by the host. Node 22.12 or newer is required (pi itself needs
22.19).

### Other install methods

- `pi install git:github.com/peterwwillis/pi-permission-modes` - straight from GitHub (the latest release)
- `pi install npm:@peterwwillis/pi-permission-modes@2.8.0` - pin a version (`pi update --extensions` won't advance it)
- `pi install git:github.com/peterwwillis/pi-permission-modes@dev` - the development branch; may break between releases
- `pi install -l npm:@peterwwillis/pi-permission-modes` - project-local install (`.pi/npm/`, shareable with your team)
- `pi update --extensions` - pull the latest release, whichever way you installed

### Platform notes

**Linux.** Ubuntu 24.04 and newer (desktop and server; WSL2 images usually
do not) restrict unprivileged user namespaces through AppArmor, and every
sandboxed command fails with `bwrap: ... Operation not permitted`. Nothing
runs unsandboxed. The fix is a small AppArmor profile or one sysctl:
[docs/troubleshooting.md](docs/troubleshooting.md#bubblewrap-namespaces).
WSL1 has no user namespaces at all; the sandbox reports it as unsupported.

**macOS.** The sandbox uses the built-in `sandbox-exec` - no extra packages.
Go tools (`gh`, `kubectl`, `terraform`) need an opt-in switch per mode
([docs/sandbox.md](docs/sandbox.md#macos)); loopback services and local
ports are open unless a mode turns `sandbox.allowLocalBinding` off
([docs/sandbox.md](docs/sandbox.md#local-binding)).

**Windows (alpha).** The sandbox is the runtime's native Windows backend:
commands run as a separate local account behind a firewall rule keyed on
it, with the profile as NTFS permissions. It needs Git for Windows and one
`/sandbox install` in pi (one UAC prompt, then one question: whether your
user profile is readable to sandboxed commands, minus the credential
stores). Until then the sandboxed modes degrade to *prompting only*.
Details and limits: [docs/sandbox.md](docs/sandbox.md#windows).

## Modes

Cycle with **`alt+m`** by default (customizable below), or set directly with
**`/perm <mode>`**. The current mode is persisted per session (survives
`/reload`, resume, and branch navigation) and shown in the footer.

Default, Plan Mode, Build and Auto all run in-project `bash` inside the OS
sandbox. The default footer shows the mode, network state, and configured
shortcuts — e.g. `Build (sandboxed in project dir, alt+m)  Network: filtered (alt+n)` —
with the network chip green while the domain allowlist filters and orange when
open (see [Network](#network)). Only YOLO is unsandboxed. Labels are plain text
(no icons); the mode shortcut cycles in the order below. The table describes the
**shipped defaults** — every mode is data and can be retuned, and you can add
your own ([docs/modes.md](docs/modes.md)).

| Mode | Behavior |
|------|----------|
| **Default** | Confirm every `bash`/`edit`/`write`; reads are free. Approved **in-project** `bash` runs **sandboxed** (writes confined to the project). |
| **Plan Mode** | Reads are free; in-project `bash` runs **sandboxed read-only**, so only read commands work. The one mutation allowed without confirmation is creating or editing **Markdown** inside the project. A system-prompt addition steers the model to write a plan to `plan/<date>_<description>.md`, render it with the **`show_plan`** tool, and hand over: an **Accept / Decline** prompt follows the plan ([approving a plan](docs/modes.md#approving-a-plan)). |
| **Build** | Reads, writes, and `bash` **inside the project** run with no confirmation; in-project `bash` runs **sandboxed**. |
| **Auto** | Build, but what Build would ask you about is **judged by a classifier** (a small side model call) against your task: a green check or a red cross in the conversation instead of a prompt. The judge never sees the agent's reasoning or tool output; a refusal is final until you say otherwise ([docs/auto.md](docs/auto.md)). |
| **YOLO** | Never prompts, never sandboxes, no protected-path backstop. Can do anything the current user can. |

In every mode except YOLO: **out-of-project** access prompts; `bash` that
reaches outside the project or **escalates privileges** (`sudo` and friends,
detected even through wrappers and `bash -c` scripts) prompts, and runs
**unsandboxed** once you approve it; `edit`/`write` to **protected paths**
(`.git/`, `.env`, dotfiles, ...) are hard-blocked. When the sandbox is
unavailable, the sandboxed modes show `(!) <reason>` in the footer and
in-project `bash` **prompts** instead; in a classifier mode such as Auto, the
classifier still judges the ask first. You are never silently unprotected.

### At a glance

The current mode is persisted per session and shown in the footer, next to
the network state: `Build (sandboxed in project dir, alt+m)  Network: filtered (alt+n)`.

| Command | What it does |
|---|---|
| `alt+m` (default), `/perm <mode>` | Cycle or switch the mode |
| `/perm list` | List every mode with its description, marking the current one |
| `alt+n` (default), `/net ...` | Toggle network filtering; allowlist, grants, denies |
| `/perm init` | Write a full copy of the stock defaults to the global config |
| `/perm clear-approvals`, `/perm blocks`, `/perm unblock <path>` | Session grants and "Deny and block" paths |
| `/perm verdicts` | This session's Auto verdicts |
| `/plan approve`, `/plan status` | Plan approval |
| `/shells` | List and stop background shells |
| `/sandbox` | The active sandbox configuration |
| `pi --perm <mode>`, `pi --no-sandbox` | Start mode; keep the modes, drop OS sandboxing |

Network requests to hosts outside the allowlist **pause while you're asked**
(*Allow for session / Allow forever / Deny*); the model can also ask for hosts
up front with `request_network_access`
([docs/network.md](docs/network.md)). Prompts for an out-of-project path
offer **Deny and block**, which masks the path for the rest of the session
([docs/permissions.md](docs/permissions.md#deny-and-block)). Git over SSH
cannot authenticate inside the sandbox (`~/.ssh` is masked); use HTTPS with a
fine-grained token ([docs/network.md](docs/network.md#git-authentication)).

- **`alt+n`** toggles filtering for the session by default: `Network: filtered`
  (green) ⇄ `Network: open` (orange) in the footer.
- **`/net`** — `status` (allowlist, session grants/denies), `allow <domain…>`
  (grant for the session), `open` / `restrict` (same toggle), `reset`
  (forget session grants/denies).
- The model has a **`request_network_access`** tool: it names the domains and a
  reason, you approve or deny — one prompt can cover several domains (e.g. all
  hosts an install needs). Denied hosts stay denied for the session (no
  prompt-storms from retrying installers), and any blocked host is reported in
  the command output so the model knows exactly what happened instead of
  guessing at proxies.
- "Allow forever" persists the domain to the active mode's allowlist in your
  global config. Set a mode's `sandbox.askOnBlockedHost` to `false` to restore
  silent denying.

Grants, denies, and the open toggle are **session-scoped** (except "Allow
forever") and apply instantly — no sandbox restart.

### CLI flags

- `--perm <mode>` — start in a given mode (any defined mode name).
- `--no-sandbox` — disable the OS sandbox for the sandboxed modes (falls back to
  AST/heuristic gating + prompts).

### Session approvals

When a mode `ask`s, the prompt offers **Allow once / Allow for session / Deny**.
"Allow for session" remembers that action (per mode) so it isn't re-asked for the
rest of the session. For **bash**, the grant is keyed on the command names
extracted from the chain, and **every** name must already be granted for a
command to pass silently — approving `git` does *not* cover a later
`git status && curl … | sh` (that chain prompts again, and approving it grants
`git` *and* `curl`). Clear them with `/perm clear-approvals`.

---

## How protection works

Two independent layers compose:

1. **Policy engine** (`allow` / `ask` / `deny`): every tool call resolves
   against the active mode's policy for its surface (bash, file tools, the
   project boundary, web search, extension tools, skills). For **bash**, the
   command line is parsed with **tree-sitter** and every command it contains,
   nested ones included, is judged separately; out-of-project paths and
   privilege escalation are detected structurally
   ([docs/permissions.md](docs/permissions.md)).
2. **OS sandbox** (`@anthropic-ai/sandbox-runtime`): the real enforcement for
   bash. In-project bash runs wrapped by `bubblewrap` (Linux), `sandbox-exec`
   (macOS) or a separate local account (Windows), with **writes** confined to
   the profile's `allowWrite`, the profile's `denyRead` secrets unreadable,
   and network traffic filtered by a domain allowlist, regardless of what the
   command does ([docs/sandbox.md](docs/sandbox.md)).

So a `bash` command that policy says `allow` still runs **sandboxed**; `ask`
prompts, then runs sandboxed, or **unsandboxed** for an escape you approve;
`deny` never runs. Only the model's `bash` tool is OS-sandboxed; the file
tools are governed by the policy engine and the protected-path backstop.
While a sandboxed mode is active, the model is told its boundaries in the
system prompt, so it picks paths and hosts that work. [SECURITY.md](SECURITY.md)
has the full threat model and the known limitations.

**Background shells.** A dev server, a watcher or a long build runs as a
background shell (`bash` with `run_in_background: true`) under the same
sandbox and the same prompts; the model reads it with `bash_output`, stops
it with `kill_shell`, and is told when it ends. `/shells` lists and stops
them. On Linux `expose` relays ports into the shell so you can open its
server in a browser ([docs/shells.md](docs/shells.md)).

## Configuration

Modes are data, layered in this order:

1. **Stock defaults** - `permission-mode.defaults.json`, shipped with the
   extension. Run **`/perm init`** to drop a full copy at the global path.
2. `~/.pi/agent/permission-mode/permission-mode.json` (**global, full
   authority**): redefine built-in modes, add your own, set `defaultMode` and
   `cycleOrder`, and configure `statusFormat` / `keyBindings`. (Stable location,
   independent of where `pi install` placed the extension.)
3. `<project>/.pi/permission-mode.json` (**project, tighten-only**): may only
   make an existing mode *stricter*. Its permission policy is applied as a
   most-restrictive overlay (so it can only `ask`/`deny` more, never loosen — no
   matter what patterns it uses), and its sandbox is intersected/unioned the
   stricter way. A project config **cannot** add modes, change defaults, override
   the global footer/shortcuts, or widen anything. Opening an untrusted repo can
   never weaken your protection.

A mode has a `sandbox` block (what bash may read, write and reach) and a
`permission` block (an `allow` / `ask` / `deny` per tool, as a single action
or a glob map). A redefined mode keeps every stock field you leave out. The
values you set replace the stock values (lists replace wholesale), and groups
still compose with the mode's own fields last (see Groups below). A global
config that gives Build its own network allowlist and asks before every `rm`:

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/peterwwillis/pi-permission-modes/main/schemas/permission-mode.schema.json",
  "defaultMode": "default",
  "cycleOrder": ["default", "plan", "build", "auto", "yolo"],
  "statusFormat": "%m (%M) | Network: %n (%N)", // optional full footer replacement
  "keyBindings": {                              // global only; string or string[]
    "sandbox": ["alt+m", "ctrl+j"],             // [] disables the mode-cycle shortcut
    "network": "alt+n"                          // [] disables the network shortcut
  },
  "modes": {
    "build": {
      "sandbox": { "network": { "allowedDomains": ["github.com", "*.github.com", "registry.npmjs.org"] } },
      "permission": { "bash": { "*": "allow", "rm*": "ask" } }
    }
  }
}
```

In a glob map the **last matching pattern wins** and, across layers, the
**most restrictive wins**. Every key, the pattern syntax, the project rules,
and the outdated-default warnings: [docs/configuration.md](docs/configuration.md),
[docs/sandbox.md](docs/sandbox.md), [docs/permissions.md](docs/permissions.md).

`statusFormat` supports `%m` (colored mode label), `%M` (mode shortcut), `%n`
(colored network state), and `%N` (network shortcut). Omit it to keep the default
layout, including the `(sandboxed in project dir)` hint. Sandbox degradation
warnings are always appended, even if a custom template omits status tokens.
Multiple shortcut keys are shown with `/`; an empty array disables that shortcut.
A key that a built-in pi shortcut already uses is rejected with a warning and
never registered or shown; a key listed for both actions is dropped from
`network`, because pi keys extension shortcuts by string (the later
registration would replace the mode shortcut). After changing `statusFormat` or
`keyBindings`, run **`/reload`**. Both settings are read only from the global
config, never from a project overlay.

### Groups (`groups` + `extends`)

Shared blocks live once in a top-level `groups` map (the content fields of a
mode, all optional: `systemPrompt`, `injectSandboxInfo`, `sandbox`,
`permission`, `hideTools`, `bypassProtectedPaths`, and `extends`); each mode
composes them via `extends` (in order, later groups win, the mode's own fields
win over all). Groups may themselves extend other groups. Declaring `extends`
resets the group vocabulary for that mode
(the groups supply it); an empty list (`"extends": []`) detaches the mode
onto its own fields (missing sandbox/permission fall back to safe defaults
with a warning instead of dropping the mode).

```jsonc
{
  "groups": {
    "read-tools": {
      "permission": { "read": "allow", "grep": "allow", "find": "allow", "ls": "allow" }
    },
    "ask-strict": {
      "permission": { "write": "ask", "edit": "ask", "bash": { "*": "ask" } }
    }
  },
  "modes": {
    "default": {
      "label": "Default", "color": "muted",
      "extends": ["read-tools", "ask-strict"]
    }
  }
}
```

Unknown group names and `extends` cycles warn and are ignored. Within one
composition chain, pattern maps (e.g. two `bash` maps) concatenate in layer
order — parents, then listed groups, then the mode's own entries last, so
the mode always wins; a redefined key moves to the end to preserve
last-match-wins order. A shorthand action on either side still replaces
wholesale, and sandbox fields/lists replace wholesale rather than unioning
(unioning an allow-list would widen). Project configs cannot define groups
or change `extends` (tighten-only); "allow forever"
persistence still writes concrete values into `modes.<name>`.

## Documentation

| File | Covers |
|---|---|
| [docs/index.md](docs/index.md) | Topic map, commands and shortcuts |
| [docs/configuration.md](docs/configuration.md) | Files, layers, what a project config may change, keeping the global config current |
| [docs/modes.md](docs/modes.md) | The stock modes, mode fields, start mode, plan approval, your own modes |
| [docs/auto.md](docs/auto.md) | Auto mode and its classifier |
| [docs/permissions.md](docs/permissions.md) | Rules, pattern syntax, resolution, bash gating, protected paths, session grants, Deny and block |
| [docs/sandbox.md](docs/sandbox.md) | Every sandbox key, scratch directory, strict home, violations, placeholders, platforms |
| [docs/network.md](docs/network.md) | Allowlist, requesting access, grants, git authentication |
| [docs/shells.md](docs/shells.md) | Background shells: `run_in_background`, `bash_output`, `kill_shell`, `/shells`, notices, port exposure |
| [docs/troubleshooting.md](docs/troubleshooting.md) | One section per error message |
| [docs/architecture.md](docs/architecture.md) | For forks and contributors |

## Disabling

- Temporarily: launch pi with `--no-extensions` (disables all), or `--no-sandbox`
  to keep the modes but drop OS sandboxing.
- Permanently: `pi remove npm:@peterwwillis/pi-permission-modes` (or
  `git:github.com/peterwwillis/pi-permission-modes`, matching how you installed
  it) - or remove the entry from your pi settings.
