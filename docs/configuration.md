# Configuration

Modes are data. Everything the extension does is driven by JSON files that
layer on top of each other.

## Contents

- [Files](#files)
- [Top-level keys](#top-level-keys)
- [Layers](#layers)
- [Project config](#project-config)
  - [Top-level keys](#top-level-keys-1)
  - [Mode fields](#mode-fields)
  - [Sandbox switches](#sandbox-switches)
  - [Sandbox lists](#sandbox-lists)
  - [Network](#network)
  - [Permission rules and grants](#permission-rules-and-grants)
- [Keeping your global config current](#keeping-your-global-config-current)
- [Environment variables](#environment-variables)
- [Shape](#shape)

## Files

| Layer | Path | Authority |
|---|---|---|
| Stock defaults | `permission-mode.defaults.json`, shipped with the extension | The baseline: the five built-in modes |
| Global config | `~/.pi/agent/permission-mode/permission-mode.json` | Full authority: redefine built-in modes, add modes, set `defaultMode` and `cycleOrder`, tune plan approval, configure `statusFormat` and `keyBindings` |
| Project config | `<project>/.pi/permission-mode.json` | Tighten-only: may only make an existing mode stricter |

The global path is stable and independent of where `pi install` placed the
extension.

All three files share one format. The JSON schema is
`schemas/permission-mode.schema.json`, also published at
`https://raw.githubusercontent.com/peterwwillis/pi-permission-modes/main/schemas/permission-mode.schema.json`,
usable as `$schema` for editor completion.

`/perm init` writes a full copy of the stock defaults to the global path, so
you can edit values in place. The file is an overlay: whatever it omits
follows the shipped defaults, so deleting values you never meant to change is
the simplest way back to stock behavior.

An unparsable or invalid config file is reported at session start and
ignored. A missing optional global or project file is treated as absent; a
missing stock defaults file warns and uses the embedded fallback. The
extension never runs without a configuration.

## Top-level keys

| Key | Type | Meaning |
|---|---|---|
| `$schema` | string | Editor support; stripped before parsing |
| `$comment` | string | Free-form note. `/perm init` records the copy's provenance here |
| `acknowledgeDefaults` | string | Extension version whose defaults you reviewed this file against; silences outdated-default warnings until the shipped defaults change again. Global only |
| `defaultMode` | string | The mode a fresh session starts in (see [modes.md, Start mode](modes.md#start-mode)). Global only |
| `cycleOrder` | string[] | The mode cycle order (with the configured mode shortcut) and the display order. Global only |
| `statusFormat` | string | Footer template replacing the default layout. Tokens: `%m` mode label, `%M` mode shortcut, `%n` network state, `%N` network shortcut. Semantic colors and a sandbox degradation warning are preserved; other text and unknown tokens pass through. Global only |
| `keyBindings` | object | `sandbox` and `network` shortcuts: one key, an array of keys, or `[]` to disable. Global only. Keys a built-in pi shortcut uses are rejected with a warning; a key bound to both actions is dropped from `network`. Run `/reload` after editing |
| `unixSocketBroker` | string | Linux only: absolute path to an alternative Unix socket broker executable, replacing the bundled `pi-sock-broker` binary (the executable implements both the bwrap supervisor and loader roles). Global only; a project config cannot set it. See [sandbox.md, Unix sockets](sandbox.md#unix-sockets) |
| `modes` | object | Mode name to mode definition ([modes.md, Mode fields](modes.md#mode-fields)) |
| `groups` | object | Reusable permission fragments; a mode composes them via its `extends` list ([modes.md, Groups](modes.md#groups)) |
| `plan` | object | Plan approval: `approveMode` (default `build`), `approveMessage` (`{path}` is replaced by the plan path) and `approvePrompt` (default `true`; `false` = no Accept/Decline prompt, approve with `/plan approve [mode]`). Global only ([modes.md, Approving a plan](modes.md#approving-a-plan)) |
| `shells` | object | Background shells: `enabled` (default true), `maxConcurrent` (default 4), `notify` (`wake`, `note`, `none`; default `wake`). A project may only tighten ([shells.md](shells.md#configuration)) |
| `scratch` | object | Session scratch directory. `scratch.dir` without `{sessionId}` is a fixed exact path (e.g. `~/.cache/tmp/pi-scratch`) shared by every session, with no session id appended. With `{sessionId}` (e.g. `~/.cache/tmp/sess-{sessionId}`), the token is replaced by the sanitized session id and no other subdirectory is added. Leading `~`/`$HOME` expand; the value must be absolute (or start with them) and contain no `..` traversal. Global only; precedence is `PI_PERMISSION_TMPDIR` (base directory, session id always appended) > `scratch.dir` > platform default (`/tmp/pi/<session-id>` on Linux/macOS, `%TEMP%\pi\<session-id>` on Windows). See [sandbox.md, Scratch directory](sandbox.md#scratch-directory) |

Each mode holds a `sandbox` block ([sandbox.md](sandbox.md)) and a
`permission` block ([permissions.md](permissions.md)).

## Layers

1. The stock defaults are loaded.
2. The global config is merged over them, mode by mode: a mode you redefine
   replaces the stock mode's fields you set and keeps the rest; a new mode is
   added as written.
3. The project config is applied as a tightening overlay (next section).

The merged result is what `/sandbox` prints and what the awareness section of
the system prompt describes.

## Project config

A `<project>/.pi/permission-mode.json` can only make things stricter, so
opening an untrusted repository can never weaken your protection. The rules
below are what the loader enforces (`src/config-load.ts`, `tightenSandbox`
and `applyProject`).

### Top-level keys

- It cannot add modes, change `defaultMode` or `cycleOrder`, set
  `statusFormat`, `keyBindings`, or `unixSocketBroker`, set `plan`, define
  `groups`, or set `scratch` (the scratch directory template is global only).
- In `shells` it may turn shells off, lower `maxConcurrent`, or quiet
  `notify` (`wake` to `note` to `none`). Anything looser is ignored with a
  warning.

### Mode fields

- Per mode, only `sandbox`, `permission` and `classifier` are read.
- `label`, `color`, `description`, `systemPrompt`, `hideTools`,
  `injectSandboxInfo`, `bypassProtectedPaths`, and `extends` from a project
  are ignored.
- In `classifier` it may raise `strictness`, switch `onRefuse` to `ask`, add
  a `restrict` text, or set the block to `false`; `model` and `guidance` are
  ignored with a warning ([auto.md](auto.md)).

### Sandbox switches

- `sandbox.enabled` cannot change (neither off nor on).
- `writable` may be set to `false`, never back to `true`.
- `askOnBlockedHost` may be set to `false`, never to `true`.
- `allowLocalBinding` may be set to `false`, never to `true`.
- `macos` and `linux` switches may only be turned off; setting one to `true`
  (including `linux.allowAllUnixSockets`) is ignored with a warning.

### Sandbox lists

- `allowWrite`, `allowRead`, `insideRoots`, `unsandboxedCommands`, and `allowUnixSockets` are
  intersected with the base (a project can only remove writable roots,
  carve-outs, inside roots, approved unsandboxed commands, or sockets).
- `denyRead` and `denyWrite` are unioned (a project can only add denies).

### Network

- `network.allowedDomains` is intersected with the base (a project can only
  narrow the allowlist; an overly broad pattern such as `*` is dropped with a
  warning).
- `network.deniedDomains` is unioned.

### Permission rules and grants

- `permission` is attached as a most-restrictive overlay: for every decision,
  the project's rule and the base rule are both resolved and the stricter
  action wins (`deny` over `ask` over `allow`). A project can add `ask` or
  `deny`, never loosen, whatever patterns it uses.
- Interactive grants are your authority: "Allow for session" and "Allow
  forever" can reach past a project's tightened rules, exactly like approving
  an out-of-project command.
- "Allow forever" writes to the global config against the stock+global base;
  a project's tightening is never baked in.

Warnings from the loader start with `permission-mode:` and name the file and
mode. They never stop the extension: an invalid value fails safe (an unknown
action becomes `deny`, an unknown key is dropped).

## Keeping your global config current

`/perm init` copies every value, so a later change to the stock defaults
(2.3.0 narrowed `allowWrite` from `/tmp` to `/tmp/pi`, for example) does not
reach a copy that still carries the old value. Two safeguards cover that:

- **Outdated-default warnings at session start.** Each value in your global
  file is compared with the current default and with every older default
  shipped since 2.0.0 (`defaults-history.json`, clear-text copies with their
  version ranges). A value equal to the current default is fine. One that
  differs from it but equals an older default is reported by field, with
  both values and the versions it belonged to. One that equals no default is
  your customization and stays silent. Custom modes never trigger it.
- **A one-time notice after an upgrade.** When the extension version changes
  and the stock defaults changed between the two versions, users with a
  global config are told which fields changed. The last version seen is kept
  in `~/.pi/agent/permission-mode/state.json`.

To keep an outdated value knowingly, set `"acknowledgeDefaults": "<version>"`
(the version whose defaults you reviewed against). The warnings stay silent
until the shipped defaults change again.

## Environment variables

| Variable | Effect |
|---|---|
| `PI_PERMISSION_MODE` | Exported by the extension with the current mode so child pi processes (subagents) adopt it. Read at startup only when no flag or session entry applies |
| `PI_PERMISSION_TMPDIR` | Overrides the scratch directory base, ahead of the global `scratch.dir` and the platform default. It is a base directory, not a template: the sanitized session id is always appended (`PI_PERMISSION_TMPDIR=/var/scratch` gives `/var/scratch/<session-id>`). `{sessionId}` in this variable is not expanded. The value is resolved to an absolute path. See [sandbox.md, Scratch directory](sandbox.md#scratch-directory) |
| `TMPDIR` | Set inside every bash run to the resolved session scratch directory (not the base). On Windows `TEMP` and `TMP` point there too |

## Shape

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/peterwwillis/pi-permission-modes/main/schemas/permission-mode.schema.json",
  "defaultMode": "default",
  "cycleOrder": ["default", "plan", "build", "auto", "yolo"],
  "plan": { "approveMode": "build" },
  "scratch": { "dir": "~/.cache/tmp/sess-{sessionId}" }, // fixed path or {sessionId} template
  "modes": {
    "default": {                        // values here are illustrative - run /perm init for the real defaults
      "label": "Default",
      "color": "muted",                 // muted | mdLink | accent | warning | success | error
      "systemPrompt": "@plan",          // optional; "@plan" = the dated Plan-mode prompt
      "injectSandboxInfo": true,        // the boundaries go into the system prompt (default true; see modes.md)
      "sandbox": {
        "enabled": true,                // false = bash runs unsandboxed (YOLO-style)
        "writable": true,               // false = bash runs read-only (Plan-style)
        "allowWrite": [".", "/tmp/pi"],
        "denyRead": ["~/.ssh", "~/.aws", "~/.gnupg"],
        "allowRead": [],                // readable again inside denyRead (strict home)
        "denyWrite": [],
        "network": { "allowedDomains": ["github.com", "*.github.com"], "deniedDomains": [] },
        "askOnBlockedHost": true,       // live prompt for hosts outside the allowlist (false = silent deny)
        "unsandboxedCommands": []       // single simple commands allowed outside the OS sandbox (global only)
      },
      "permission": {
        "path": { "*": "allow", "*.env": "deny" },  // cross-cutting gate (deny overrides per-tool allow)
        "external_directory": "ask",                // the out-of-project boundary
        "external_directory_read": "allow",         // optional read-side override (read/grep/find/ls)
        "external_directory_write": "ask",          // optional write-side override (write/edit)
        "read": "allow", "grep": "allow", "find": "allow", "ls": "allow",
        "write": "ask", "edit": "ask",
        "bash": { "*": "ask", "sudo*": "deny" },    // matched per command (name + args + output redirects, e.g. `cat a > b`)
        "web_search": "ask",
        "tool": "allow",                            // any non-builtin/extension tool, by name
        "skill": "allow"                            // skills, by name
      },
      "hideTools": []                               // tools removed from the model in this mode
    }
  }
}
```
