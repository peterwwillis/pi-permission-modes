# Modes

A mode is one JSON object: a sandbox profile, a permission policy, a label
and a few switches. Five modes ship by default. All of them are data and
can be retuned or replaced in the global config
([configuration.md](configuration.md)).

## Contents

- [Two layers: sandbox and permissions](#two-layers-sandbox-and-permissions)
- [Stock modes](#stock-modes)
- [Mode fields](#mode-fields)
- [Groups](#groups)
- [Start mode](#start-mode)
- [Sandbox awareness in the system prompt](#sandbox-awareness-in-the-system-prompt)
  - [Prompt cache cost](#prompt-cache-cost)
- [Approving a plan](#approving-a-plan)
  - [Plan limits](#plan-limits)
- [Defining your own mode](#defining-your-own-mode)

## Two layers: sandbox and permissions

A mode holds two separate protections. Learn which one does what, because
they solve different problems.

- **Permissions** (the `permission` block) decide *whether a tool call
  passes, prompts, or is blocked*. They are the prompting layer. They do
  not contain a command; they only ask you or refuse.
  See [permissions.md](permissions.md).

- **Sandbox** (the `sandbox` block) is the *real enforcement* for the bash
  tool. It is an OS sandbox (bubblewrap on Linux, `sandbox-exec` on macOS,
  a separate local account on Windows) that limits where a command may
  write, what it may read, and which hosts it may reach, whatever the
  command does. See [sandbox.md](sandbox.md).

A mode combines both. YOLO turns the sandbox off and allows every tool.
Build allows every tool inside the project and keeps the sandbox. Default
asks before commands and keeps the sandbox.

## Stock modes

Cycle with the mode shortcut (`alt+m` by default, `keyBindings.sandbox`) in
`cycleOrder`, or switch with `/perm <mode>`. The footer shows the mode, the
network state, and their configured shortcuts (or a `statusFormat` template),
for example
`Build (sandboxed in project dir, alt+m)  Network: filtered (alt+n)`.

| Mode | Bash | File tools | Other |
|---|---|---|---|
| **Default** | `ask` for every command; approved in-project commands run sandboxed | reads free; `write` and `edit` ask | `web_search`, tools, and skills ask on first use |
| **Plan Mode** | `allow`, but the sandbox is read-only, so only read commands work | reads free; only Markdown (`*.md`, `*.markdown`) may be written or edited | the `@plan` system prompt steers the model to write a plan file and render it with `show_plan`; tools and skills ask |
| **Build** | `allow`, sandboxed | all allowed inside the project | everything allowed |
| **Auto** | Build, but every ask (an escape, a host outside the allowlist) is judged by a classifier against your task instead of prompting | as Build; an out-of-project path is judged | web search, tools and skills are allowed as in Build; a mode with `classifier` sends them to the classifier only when its policy asks ([auto.md](auto.md)) |
| **YOLO** | unsandboxed, never prompts | no protected-path backstop | can do anything the current user can |

In every mode except YOLO:

- out-of-project access prompts (`external_directory: ask`);
- bash that reaches outside the project or escalates privileges
  (`su`, `sudo`, `doas`, `pkexec`, `runuser`, `setpriv`, `chroot`, detected
  through wrappers like `env`, `nice`, `xargs` and inside `bash -c '...'`)
  prompts and runs unsandboxed once you approve it;
- `edit` and `write` to protected paths are hard-blocked
  ([permissions.md, Protected paths](permissions.md#protected-paths));
- the sandbox-writable directories (`allowWrite` and the session's scratch
  directory) count as in-bounds: a temp file there is not an escape. On Linux
  the runtime's hardcoded `/tmp/claude` is not counted as in-bounds; on macOS
  the runtime's temp dirs keep their previous behavior
  ([sandbox.md, Temp directories per platform](sandbox.md#temp-directories-per-platform)).

All sandboxed modes share the same `denyRead` list (credential files and
pi's own `auth.json` and `oauth.json`) and the same network allowlist
(package registries and GitHub). See `permission-mode.defaults.json` for
the exact values. The README's table is the summary.

## Mode fields

| Field | Type | Meaning |
|---|---|---|
| `label` | string | Footer label |
| `color` | string | Footer label color: `muted`, `mdLink`, `accent`, `warning`, `success`, `error` |
| `description` | string | One line saying what the mode is for (at most 160 characters). `/perm list` shows it, and the model gets it while the mode is active, as `Permission mode: <label>. <description>`. Global config only: a project file can't set it |
| `systemPrompt` | string | Appended to the system prompt while the mode is active. The sentinel `"@plan"` resolves to the dated Plan-mode prompt ([Approving a plan](#approving-a-plan)) |
| `injectSandboxInfo` | boolean (default true) | Inject the mode's boundaries into the system prompt each turn ([Sandbox awareness](#sandbox-awareness-in-the-system-prompt)) |
| `sandbox` | object | The OS sandbox profile ([sandbox.md](sandbox.md)) |
| `permission` | object | The allow / ask / deny policy ([permissions.md](permissions.md)) |
| `hideTools` | string[] | Tools removed from the model in this mode ([permissions.md, Hiding tools](permissions.md#hiding-tools)) |
| `bypassProtectedPaths` | boolean | Skip the protected-path write backstop. Only YOLO sets it ([permissions.md, Protected paths](permissions.md#protected-paths)) |
| `extends` | string[] | Names of `groups` to compose first, in order; later groups win, the mode's own fields win over all ([Groups](#groups)) |
| `classifier` | object or `false` | The Auto classifier: a model judges this mode's asks instead of prompting ([auto.md](auto.md)). Only Auto sets it |

A new mode needs `label`, `color`, and a `sandbox` object (groups may
supply `sandbox`). When `sandbox.enabled`, `sandbox.writable`, or
`permission` is missing, the loader warns and fills the gap with safe
values.

## Groups

Shared fragments live once in the top-level `groups` map. A group accepts
the content fields of a mode (`systemPrompt`, `injectSandboxInfo`,
`sandbox`, `permission`, `hideTools`, `bypassProtectedPaths`, and
`extends`); all are optional. Each mode composes them via `extends`:

- groups apply in order;
- a later group wins over an earlier one;
- the mode's own fields win over all groups.

Groups may themselves extend other groups. Unknown names and cycles warn
and are ignored.

Pattern maps concatenate along the chain, so last-match-wins holds with the
mode last. Redefining a group in your global config replaces that whole
named group, and every mode extending it picks up the redefinition. Project
configs cannot define `groups` or change `extends`.

## Start mode

Which mode pi starts in, in order:

1. the `--perm <mode>` flag;
2. the mode a resumed session was last used in (a `perm-mode` session entry);
3. a mode forwarded by a parent pi in `PI_PERMISSION_MODE`;
4. `defaultMode` from the global config.

`/new`, `/resume`, `/fork`, and `/reload` keep the mode you are in, and
record it in the session they move to, so `pi -c` later restores it.

A headless child (`pi -p`, a subagent) with none of the above starts in the
most restrictive sandboxed mode, never YOLO, and without the mode's
`systemPrompt`.

The mode is persisted per session and shown in the footer.

## Sandbox awareness in the system prompt

While a sandboxed mode is active, a `## Sandbox & permissions` section is
added to the system prompt each turn. It is generated from the active
profile, so it stays truthful after a mode switch or a grant.

The section tells the model:

- the writable paths;
- the denied reads, including this session's blocks;
- the network allowlist with session grants;
- the scratch directory;
- how the prompt flow works.

The model then picks paths and hosts that work, and knows a boundary-crossing
command is fine to issue because you will be asked.

When the sandbox is degraded, the section says so and points at the
confirmation prompts instead. Every mode also gets a short pointer to this
documentation.

An unsandboxed mode with a scratch directory gets a short section that names
the scratch directory only. An unsandboxed mode without one gets nothing.

Opt a mode out of the boundary section with `"injectSandboxInfo": false`.

### Prompt cache cost

The section is a pi prompt section named `permission_mode`. pi records the
sections in the session, and when one changes it sends only the changed
section as a short patch after the conversation. This works on models that
accept mid-conversation system messages (the catalog marks them; for
example Anthropic Claude). A mode switch, a network grant or a blocked path
then costs a few hundred tokens, and the provider's prompt cache keeps the
prefix.

**On other models the prompt cache misses on every change.** pi folds the
patch into the leading system prompt, so the whole prompt is read again.
The default catalog flag is false, and many custom endpoints and providers
leave it off. Check the model before you tune a workflow that switches
modes often.

Changes that cause a cache miss on those models include:

- a mode switch. The section heading contains the mode label
  (`## Sandbox & permissions (Build)`), so even a switch between Default,
  Build and Auto (same sandbox lists) changes the text;
- a session grant ("Allow for session" for a host or tool);
- a "Deny and block" path;
- the network open toggle, which changes the network text.

The section also contains the session's scratch path, which is unique per
session, so two sessions never share one prompt prefix.

If a project needs a stable prompt on such a model, set
`"injectSandboxInfo": false` on the modes you use. The cost: the model no
longer knows the boundaries, so it learns them by hitting them (a refused
write, a denied read, a blocked host). Violations are still reported in the
command output, and the documentation pointer stays.

A custom endpoint in `models.json` (vLLM, SGLang, Ollama) opts in with
`"compat": { "supportsMidConvoSystemMessages": true }` on the model entry.
Do this only after you check that the server accepts a `system` message
after the first turn.

pi older than 0.86 has no sections. There the text is appended to the
system prompt as before.

## Approving a plan

When a run in Plan Mode (any mode whose `systemPrompt` is `"@plan"`) has
rendered a plan with `show_plan`, applying it is one action. As soon as the
model's handoff line is on screen, a prompt appears:

```
Plan ready: plan/2026-09-24_feature.md
  > Accept: switch to Build and implement it
    Decline: keep refining in Plan Mode
```

- **Accept** switches to the approve mode (`plan.approveMode`, Build by
  default) and sends a real user message (`plan.approveMessage`, with
  `{path}` replaced), so the implementing turn starts under Build's system
  prompt. The message is visible in the transcript.
- **Decline** (or Esc) costs nothing. The plan stays pending and is not
  offered again until the next `show_plan`.

Approval covers what you saw. If the plan file changes after it was shown,
approving is refused until the model shows it again.

Switching into the approve mode by hand (the mode shortcut, `/perm build`)
while a plan is pending asks `Implement plan/... now?`. No leaves you in
Build with nothing sent.

Commands:

- `/plan approve` switches and sends without asking;
- `/plan approve <mode>` does the same into any defined mode
  (`/plan approve yolo`);
- `/plan status` names the pending plan.

`plan.approvePrompt: false` turns off the Accept/Decline prompt and the
confirm on switching into the approve mode, for an extension that shows
its own approval menu. The plan is still tracked and persisted, and the
extension approves with `/plan approve [mode]`.

### Plan limits

- The pending plan survives `/reload`, resume, and branch navigation.
- Headless sessions get no prompts and no automatic switch.
- A `show_plan` in any other mode only displays the file.
- If `approveMode` names a mode that does not exist, the prompt, the
  confirm and plain `/plan approve` are off with a one-time warning.
  `/plan approve <mode>` still works.

## Defining your own mode

Add a mode under `modes` in the global config and (optionally) list it in
`cycleOrder`. A "review" mode: read-only sandbox, web search off, the
`edit` and `write` tools hidden:

```jsonc
{
  "cycleOrder": ["default", "review", "build", "auto", "yolo"],
  "modes": {
    "review": {
      "label": "Review", "color": "mdLink",
      "sandbox": { "enabled": true, "writable": false, "allowWrite": [".", "/tmp/pi"], "denyRead": ["~/.ssh"] },
      "permission": { "read": "allow", "bash": "allow", "web_search": "deny", "write": "deny", "edit": "deny" },
      "hideTools": ["edit", "write"]
    }
  }
}
```

A mode can compose the stock groups (`sandbox-base`, `sandbox-plan`,
`read-tools`, `ask-strict`, `allow-all`) with `extends`, or define its own
groups ([Groups](#groups)), instead of repeating the `denyRead` and network
lists from `permission-mode.defaults.json`.

For a mode that denies reads under your whole home directory and re-opens
only what the toolchain needs, see
[sandbox.md, Strict home](sandbox.md#strict-home).
