# pi-permission-modes documentation

Reference for the extension: every setting, every message, and how the
pieces fit. The [README](../README.md) is the short version. These files are
what the agent reads when a sandbox or permission limit blocks a step, and
what you read to change the configuration.

## Contents

- [Where to look](#where-to-look)
- [Commands and shortcuts at a glance](#commands-and-shortcuts-at-a-glance)

## Where to look

| You want to | Read |
|---|---|
| <ul><li>Know what a mode is, compare the five stock modes, define your own, choose which mode pi starts in<li>Look up every mode field<li>Share settings between modes with groups<li>Approve a plan</ul> | [modes.md](modes.md) |
| <ul><li>Let a classifier judge the asks instead of you<li>Read how a verdict looks and what the scores mean<li>Understand the pre-checks and the circuit breaker<li>Configure the classifier</ul> | [auto.md](auto.md) |
| <ul><li>Know where the config files are and which to edit<li>See how the stock defaults, global config, and project config layer together<li>Learn what a project config may change<li>Look up the keys and values<li>Understand why a warning about outdated defaults appears</ul> | [configuration.md](configuration.md) |
| <ul><li>Decide whether a tool call passes, prompts, or is blocked<li>Learn how to write `allow` / `ask` / `deny` rules<li>See how bash commands are parsed and when an escape prompts<li>See how the file tools are gated<li>Find the protected paths that are always blocked<li>Add a reason to a rule<li>Understand why a tool call prompted or was blocked<li>Use session grants ("Allow for session")<li>Block a path for the session ("Deny and block")<li>Control tools, skills and hidden tools</ul> | [permissions.md](permissions.md) |
| <ul><li>Set where bash can write<li>Set what bash can read, and where `denyRead` and `allowRead` apply<li>Set which network hosts bash can reach<li>Use `allowRead` carve-outs and restrict access to your home directory (Strict home)<li>Find the session scratch directory<li>Read the violations reported to the model<li>Understand masked dotfiles, worktrees and submodules, inside roots, and Unix sockets<li>Turn local binding on or off<li>Read the notes for macOS, Linux and Windows<li>See how a profile reaches the runtime at a mode switch</ul> | [sandbox.md](sandbox.md) |
| <ul><li>Set the host allowlist<li>Accept, refuse or grant a host at the live prompt<li>Use `/net` and the session open toggle<li>Authenticate git inside the sandbox with a token or SSH</ul> | [network.md](network.md) |
| <ul><li>Run a dev server, a watcher or a long build in the background<li>Use `run_in_background`, `bash_output` and `kill_shell`<li>List and stop shells with `/shells`<li>Choose when a completion notice arrives<li>Expose a shell's port to this machine</ul> | [shells.md](shells.md) |
| <ul><li>Fix a Linux error: bubblewrap namespaces, sandbox unavailable, nested sandboxes<li>Fix a macOS error: Go TLS, loopback services<li>Fix a Windows error: install, loopback mode, profile read, self-check, TLS revocation, per-user tools, mapped drives<li>Fix a policy block or a silent failure inside the sandbox<li>Fix a git error inside the sandbox<li>Understand an outdated defaults notice or a loader warning</ul> | [troubleshooting.md](troubleshooting.md) |
| <ul><li>See the module layout<li>Follow the decision flow<li>Learn the invariants<li>Run the tests<li>Add a config key</ul> | [architecture.md](architecture.md) |

Related files in the repository root: [SECURITY.md](../SECURITY.md) (threat
model and known limitations), [CHANGELOG.md](../CHANGELOG.md),
[CONTRIBUTING.md](../CONTRIBUTING.md). Linux Unix socket broker research:
[research notes](research/path-scoped-unix-sockets.md),
[ADR 0002](adrs/0002-path-scoped-linux-unix-socket-broker.md).

## Commands and shortcuts at a glance

Mode:

| Command | What it does |
|---|---|
| `alt+m` (default, `keyBindings.sandbox`) | Cycle the permission mode (`cycleOrder`) |
| `/perm` | Cycle the mode |
| `/perm <mode>` | Switch to a mode by name |
| `/perm list` | List every mode with its description, marking the current one |
| `/perm init` | Write a full copy of the stock defaults to the global config path |
| `/perm clear-approvals` | Forget this session's "Allow for session" grants, blocks and Auto verdicts |
| `/perm blocks`, `/perm unblock <path>` | List or lift this session's "Deny and block" paths |
| `/perm verdicts` | List this session's Auto verdicts |

Network:

| Command | What it does |
|---|---|
| `alt+n` (default, `keyBindings.network`) | Toggle network filtering for the session (`Network: filtered` / `open`) |
| `/net status`, `/net allow <domain...>`, `/net open`, `/net restrict`, `/net reset` | Network allowlist, session grants, the open toggle |

Plan:

| Command | What it does |
|---|---|
| `/plan approve [mode]`, `/plan status` | Approve the pending plan (into the approve mode or the named one), or name it |

Sandbox and shells:

| Command | What it does |
|---|---|
| `/sandbox` | Print the active sandbox configuration, or why the sandbox is unavailable |
| `/sandbox install`, `/sandbox uninstall` | Windows: set up or remove the native sandbox (one UAC prompt each) |
| `/shells`, `/shells stop <id|all> [signal]`, `/shells logs <id> [lines]`, `/shells clean` | Background shells: list, stop, read, tidy up |

Startup:

| Command | What it does |
|---|---|
| `pi --perm <mode>` | Start in a given mode |
| `pi --no-sandbox` | Keep the modes, drop OS sandboxing (prompts instead) |

The model also has tools of its own: `request_network_access` (asks you to
allow hosts up front), `show_plan` (renders a plan file for approval), and
`bash_output` / `kill_shell` for background shells.
