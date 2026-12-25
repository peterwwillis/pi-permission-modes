# Network

In the sandboxed modes, bash network traffic goes through the runtime's
proxy and is filtered by the mode's domain allowlist. The sandboxed process
has no other route out.

## Contents

- [Allowlist](#allowlist)
  - [What the allowlist does not protect](#what-the-allowlist-does-not-protect)
- [Requesting access](#requesting-access)
  - [Three ways to grant access](#three-ways-to-grant-access)
  - [What the model sees when a host is blocked](#what-the-model-sees-when-a-host-is-blocked)
- [Session grants and the open toggle](#session-grants-and-the-open-toggle)
- [Git authentication](#git-authentication)
  - [Two ways to work with a private repository](#two-ways-to-work-with-a-private-repository)
  - [Setting up option A](#setting-up-option-a)
  - [On Windows](#on-windows)
  - [Scope the token, not the secrecy](#scope-the-token-not-the-secrecy)

## Allowlist

`sandbox.network.allowedDomains` lists the hosts bash may reach:

- exact names;
- `*.example.com` wildcards;
- an optional `:port` suffix.

Every entry is checked with the sandbox runtime's own rule when the config
loads. An entry it would reject (a bare `*`, a `*.com` wildcard, a
single-label host such as `nas01`) is dropped with a warning instead of
failing the sandbox.

The stock list covers the npm, yarn, and PyPI registries, `github.com`,
`*.github.com`, `api.github.com`, and `raw.githubusercontent.com`. An allowed
host is reachable on every port unless the entry names one. `deniedDomains`
are refused even while the network is open for the session. A mode without
`allowedDomains` has no filtering at all.

### What the allowlist does not protect

The allowlist is a domain allowlist, not traffic inspection. Everything you
allow is exfiltration surface, so keep it tight.

The runtime refuses an allowed name that resolves to loopback, link-local,
this host's own addresses, or a cloud metadata endpoint. So a permitted
domain cannot be pointed at local services through DNS.

`localhost` (and names under `.localhost`) is the one name that may resolve
to loopback. Allowing it, in the allowlist or for the session, lets
sandboxed bash reach services on this machine through the proxy (a dev
server on port 8000, say), on every platform. An IP literal such as
`127.0.0.1:8000` works as an entry too.

Clients that do not speak to a proxy (database drivers, raw TCP) reach
loopback on macOS through `sandbox.allowLocalBinding`, on by default
([sandbox.md, Local binding](sandbox.md#local-binding)).

## Requesting access

A request to a host outside the allowlist is not a silent wall. With
`askOnBlockedHost` true (the default), the connection pauses while you are
asked: **Allow for session / Allow forever / Deny**. Then it proceeds or
fails.

The answer is also told to the model, in a `<sandbox_network>` block at the
end of that command's output, so it knows a person decided and does not
read a working connection as an open network.

Headless sessions, dismissed prompts, and `askOnBlockedHost: false` all deny.

### Three ways to grant access

- **The live prompt**, as above. A denied host stays denied for the session,
  so a retrying installer does not storm you with prompts. A prompt whose
  command has ended meanwhile (finished, aborted or timed out) is dismissed
  by itself: the request it stood for is denied and nothing is remembered.
- **`request_network_access`**, a tool the model has. It names the hosts and
  a reason, and one prompt covers all of them (for example every host an
  install needs). The model is told to retry the command once granted.
- **`/net allow <domain...>`**: grant for the session by hand.

### What the model sees when a host is blocked

Every refused host is reported in the command's output. The
`<sandbox_violations>` block names it, followed by
`[permission-mode] network: connection(s) blocked by the sandbox allowlist:
<hosts>`. So the model knows exactly what happened instead of guessing at
proxies.

The model cannot grant itself access. Every widening is an explicit user
action in the UI.

## Session grants and the open toggle

- `alt+n` by default (`keyBindings.network`), or `/net open` / `/net restrict`,
  toggles filtering for the session. The footer shows
  `Network: filtered` (green) or `Network: open` (orange). Open means every
  host is reachable except `deniedDomains`.
- `/net status` shows the allowlist, the session grants, and the session
  denies. `/net reset` forgets both.
- "Allow forever" persists the host to the active mode's allowlist in the
  global config, against the stock+global base. A project's tightened
  allowlist is never baked in.

Grants, denies, and the open toggle apply instantly, without a sandbox
restart, and (except "Allow forever") end with the session. Interactive
grants are user authority: they can reach past a project config's tightened
allowlist.

A background shell ([shells.md](shells.md)) goes through the same proxy. A
host outside the allowlist prompts you while the shell's connection waits,
and a grant covers foreground commands and shells alike.

The allowlist plus the grants at its start are registered with the runtime
under the shell's own id. So an in-place switch to a mode with a narrower
allowlist leaves the shell's network as launched (a wider one widens it, as
the global list does).

## Git authentication

The sandboxed modes mask `~/.ssh`. So git over SSH (`git@` remotes) cannot
authenticate from sandboxed bash, and the model is told not to try. For
fetches and pushes from inside the sandbox, use HTTPS with a fine-grained
personal access token limited to the repositories and permissions the agent
needs (Contents read/write, for example). A leaked token then reaches only
those repositories, and you revoke one token.

### Two ways to work with a private repository

The choice is yours:

- **A. Autonomous access with a token.** The setup below. The agent clones,
  fetches, pushes and opens pull requests on its own (the GitHub CLI reads
  `GITHUB_TOKEN` too, so `gh pr create` works with the same variable). Scope
  the token to the repositories it should reach.
- **B. One-off steps on the host.** You clone with `!git clone <url>`, the
  agent works and commits inside the sandbox, and you push with `!git push`
  (or open the pull request yourself) when you are satisfied. Nothing is
  configured, no token exists, and every push stays a human action.

On macOS, a key held by ssh-agent works too: open the agent's socket with
`sandbox.allowUnixSockets: ["$SSH_AUTH_SOCK"]`
([sandbox.md, Unix sockets](sandbox.md#unix-sockets)); the trade-off is
described there.

### Setting up option A

1. Create the token on GitHub: Settings, Developer settings, Personal access
   tokens, Fine-grained tokens.
2. Start pi with the token in its environment, for example
   `GITHUB_TOKEN=[REDACTED:Env Secret Field] pi` (`$env:GITHUB_TOKEN = "[REDACTED:Env Secret Field]"`
   first, in PowerShell). `GH_TOKEN`, the GitHub CLI's name for it, works
   too. Do not store it in `~/.git-credentials` or `~/.netrc`: both are
   masked in the sandbox.

That is all. Git does not read either variable by itself, so the extension
configures a credential helper for github.com in every command it runs
(sandboxed or not) while the variable is set. The helper hands git the
token when it asks: the token never appears in a command line or a config
file, and a credential manager that cannot prompt in the sandbox is no
longer consulted ahead of it for github.com.

Git on the host, outside pi, keeps using whatever you configured there.
Should you want the same helper there too:

```sh
git config --global credential.https://github.com.helper \
  '!f() { test "$1" = get && printf "username=x-access-token\npassword=%s\n" "$GITHUB_TOKEN"; }; f'
```

A `git@` remote then works over HTTPS without changing it:
`git -c url."https://github.com/".insteadOf=git@github.com: fetch` (the form
the model uses), or switch the remote to
`https://github.com/<owner>/<repo>.git`. A step you would rather keep out of
the sandbox can run with pi's `!` prefix (`!git push`), which runs on the
host with your own credentials.

### On Windows

The same applies on Windows. `GITHUB_TOKEN` arrives inside the sandbox with
the rest of your environment, your global git config is applied there from
a copy, and the helper runs through the `sh` Git for Windows ships.

Git Credential Manager, which Git for Windows configures for every user,
cannot prompt inside the sandbox. A private remote without a token fails at
once with `could not read Username for 'https://github.com': terminal prompts
disabled`, and the model is told to stop and offer you the two options above
rather than to ask for the token itself.

### Scope the token, not the secrecy

Any command inside the sandbox can read a token in its environment, so scope
the token, not the secrecy.

Other credential files are masked by `denyRead`
([sandbox.md, Keys](sandbox.md#keys)). The stored login of a CLI such as the
GitHub CLI is not, unless you add its path.
