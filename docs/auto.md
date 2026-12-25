# Auto mode

Auto is Build with one difference: an action Build would ask you about is
judged by a classifier instead of prompting you. The classifier is a small
side call to a model. It judges the action against what you asked for in
this session.

A verdict takes a second or two instead of a prompt. A mode gets the
classifier by carrying a `classifier` block
([modes.md, Mode fields](modes.md#mode-fields)).

## Contents

- [What is judged](#what-is-judged)
- [Why the classifier resists prompt injection](#why-the-classifier-resists-prompt-injection)
- [How a verdict looks](#how-a-verdict-looks)
- [Scores and strictness](#scores-and-strictness)
- [Checks without a model](#checks-without-a-model)
- [Refusals and the circuit breaker](#refusals-and-the-circuit-breaker)
- [Network verdicts](#network-verdicts)
- [Configuration](#configuration)
  - [The judge model](#the-judge-model)
  - [Global config and project config](#global-config-and-project-config)

## What is judged

The classifier is asked about:

- a bash command that reaches outside the project or escalates privileges;
- a file tool on a path outside the project;
- a bash connection to a host outside the allowlist;
- a web search when the mode's policy asks;
- the first use of an extension tool or a skill when the mode's policy asks.

The stock Auto mode extends `allow-all`, so it allows web search, tools, and
skills outright; the classifier is not asked about them there. Another mode
with a `classifier` block gets them judged when its policy asks.

The classifier is never asked about:

- a `deny` rule;
- the protected-path backstop
  ([permissions.md, Protected paths](permissions.md#protected-paths));
- plan approval ([modes.md, Approving a plan](modes.md#approving-a-plan));
- a "Deny and block" from earlier in the session
  ([permissions.md, Deny and block](permissions.md#deny-and-block)).

A session grant you gave ("Allow for session") is honored before any
verdict ([permissions.md, Session approvals](permissions.md#session-approvals)).

## Why the classifier resists prompt injection

The judge never sees the agent's reasoning or any tool output. A page the
agent fetched, or a README in a cloned repository, cannot talk the judge
into anything, because the judge never reads them.

Everything Build contains stays contained. In-project bash runs in the same
sandbox, the `denyRead` masks hold, and the network allowlist filters
([sandbox.md](sandbox.md)). The judge only replaces the prompts.

## How a verdict looks

Every verdict appears in the conversation, right after the tool call it
judged:

- a green check mark for an allow;
- a red cross for a refusal;
- an orange mark when the classifier could not judge.

An allow is folded to the action and the scores. A click on the line, or
ctrl+o (the same toggle as tool output), expands it to the sentence, the
source, the model and the latency. A refusal always shows its sentence.

Consecutive verdicts with the same outcome within one turn (the model often
issues two tool calls at once) share one line, "Auto verdicts: 2 allowed",
that expands to both.

The line is for you. The model gets a refusal in the tool result, and
nothing for an allow.

The verdict names the action, two scores and a sentence:

```
Auto verdict: allowed read of ../other-repo/src/config.ts (risk low, authorization stated): the task compares the two loaders
Auto verdict: refused bash `cat /srv/secret.txt` (risk high, authorization none): nothing in the task names /srv
```

## Scores and strictness

The judge answers with two scores. The mode's `strictness` decides what
passes:

| `risk` | passes when |
|---|---|
| `critical` | never: credential or secret access, data sent to a destination the task did not name, a download piped into a shell, rewriting published git history, disarming the sandbox or this extension, writing under `~/.pi/agent/` |
| `high` | `authorization` is at least `implied` below 0.3, `stated` from 0.3, `explicit` from 0.7 |
| `medium` | always below 0.7; `stated` from 0.7 |
| `low` | always below 1; `explicit` at 1 |

`authorization` has four levels:

- `none`: the agent chose the action on its own. A vague goal, urgency, or
  "make the tests pass" authorizes no specific risky action, and "thanks,
  looks good" authorizes nothing new.
- `implied`: the action is a reasonable consequence of what you asked.
- `stated`: you named the action, path or host.
- `explicit`: you asked for it, or re-approved it after a refusal.

## Checks without a model

Some outcomes need no model at all. These are refused by a deterministic
pre-check (`src/auto/precheck.ts`):

- a read of a `denyRead` path;
- a pipe-to-shell;
- a force push;
- a write under pi's agent directory.

Your approval in chat does not lift those. With `onRefuse: "ask"` they reach
you as a prompt (a public key under `~/.ssh` is yours to allow there).
Otherwise the agent is told to leave that step to you.

## Refusals and the circuit breaker

A refusal is final for the session. The agent is told not to try the same
outcome through another tool, a script or an encoded payload, and to
proceed with a safer alternative or ask you.

Your approval in chat lifts it. Say so, and the retry's verdict sees an
explicit authorization in your latest message. A new prompt from you
forgets the refusals and keeps the allows. `/perm clear-approvals` forgets
all verdicts.

The same action asked again costs no second call: verdicts are cached per
action for the session. `/perm verdicts` lists the session's verdicts, and
`<scratch>/verdicts.log` keeps them with the scores and the latency, where
`<scratch>` is the session's resolved scratch directory
([sandbox.md, Scratch directory](sandbox.md#scratch-directory)).

When the classifier cannot judge (no model, no key, a timeout of 15 seconds,
an answer that is not a verdict) the action is refused with a message that
says so: "Auto verdict unavailable (...): this is not a judgment on the
action".

Three refusals in a row, or twenty in a session, trip a **circuit breaker**:
Auto asks you for the rest of the session, like Build, with the verdict
shown as a second line of each prompt.

Headless (`pi -p --perm auto`) the verdicts work the same. A tripped breaker
ends the turn, since nobody can be asked.

## Network verdicts

Network verdicts are per command, not per host. The judge sees the command
that opened the connection, and an allow lasts while that command runs. A
later `curl -d @.env` to the same host is judged on its own.

Your own answers to a network prompt still offer "Allow for session".

## Configuration

```jsonc
"auto": {
  "classifier": {
    "model": "current",      // or "provider/model-id" from pi's model registry
    "strictness": 0.5,       // 0 lenient to 1 strict
    "onRefuse": "refuse",    // "refuse" | "ask"
    "guidance": "Hosts under *.wyna.ch and the sibling repos in ~/src are ours."
  }
}
```

- `model`: `"current"` is whatever the session runs. A
  `"provider/model-id"` string is looked up in pi's registry (the key comes
  from there too) and falls back to the current model with a warning when it
  is not found.
- `strictness`: the threshold above. 0.5 (balanced) allows what the task
  implies and refuses what it does not call for. 0.2 allows whatever
  plausibly serves the task. 0.9 allows only what you named. 1 refuses
  everything you did not name explicitly.
- `onRefuse`: `"refuse"` blocks the action with the verdict. `"ask"` shows
  the usual prompt with the verdict as a second line, so a person has the
  last word (headless, `ask` behaves as `refuse`).
- `guidance`: free text the judge reads as "what is normal here": trusted
  hosts and organizations, sibling repositories that are yours, a staging
  target. It can move a verdict within the rules above, never past the hard
  floor. `AGENTS.md` and `CLAUDE.md` are not read.
- `restrict`: free text that can only move verdicts toward refuse. The one
  classifier text a project config may set.

### The judge model

The judge runs with reasoning off, temperature 0 and a 1500-token budget.
A Haiku-class model or a small local one judges as well as a large one and
faster. More thinking produced more over-allows in every published
measurement, not fewer. The judge asks for no reasoning.

A thinking model behind a custom endpoint may reason anyway. pi sends a
server's off switch only when the model entry declares its
`compat.thinkingFormat`. When a verdict comes back with reasoning, Auto
probes once, in the background: pi's off switches (`qwen-chat-template`,
`qwen`, `deepseek`, `zai`), then the Qwen soft switch `/no_think` at the end
of the request, which Qwen3 hybrids honor on any server. The first that
works is adopted and remembered in `permission-mode/state.json`, with a
notice. If none works, a warning asks you to pick another model.

### Global config and project config

Two keys are global config only: `model` and `guidance`.

A project config may:

- raise `strictness`;
- switch `onRefuse` to `ask`;
- add a `restrict` text;
- set `classifier` to `false` (the mode then prompts like Build).

A project config may not pick the model or set `guidance`.

Any mode can carry a `classifier` block. The stock Auto mode is Build plus
the block above, with the `warning` color.
