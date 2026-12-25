/**
 * Bash command analysis via tree-sitter (real AST), with a regex fallback.
 *
 * Replaces the foolable token scan for the common case: `extractCommands` walks
 * the tree-sitter-bash CST into the list of commands in a line - including those
 * nested in `$(...)`, backticks, and subshells - so privilege escalation and
 * out-of-project path arguments are detected even when hidden inside
 * substitutions. Redirect targets (`> /etc/x`, `< file`, `$(< file)`) and the
 * words of `[[ ... ]]` tests are judged like arguments. Shell `-c` scripts
 * (`bash -c '…'`), `eval` strings, and heredocs fed to a shell (`bash <<EOF`)
 * are re-parsed recursively so their inner commands are seen too, and
 * privilege escalation is detected through wrapper commands (`env sudo …`,
 * `nice -n 10 sudo …`, `find . -exec sudo …`). When the WASM grammar can't be
 * loaded, `analyzeBash` degrades to the original `bashConfirmReason` heuristic
 * (heuristics.ts), so behavior is never worse than before.
 *
 * `extractCommands` is pure and works over a minimal node shape, so it's
 * unit-tested with hand-built trees (no WASM); only the lazy parser init touches
 * the runtime.
 */

import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import {
  bashConfirmReason,
  normalizeBashToken,
  pathArgs,
  type PathCheckOptions,
  pathPartOfToken,
  PRIVILEGE_RE,
  tokenTarget,
  winTokenEscape,
} from "./heuristics.ts";
import { winPathCandidate } from "./win-paths.ts";
import { bashPathEscapes, SAFE_OUTSIDE_RE } from "./paths.ts";
import { expandHome } from "./resolve.ts";

/** An output redirect: operator text (`>`, `>>`, `2>`, `&>`, …) and target word. */
export interface BashRedirect {
  op: string;
  target: string;
}

/** Bare targets of a command's output redirects, for path judging. */
export function redirectTargets(c: BashCommand): string[] {
  return (c.redirects ?? []).map((r) => r.target);
}

/** Cwd an inherited redirect target resolves from, when it is not the carrying command's cwd. */
const INHERITED_REDIRECT_CWD = new WeakMap<BashRedirect, string | undefined>();

/** One command extracted from a bash line. */
export interface BashCommand {
  /** Command head, e.g. "git", "sudo", "cat". */
  name: string;
  /** Remaining tokens (args), quotes stripped. Input-redirect targets (`< file`) are appended; output redirects ride in `redirects`. */
  args: string[];
  /** True when the command sits inside `$(...)`, backticks, or a subshell. */
  isNested: boolean;
  /** Body of a heredoc attached to this command (`cmd <<EOF … EOF`), if any. */
  heredoc?: string;
  /**
   * Output redirects with their operator (`> out`, `>> log`, `2> err`,
   * `&> all`). The targets are path-judged like args, but ride separately so
   * the bash policy surface sees the operator: `cat a > b` matches `"cat*>*"`
   * while `cat a` does not. Input redirects stay in `args`; fd duplication
   * (`2>&1`) has no file target and is not recorded.
   */
  redirects?: BashRedirect[];
  /**
   * Alternative "name args…" spellings the bash policy surface is matched
   * against as well: the basename form of an absolute head (`/usr/bin/sudo id`
   * → `sudo id`) and the command a wrapper runs (`time sudo id` → `sudo id`),
   * so a `"sudo*": "deny"` rule cannot be dodged by a path or a wrapper.
   */
  aliases?: string[];
  /**
   * Quote/escape-normalized tokens the cross-cutting `path` gate is matched
   * against as well (`cat .en\v` must hit `"*.env": "deny"` like `cat .env`).
   */
  pathTokens?: string[];
  /**
   * The directory the command runs in, when a literal `cd <dir> &&` before it
   * decides it: relative to the project root, or absolute. Absent means the
   * project root, which is also the fallback whenever a `cd` can't be
   * followed (after `;` or `||`, a variable target): resolving from the root
   * can only flag more paths as outside, never fewer.
   */
  cwd?: string;
}

/** Minimal structural view of a tree-sitter node (real SyntaxNode satisfies it). */
export interface SyntaxNodeLike {
  type: string;
  text: string;
  children: SyntaxNodeLike[];
}

/** Node types that introduce a nested execution context. */
const NESTING = new Set(["command_substitution", "subshell", "process_substitution"]);
/** Child node types treated as command arguments. */
const ARG_TYPES = new Set([
  "word",
  "string",
  "raw_string",
  "ansi_c_string",
  "concatenation",
  "number",
  "simple_expansion",
  "expansion",
]);

const stripQuotes = (s: string): string => s.replace(/^['"]+|['"]+$/g, "");

/** The argument-like children of a `file_redirect` (the target, plus any words the grammar folded in after it). */
function redirectArgs(node: SyntaxNodeLike): SyntaxNodeLike[] {
  return (node.children ?? []).filter((c) => ARG_TYPES.has(c.type));
}

/** The operator text of a `file_redirect` node: everything but the argument words (`2` + `>` → `2>`, `&>`, `<`). */
function redirectOp(node: SyntaxNodeLike): string {
  return (node.children ?? [])
    .filter((c) => !ARG_TYPES.has(c.type))
    .map((c) => c.text)
    .join("");
}

/** Record a `file_redirect`: output ops (`>`, `>>`, `2>`, `&>`, `>& file`) go to `redirects`, input (`<`) to `args`. */
function recordRedirect(node: SyntaxNodeLike, cmd: BashCommand): void {
  const fields = redirectArgs(node);
  const op = redirectOp(node);
  const pushExtras = (words: SyntaxNodeLike[]) => {
    for (const w of words) cmd.args.push(stripQuotes(w.text));
  };
  // `>&-` / `2>&-`: close a descriptor; the words after it are command args.
  if (op.endsWith("&-")) {
    pushExtras(fields);
    return;
  }
  const targetNode = fields[0];
  if (targetNode === undefined) return;
  const t = stripQuotes(targetNode.text);
  // `[n]>&word` duplicates a descriptor when word is a number or `-`; bare
  // `>&word` with a file word is the both-stream output redirect (`>& file`).
  const fdDup = op.endsWith("&") && (op !== ">&" || /^(?:\d+|-)$/.test(t));
  if (!fdDup) {
    if (op.includes(">")) (cmd.redirects ??= []).push({ op, target: t });
    else cmd.args.push(t);
  }
  // tree-sitter folds words following a redirect (`cat > out arg`) into the
  // file_redirect node; they are still arguments to the command.
  pushExtras(fields.slice(1));
}

function parseCommand(node: SyntaxNodeLike, isNested: boolean): BashCommand {
  const cmd: BashCommand = { name: "", args: [], isNested };
  const args = cmd.args;
  for (const child of node.children ?? []) {
    if (child.type === "command_name") {
      if (!cmd.name) cmd.name = child.text.trim();
    } else if (ARG_TYPES.has(child.type)) {
      args.push(stripQuotes(child.text));
    } else if (child.type === "file_redirect") {
      // `cmd > /etc/x` inside the command node (grammar versions differ on placement)
      recordRedirect(child, cmd);
    }
  }
  return cmd;
}

/** All argument-like leaf words under a node (for `[[ … ]]` tests). */
function collectWords(node: SyntaxNodeLike, out: string[] = []): string[] {
  for (const c of node.children ?? []) {
    if (ARG_TYPES.has(c.type)) out.push(stripQuotes(c.text));
    else collectWords(c, out);
  }
  return out;
}

/**
 * Walk a CST (or fake tree) into the list of commands, marking nested ones.
 * A `redirected_statement` contributes its redirect targets to the wrapped
 * command (output redirects with their operator in `redirects`, input targets
 * in `args`) and attaches a heredoc body; an orphan `file_redirect`
 * (`$(< file)`) and a `test_command` (`[[ -f /etc/shadow ]]`) become
 * pseudo-commands with an empty or `[[` name so their paths are judged.
 */
export function extractCommands(root: SyntaxNodeLike): BashCommand[] {
  const out: BashCommand[] = [];
  const copyRedirects = (rs: readonly BashRedirect[]): BashRedirect[] =>
    rs.map((r) => {
      const copy = { ...r };
      if (INHERITED_REDIRECT_CWD.has(r)) INHERITED_REDIRECT_CWD.set(copy, INHERITED_REDIRECT_CWD.get(r));
      return copy;
    });
  const at = (cmd: BashCommand, cwd: string | undefined): BashCommand => (cwd === undefined ? cmd : { ...cmd, cwd });
  // `inherited`: output redirects on an enclosing compound/redirected statement
  // that apply to every command in its body (but not into a command substitution,
  // whose output is captured, and only to the last command of a pipeline).
  // `cwd`: the directory a literal `cd <dir> &&` chain established (undefined = root).
  const walk = (node: SyntaxNodeLike, nested: boolean, inherited: readonly BashRedirect[] = [], cwd?: string) => {
    const inNest = nested || NESTING.has(node.type);
    const carry = node.type === "command_substitution" || node.type === "process_substitution" ? [] : inherited;
    if (node.type === "list") {
      // `a && b`: b runs only when a succeeded, so a literal `cd` in a moves b.
      // `a || b` and anything else: b's directory is unknown when a changes it.
      const [left, op, right] = node.children ?? [];
      if (left && op && right) {
        walk(left, inNest, carry, cwd);
        const after = cwdAfter(left, cwd);
        walk(right, inNest, carry, op.type === "&&" ? after : after === cwd ? cwd : undefined);
        return;
      }
    }
    if (node.type === "redirected_statement") {
      const kids = node.children ?? [];
      const cmdNode = kids.find((c) => c.type === "command");
      if (cmdNode) {
        const cmd = parseCommand(cmdNode, inNest);
        for (const c of kids) {
          if (c.type === "file_redirect") {
            recordRedirect(c, cmd);
          } else if (c.type === "heredoc_redirect") {
            const body = (c.children ?? []).find((h) => h.type === "heredoc_body");
            if (body) cmd.heredoc = body.text;
          }
        }
        if (carry.length > 0) cmd.redirects = [...(cmd.redirects ?? []), ...copyRedirects(carry)];
        out.push(at(cmd, cwd));
        for (const c of cmdNode.children ?? []) walk(c, inNest, [], cwd); // substitutions inside the command
        for (const c of kids) {
          if (c === cmdNode) continue;
          // Redirects are already folded into `cmd`; only look INSIDE their
          // words for substitutions (walking the redirect node itself would
          // emit a duplicate pseudo-command).
          if (c.type === "file_redirect" || c.type === "heredoc_redirect") {
            for (const w of c.children ?? []) for (const g of w.children ?? []) walk(g, inNest, [], cwd);
          } else {
            walk(c, inNest, carry, cwd);
          }
        }
        return;
      }
      // No direct command (pipeline, compound statement, subshell, …): its
      // output redirects apply to the commands inside the body too, so
      // `{ cat a; } > b` and `a | cat > b` match the same `cat*>*` rules as
      // `cat a > b`.
      const outs: BashRedirect[] = [];
      for (const c of kids) {
        if (c.type !== "file_redirect") continue;
        const probe: BashCommand = { name: "", args: [], isNested: true };
        recordRedirect(c, probe);
        if (probe.redirects) outs.push(...probe.redirects);
      }
      const combined = [...carry, ...outs];
      // A redirect attached to a `&&`/`||` list belongs to its final command,
      // not the earlier ones (the grammar wraps the whole list). The redirect
      // is opened in that final command's directory, before it runs.
      const listTailCwd = (lst: SyntaxNodeLike, baseCwd: string | undefined): string | undefined => {
        const [left, op, right] = lst.children ?? [];
        if (!left || !op || !right) return baseCwd;
        const after = cwdAfter(left, baseCwd);
        const nextCwd = op.type === "&&" ? after : after === baseCwd ? baseCwd : undefined;
        return right.type === "list" ? listTailCwd(right, nextCwd) : nextCwd;
      };
      const walkListTail = (lst: SyntaxNodeLike, baseCwd: string | undefined) => {
        const [left, op, right] = lst.children ?? [];
        if (left && op && right) {
          walk(left, inNest, carry, baseCwd);
          const after = cwdAfter(left, baseCwd);
          const nextCwd = op.type === "&&" ? after : after === baseCwd ? baseCwd : undefined;
          if (right.type === "list") walkListTail(right, nextCwd);
          else walk(right, inNest, combined, nextCwd);
          return;
        }
        walk(lst, inNest, combined, baseCwd);
      };
      const body = kids.find((c) => c.type !== "file_redirect" && c.type !== "heredoc_redirect");
      const redirectCwd = body?.type === "list" ? listTailCwd(body, cwd) : cwd;
      for (const r of outs) INHERITED_REDIRECT_CWD.set(r, redirectCwd);
      for (const c of kids) {
        if (c.type === "file_redirect" || c.type === "heredoc_redirect") walk(c, inNest, [], redirectCwd);
        else if (c.type === "list") walkListTail(c, cwd);
        else walk(c, inNest, combined, cwd);
      }
      return;
    }
    if (node.type === "pipeline") {
      const kids = node.children ?? [];
      const last = kids.reduce((acc, c, i) => (c.type === "|" || c.type === "|&" ? acc : i), -1);
      for (const [i, c] of kids.entries()) walk(c, inNest, i === last ? carry : [], cwd);
      return;
    }
    if (node.type === "command") {
      const cmd = parseCommand(node, inNest);
      if (carry.length > 0) cmd.redirects = [...(cmd.redirects ?? []), ...copyRedirects(carry)];
      out.push(at(cmd, cwd));
    } else if (node.type === "file_redirect") {
      const pseudo: BashCommand = { name: "", args: [], isNested: true };
      recordRedirect(node, pseudo);
      if (pseudo.args.length > 0 || pseudo.redirects?.length) out.push(at(pseudo, cwd));
    } else if (node.type === "test_command") {
      out.push(at({ name: "[[", args: collectWords(node), isNested: inNest }, cwd));
    }
    // Statements in sequence (`;`, newlines, if/while bodies): after one that
    // contains a `cd`, the directory is unknown, so the rest fall back to the root.
    let cur = cwd;
    for (const c of node.children ?? []) {
      walk(c, inNest, node.type === "command" ? [] : carry, cur);
      if (cur !== undefined || containsCd(c)) cur = cwdAfter(c, cur) === cur ? cur : undefined;
    }
  };
  walk(root, false);
  return out;
}

/** The literal text of a word-like node, or undefined when it expands anything (`$x`, globs, `~user`). */
function literalWord(n: SyntaxNodeLike): string | undefined {
  let t: string | undefined;
  if (n.type === "word") t = n.text;
  else if (n.type === "raw_string") t = n.text.slice(1, -1);
  else if (n.type === "string") {
    const kids = (n.children ?? []).filter((k) => k.type !== '"');
    if (kids.length === 0) return "";
    if (kids.length !== 1 || kids[0].type !== "string_content") return undefined;
    t = kids[0].text;
  }
  if (t === undefined || /[$`*?[\]{}\\]/.test(t) || /^~[^/]/.test(t)) return undefined;
  return t;
}

type DirChange = { kind: "cd"; args: SyntaxNodeLike[] } | { kind: "unknown" };

/**
 * Recognize a directory change run by the shell itself. A plain `cd` returns
 * its argument nodes so `cwdAfter` can follow a literal target. `pushd`, `popd`,
 * and `command`/`builtin` wrappers (which may or may not execute `cd`) are
 * directory changes we can't follow. A path-qualified `./cd` is an external
 * process and does not change the shell's directory.
 */
function dirChange(node: SyntaxNodeLike): DirChange | undefined {
  if (node.type !== "command") return undefined;
  const rawName = (node.children ?? []).find((c) => c.type === "command_name")?.text.trim() ?? "";
  const name = normalizeBashToken(rawName);
  const args = (node.children ?? []).filter((c) => ARG_TYPES.has(c.type));
  if (name === "cd") return { kind: "cd", args };
  if (name === "pushd" || name === "popd") return { kind: "unknown" };
  if (name === "command" || name === "builtin") {
    const wrapped = args.map((a) => normalizeBashToken(a.text.trim())).find((t) => t !== "" && t !== "--" && !t.startsWith("-"));
    if (wrapped === "cd" || wrapped === "pushd" || wrapped === "popd") return { kind: "unknown" };
  }
  return undefined;
}

/** Whether `node` runs a `cd`/`pushd`/`popd` in the current shell (not inside a subshell or substitution). */
function containsCd(node: SyntaxNodeLike): boolean {
  if (NESTING.has(node.type)) return false;
  if (node.type === "command") return dirChange(node) !== undefined;
  return (node.children ?? []).some(containsCd);
}

/**
 * The directory after `node` ran successfully, starting from `cwd` (undefined = the root):
 * followed through a literal `cd <dir>` and `&&` chains; undefined when a `cd` can't be followed.
 */
function cwdAfter(node: SyntaxNodeLike, cwd: string | undefined): string | undefined {
  if (node.type === "redirected_statement") {
    const inner = (node.children ?? []).find((c) => c.type === "command");
    return inner ? cwdAfter(inner, cwd) : containsCd(node) ? undefined : cwd;
  }
  if (node.type === "list") {
    const [left, op, right] = node.children ?? [];
    if (left && op?.type === "&&" && right) return cwdAfter(right, cwdAfter(left, cwd));
    return containsCd(node) ? undefined : cwd;
  }
  if (node.type !== "command") return containsCd(node) ? undefined : cwd;
  const change = dirChange(node);
  if (!change) return cwd;
  if (change.kind !== "cd") return undefined;
  const words = change.args.map(literalWord);
  if (words.some((w) => w === undefined)) return undefined;
  const args = (words as string[]).filter((w, i, all) => !(/^-[LPe@]+$/.test(w) || (w === "--" && i === all.indexOf("--"))));
  if (args.length !== 1 || args[0] === "-" || args[0] === "") return undefined;
  const dest = args[0];
  if (dest === "~" || dest.startsWith("~/")) return path.join(os.homedir(), dest.slice(1));
  if (path.isAbsolute(dest)) return path.normalize(dest);
  return path.normalize(path.join(cwd ?? ".", dest));
}

/**
 * Command heads that run their argument list as another command, so privilege
 * escalation can hide one level down (`env sudo …`, `nice -n 10 sudo …`,
 * `xargs sudo …`, `coproc sudo …`). Shells with `-c`, `eval`, and heredocs
 * are handled separately (the script is a string needing a re-parse - see
 * `expandShellCommands`).
 */
const WRAPPER_COMMANDS = new Set([
  "env",
  "command",
  "nice",
  "ionice",
  "nohup",
  "setsid",
  "stdbuf",
  "timeout",
  "time",
  "xargs",
  "exec",
  "builtin",
  "coproc",
]);

/** `find`/`fd` run the command after one of these flags. */
const EXEC_FLAG_COMMANDS: Record<string, Set<string>> = {
  find: new Set(["-exec", "-execdir", "-ok", "-okdir"]),
  fd: new Set(["-x", "--exec", "-X", "--exec-batch"]),
  fdfind: new Set(["-x", "--exec", "-X", "--exec-batch"]),
};

/** Wrapper arguments to skip when looking for the wrapped command: flags
 * (`-n`, `--`), VAR=value assignments (env), and bare numbers (timeout 5,
 * nice -n 10). */
const SKIPPABLE_WRAPPER_ARG = /^(-|\w+=|\d+$)/;

/**
 * The command a wrapper chain ultimately runs: `env PATH=/x sudo id` → `sudo
 * id`, `find . -exec sudo id ;` → `sudo id ;`, `time sudo id` → `sudo id`.
 * Returns the input itself when the head is not a wrapper. Bounded, so a
 * pathological chain of wrappers can't loop.
 */
export function unwrapCommand(c: { name: string; args: string[] }): { name: string; args: string[] } {
  let head = c.name;
  let rest = c.args;
  for (let hops = 0; hops < 8; hops++) {
    const base = path.basename(head);
    const execFlags = EXEC_FLAG_COMMANDS[base];
    if (execFlags) {
      const idx = rest.findIndex((a) => execFlags.has(a));
      if (idx === -1 || idx + 1 >= rest.length) return { name: head, args: rest };
      head = rest[idx + 1];
      rest = rest.slice(idx + 2);
      continue;
    }
    if (!WRAPPER_COMMANDS.has(base)) return { name: head, args: rest };
    const idx = rest.findIndex((a) => !SKIPPABLE_WRAPPER_ARG.test(a));
    if (idx === -1) return { name: head, args: rest };
    head = rest[idx];
    rest = rest.slice(idx + 1);
  }
  return { name: head, args: rest };
}

/**
 * True when the command escalates privileges - directly (`sudo …`) or through
 * known wrapper commands (`env PATH=/x sudo …`, `nice -n 10 doas …`, `find .
 * -exec sudo …`): every effective command head along the chain is tested.
 */
export function isPrivilegeEscalation(c: BashCommand): boolean {
  let cur: { name: string; args: string[] } = c;
  for (let hops = 0; hops < 8; hops++) {
    if (PRIVILEGE_RE.test(path.basename(cur.name))) return true;
    // PowerShell elevation: `Start-Process x -Verb RunAs` (aliases saps, start).
    if (/^(start-process|saps|start)$/i.test(cur.name) && cur.args.some((a) => /^runas$/i.test(a))) return true;
    const next = unwrapCommand(cur);
    if (next.name === cur.name && next.args === cur.args) return false;
    cur = next;
  }
  return false;
}

/**
 * Policy aliases for a command (see `BashCommand.aliases`): the basename form
 * when the head is a path, and the unwrapped command (and its basename form)
 * when the head is a wrapper. Empty when neither applies.
 */
export function policyAliases(c: BashCommand): string[] {
  const out = new Set<string>();
  const fmt = (rs: BashRedirect[] | undefined) => (rs ?? []).map((r) => `${r.op} ${r.target}`);
  const joined = (n: string, a: string[], rs: BashRedirect[] | undefined = c.redirects) => [n, ...a, ...fmt(rs)].join(" ").trim();
  const original = joined(c.name, c.args);
  // Quote/escape-normalized spelling: `\git push`, `git pu""sh`, `$'/etc/x'`
  // must match the same patterns as their plain forms.
  const norm = {
    name: normalizeBashToken(c.name),
    args: c.args.map(normalizeBashToken),
    redirects: c.redirects?.map((r) => ({ op: r.op, target: normalizeBashToken(r.target) })),
  };
  for (const v of [c, norm]) {
    const j = joined(v.name, v.args, v.redirects);
    if (j !== original) out.add(j);
    const base = path.basename(v.name);
    if (base !== v.name) out.add(joined(base, v.args, v.redirects));
    const inner = unwrapCommand(v);
    if (inner.name !== v.name) {
      out.add(joined(inner.name, inner.args, v.redirects));
      const innerBase = path.basename(inner.name);
      if (innerBase !== inner.name) out.add(joined(innerBase, inner.args, v.redirects));
    }
  }
  return [...out];
}

/** Shells whose `-c <script>` argument (or stdin heredoc) is itself a bash program. */
const SHELL_COMMANDS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
/** Shell options that take a separate value argument (`bash -o pipefail -c …`). */
const SHELL_OPTS_WITH_VALUE = new Set(["-o", "-O", "+o", "+O", "--rcfile", "--init-file"]);

/**
 * The script a command hands to a shell: the `-c` string of `bash -c '…'`,
 * `sh -lc '…'`, `bash -o pipefail -c '…'`; the joined arguments of `eval`;
 * or the heredoc body of `bash <<EOF … EOF`. Undefined when the command
 * isn't such a script (a shell running a script FILE can't be inspected; the
 * path itself is still policy-matched).
 */
function shellScript(c: BashCommand): string | undefined {
  const base = path.basename(c.name);
  if (base === "eval") return c.args.join(" ") || undefined;
  if (!SHELL_COMMANDS.has(base)) return undefined;
  let sawC = false;
  for (let i = 0; i < c.args.length; i++) {
    const a = c.args[i];
    if (a === "--") {
      const next = c.args[i + 1];
      return sawC && next !== undefined ? next : c.heredoc;
    }
    if (SHELL_OPTS_WITH_VALUE.has(a)) {
      i++; // skip the option's value
      continue;
    }
    if (a.startsWith("-") || a.startsWith("+")) {
      if (/^-[A-Za-z]*c[A-Za-z]*$/.test(a)) sawC = true; // -c, -lc, -ec, …
      continue;
    }
    // First non-flag arg: the script when -c was given, else a script file
    // path (which we can't inspect) or `-` (stdin: the heredoc, if any).
    if (sawC) return a;
    return a === "-" ? c.heredoc : undefined;
  }
  return c.heredoc; // `bash <<EOF` with no positional args reads the heredoc
}

/**
 * Expand shell scripts (`sh|bash|… -c '<script>'`, `eval '…'`, `bash <<EOF`)
 * by re-parsing the script and appending its commands (marked nested),
 * recursively and depth-limited - so privilege, path-escape, and policy
 * matching all see what the inner shell would run. `parse` is injected (the
 * tree-sitter parser in production, a fake in tests); a script that fails to
 * parse expands to nothing.
 */
export function expandShellCommands(
  parse: (script: string) => BashCommand[],
  commands: BashCommand[],
  depth = 0,
): BashCommand[] {
  if (depth >= 3) return commands;
  const out: BashCommand[] = [];
  for (const c of commands) {
    out.push(c);
    const script = shellScript(c);
    if (!script) continue;
    let inner: BashCommand[] = [];
    try {
      inner = parse(script).map((i) => ({ ...i, isNested: true }));
    } catch {
      // unparsable inner script → nothing to expand; the shell command itself
      // was already emitted and stays subject to policy
    }
    out.push(...expandShellCommands(parse, inner, depth + 1));
  }
  return out;
}

/** `cd`/`pushd` with no path go to `$HOME`; `-` goes to the previous directory (unknown here). */
const DIR_CHANGERS = new Set(["cd", "pushd"]);

/** Windows shells whose script arguments are not bash (tree-sitter cannot expand them). */
const WIN_SHELL_RE = /^(powershell|pwsh|cmd)(\.exe)?$/i;
/** PowerShell `-EncodedCommand` and its abbreviations. */
const PS_ENCODED_RE = /^-(e|ec|enc|encodedcommand)$/i;

/**
 * The non-redirect tokens to path-check for a command: name and arguments
 * (minus the program text of sed, awk, perl and ruby, see `pathArgs`), and for
 * `powershell|pwsh|cmd` also the words of their script arguments
 * (`-Command "Remove-Item $env:X\y"`, `/c "del %X%\y"`), which tree-sitter
 * sees as one string. Output redirect targets are judged separately so an
 * inherited redirect resolves from the directory where it was opened.
 */
function commandTokens(c: BashCommand): string[] {
  const toks = [c.name, ...pathArgs(c.name, c.args)];
  if (!WIN_SHELL_RE.test(path.win32.basename(c.name))) return toks;
  for (const a of c.args) toks.push(...a.split(/[\s;|&(){}<>,=]+/).filter(Boolean));
  return toks;
}

/** The directory a command's redirect target resolves from. */
function redirectBaseCwd(c: BashCommand, r: BashRedirect): string | undefined {
  return INHERITED_REDIRECT_CWD.has(r) ? INHERITED_REDIRECT_CWD.get(r) : c.cwd;
}

/**
 * Reason to prompt (escape / privilege) derived from extracted commands - the
 * AST-based equivalent of `bashConfirmReason`, but it also sees commands and
 * paths nested inside substitutions/subshells. `alsoInside` lists further
 * in-bounds roots (the mode's sandbox-writable dirs): a path under one is not
 * an escape.
 */
export function outsideReasonFromCommands(
  commands: BashCommand[],
  root: string,
  alsoInside: readonly string[] = [],
  opts: PathCheckOptions = {},
): string | undefined {
  const win = (opts.platform ?? process.platform) === "win32";
  for (const c of commands) {
    if (isPrivilegeEscalation(c)) return "privilege escalation";
    if (DIR_CHANGERS.has(path.basename(c.name))) {
      const dest = c.args.find((a) => a === "-" || !a.startsWith("-"));
      if (dest === undefined || dest === "-") return `path outside project: ${c.name} ${dest ?? ""}`.trim();
    }
    // A PowerShell -EncodedCommand is an opaque script: its targets cannot be inspected.
    if (win && WIN_SHELL_RE.test(path.win32.basename(c.name)) && c.args.some((a) => PS_ENCODED_RE.test(a))) {
      return "encoded PowerShell command";
    }
    const check = (raw: string, cwd: string | undefined, bare: boolean): string | undefined => {
      const tok = normalizeBashToken(raw);
      const w = winTokenEscape(raw, root, alsoInside, opts, cwd); // raw: normalizeBashToken would eat the backslashes
      if (w) return w.escapes ? `path outside project: ${raw}` : undefined;
      if (/^~[^/]/.test(tok)) return `path outside project: ${raw}`; // ~user: another user's home
      // Arguments may be bare symlink names; a bare command name is a PATH lookup, not a path.
      const target = tokenTarget(tok, cwd === undefined ? root : path.resolve(root, cwd), bare);
      if (target === undefined || SAFE_OUTSIDE_RE.test(target)) return undefined;
      if (bashPathEscapes(root, target, alsoInside)) return `path outside project: ${raw}`;
      return undefined;
    };
    for (const [i, raw] of commandTokens(c).entries()) {
      const reason = check(raw, c.cwd, i > 0);
      if (reason) return reason;
    }
    for (const r of c.redirects ?? []) {
      const reason = check(r.target, redirectBaseCwd(c, r), true);
      if (reason) return reason;
    }
  }
  return undefined;
}

/**
 * Every out-of-project path a command chain reaches (absolute, resolved
 * against `root`, symlinks not yet followed) - the candidates a user may
 * block for the session after a Deny. Privilege escalation and unresolvable
 * tokens (`~user`, a bare `cd`) contribute nothing.
 */
export function escapingPaths(
  commands: BashCommand[],
  root: string,
  alsoInside: readonly string[] = [],
  opts: PathCheckOptions = {},
): string[] {
  const out = new Set<string>();
  const add = (raw: string, cwd: string | undefined, bare: boolean) => {
    const tok = normalizeBashToken(raw);
    const w = winTokenEscape(raw, root, alsoInside, opts, cwd); // raw: normalizeBashToken would eat the backslashes
    if (w) {
      if (w.escapes) out.add(w.target);
      return;
    }
    if (/^~[^/]/.test(tok)) return;
    const target = tokenTarget(tok, cwd === undefined ? root : path.resolve(root, cwd), bare);
    if (target === undefined || SAFE_OUTSIDE_RE.test(target)) return;
    if (bashPathEscapes(root, target, alsoInside)) out.add(path.resolve(target));
  };
  for (const c of commands) {
    for (const [i, raw] of commandTokens(c).entries()) add(raw, c.cwd, i > 0);
    for (const r of c.redirects ?? []) add(r.target, redirectBaseCwd(c, r), true);
  }
  return [...out];
}

/** The escape target named by a heuristic reason ("path outside project: <tok>"), resolved like the detector does. */
export function escapeTargetFromReason(reason: string | undefined, root: string, opts: PathCheckOptions = {}): string | undefined {
  const m = reason?.match(/^path outside project: (.+)$/);
  if (!m) return undefined;
  if ((opts.platform ?? process.platform) === "win32") {
    const win = winPathCandidate(m[1], { root, home: opts.home ?? os.homedir(), env: opts.env ?? process.env });
    if (win !== undefined) return win;
  }
  const p = pathPartOfToken(normalizeBashToken(m[1]));
  if (/^~[^/]/.test(p) || /^(cd|pushd)\b/.test(p)) return undefined;
  if (p.startsWith("/")) return p;
  if (p === "~" || p.startsWith("~/")) return path.join(os.homedir(), p.slice(1));
  return path.resolve(root, p);
}

/** A parser that turns a command string into commands (real or, in tests, fake). */
export interface BashParser {
  parse(command: string): BashCommand[];
  /** Strict single-simple-command head, or undefined for anything else (optional: fake parsers may omit it). */
  parseSimple?(command: string): string | undefined;
}

/** Node types that never belong in a simple single command (redirections, chains, substitutions, assignments...). */
const UNSANDBOXED_UNSAFE_NODES = new Set([
  "command_substitution",
  "process_substitution",
  "subshell",
  "redirected_statement",
  "file_redirect",
  "heredoc_redirect",
  "heredoc_body",
  "list",
  "pipeline",
  "compound_statement",
  "test_command",
  "variable_assignment",
]);

/** Characters forbidden in an approved unsandboxed command head (shell metacharacters, quotes, expansions, whitespace). */
const UNSANDBOXED_HEAD_UNSAFE = /[$`*?[\]{}'"\\\s;&|<>()]/;

/** Command heads that are wrappers, shells, interpreters or privilege escalation; never silently unsandboxed. */
const UNSANDBOXED_INTERPRETERS = new Set([
  "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash",
  "python", "python2", "python3", "pypy", "pypy3",
  "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "luajit",
  "awk", "gawk", "mawk", "nawk", "tclsh", "wish", "expect", "osascript", "powershell", "pwsh", "cmd",
  "eval", "source", ".", "busybox",
]);

function containsUnsafeNode(node: SyntaxNodeLike): boolean {
  if (UNSANDBOXED_UNSAFE_NODES.has(node.type)) return true;
  return (node.children ?? []).some(containsUnsafeNode);
}

/** True when the head is safe and not a wrapper/shell/interpreter/privilege command. */
function safeUnsandboxedHead(head: string): boolean {
  if (!head || head === "~" || UNSANDBOXED_HEAD_UNSAFE.test(head)) return false;
  if (head.includes("~") && !head.startsWith("~/")) return false;
  const base = path.posix.basename(head);
  if (!base) return false;
  if (WRAPPER_COMMANDS.has(base) || SHELL_COMMANDS.has(base)) return false;
  if (Object.hasOwn(EXEC_FLAG_COMMANDS, base)) return false;
  if (UNSANDBOXED_INTERPRETERS.has(base.toLowerCase())) return false;
  if (PRIVILEGE_RE.test(base)) return false;
  return true;
}

/**
 * Strict pure check of a parsed tree (real or fake): return the command head
 * only when the whole line is exactly one simple command - one command node,
 * one plain word head, no assignments, redirections, substitutions, pipes,
 * lists, compounds or nesting. Anything unknown returns undefined.
 */
export function simpleCommandHead(root: SyntaxNodeLike): string | undefined {
  if (root.type !== "program") return undefined;
  const top = root.children ?? [];
  if (top.length !== 1 || top[0].type !== "command") return undefined;
  const cmd = top[0];
  let head: string | undefined;
  for (const child of cmd.children ?? []) {
    if (child.type === "command_name") {
      if (head !== undefined) return undefined;
      const words = child.children ?? [];
      if (words.length !== 1 || words[0].type !== "word" || (words[0].children?.length ?? 0) > 0) return undefined;
      head = words[0].text;
    } else if (ARG_TYPES.has(child.type)) {
      if (containsUnsafeNode(child)) return undefined;
    } else {
      return undefined;
    }
  }
  return head;
}

/**
 * True when a command head exactly matches a `sandbox.unsandboxedCommands`
 * entry: entries without `/` match only a head with no path separator;
 * entries with `/` match the exact absolute/`~`-expanded head path. Wrappers,
 * shells, interpreters and privilege commands never match, even if listed.
 */
export function matchesUnsandboxedCommandHead(head: string, entries: readonly string[]): boolean {
  if (!safeUnsandboxedHead(head)) return false;
  const expandedHead = expandHome(head);
  for (const raw of entries) {
    if (typeof raw !== "string" || raw.length === 0) continue;
    if (raw.includes("/")) {
      const entry = expandHome(raw);
      // Path entries must name an exact absolute (or `~`-expanded) path.
      if (path.isAbsolute(entry) && path.isAbsolute(expandedHead) && entry === expandedHead) return true;
    } else if (!raw.includes("\\") && !head.includes("/") && !head.includes("\\") && raw === head) {
      return true;
    }
  }
  return false;
}

let parserPromise: Promise<BashParser | undefined> | undefined;

async function initParser(): Promise<BashParser | undefined> {
  try {
    const { Parser, Language } = await import("web-tree-sitter");
    const require = createRequire(import.meta.url);
    const coreWasm = require.resolve("web-tree-sitter/tree-sitter.wasm");
    const bashWasm = require.resolve("tree-sitter-bash/tree-sitter-bash.wasm");
    await Parser.init({ locateFile: () => coreWasm });
    const lang = await Language.load(bashWasm);
    const parser = new Parser();
    parser.setLanguage(lang);
    return {
      parse: (command: string) => {
        const tree = parser.parse(command);
        return tree ? extractCommands(tree.rootNode as unknown as SyntaxNodeLike) : [];
      },
      parseSimple: (command: string) => {
        const tree = parser.parse(command);
        return tree ? simpleCommandHead(tree.rootNode as unknown as SyntaxNodeLike) : undefined;
      },
    };
  } catch {
    return undefined; // → analyzeBash falls back to the regex heuristic
  }
}

/** Lazy singleton tree-sitter parser (undefined if the WASM can't be loaded). */
export function getTreeSitterParser(): Promise<BashParser | undefined> {
  parserPromise ??= initParser();
  return parserPromise;
}

export interface BashAnalysis {
  /** Extracted commands (empty when the heuristic fallback was used). */
  commands: BashCommand[];
  /** Escape/privilege reason to force a prompt, or undefined. */
  outsideReason: string | undefined;
  /** True when tree-sitter was unavailable and the regex heuristic was used. */
  usedFallback: boolean;
  /**
   * True only when the line is a single simple command whose head exactly
   * matches `sandbox.unsandboxedCommands` (never in the heuristic fallback).
   */
  approvedUnsandboxed: boolean;
}

/**
 * Analyze a bash command via tree-sitter, falling back to the regex heuristic.
 * `alsoInside`: extra in-bounds roots (sandbox-writable dirs) for escape detection.
 */
export async function analyzeBash(
  command: string,
  root: string,
  alsoInside: readonly string[] = [],
  opts: PathCheckOptions = {},
  unsandboxedCommands: readonly string[] = [],
): Promise<BashAnalysis> {
  const parser = await getTreeSitterParser();
  if (parser) {
    try {
      // Expand shell scripts so `bash -c 'sudo …'`, `eval`, and heredocs
      // expose their inner commands to privilege/escape detection and policy
      // matching alike; attach policy aliases for wrapper/path heads.
      const commands = expandShellCommands((s) => parser.parse(s), parser.parse(command)).map((c) => {
        const aliases = policyAliases(c);
        const raw = [c.name, ...c.args, ...redirectTargets(c)];
        const pathTokens = [...new Set(raw.map(normalizeBashToken).filter((t) => !raw.includes(t)))];
        return { ...c, ...(aliases.length ? { aliases } : {}), ...(pathTokens.length ? { pathTokens } : {}) };
      });
      const approvedUnsandboxed =
        unsandboxedCommands.length > 0 && parser.parseSimple !== undefined
          ? matchesUnsandboxedCommandHead(parser.parseSimple(command) ?? "", unsandboxedCommands)
          : false;
      return {
        commands,
        outsideReason: outsideReasonFromCommands(commands, root, alsoInside, opts),
        usedFallback: false,
        approvedUnsandboxed,
      };
    } catch {
      // parse failure → fall through to the heuristic
    }
  }
  return { commands: [], outsideReason: bashConfirmReason(command, root, alsoInside, opts), usedFallback: true, approvedUnsandboxed: false };
}
