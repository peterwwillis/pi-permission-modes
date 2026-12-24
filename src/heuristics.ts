/**
 * Bash command heuristics.
 *
 * A best-effort scan of a bash command string for privilege escalation and
 * out-of-project path tokens. This is NOT a real shell parser and can be fooled
 * (`bash -c '...'`, command substitution, variable-built paths). It drives the
 * Build-mode confirmation UX only; the OS sandbox is the real enforcement.
 *
 * Pure (no `pi`/`ctx`) so the known-gap behavior can be locked down with tests.
 */

import { existsSync, lstatSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { bashPathEscapes, SAFE_OUTSIDE_RE } from "./paths.ts";
import { isOutsideWin, winPathCandidate } from "./win-paths.ts";

/** Privilege escalation / run-as-other-user (Windows: `runas`, `gsudo`). */
export const PRIVILEGE_RE = /\b(sudo|su|doas|pkexec|runuser|setpriv|chroot|runas|gsudo)\b/i;

/** Platform and environment the path check runs against (injected in tests). */
export interface PathCheckOptions {
  platform?: NodeJS.Platform;
  env?: Record<string, string | undefined>;
  home?: string;
}

/**
 * On win32, the judgement of a token that is Windows-shaped (`C:\x`, `~\x`,
 * `$env:X\x`, `%X%\x`, `/c/x`, `..\x`): its absolute path and whether it
 * escapes the project and every `alsoInside` root. Undefined off win32 and
 * for tokens that are not Windows-shaped, which the POSIX rules then judge
 * (`/x`, `~/x`, `a/b`, `..`). A single-letter switch (`cmd /c`, `dir /s`,
 * `findstr /i`) is not a path. `cwd`, when given, is the command's directory
 * relative to `root` (a literal `cd <dir> &&` chain).
 */
export function winTokenEscape(
  tok: string,
  root: string,
  alsoInside: readonly string[],
  opts: PathCheckOptions,
  cwd?: string,
): { target: string; escapes: boolean } | undefined {
  if ((opts.platform ?? process.platform) !== "win32") return undefined;
  if (/^\/[a-zA-Z?]$/.test(tok)) return { target: tok, escapes: false };
  // Git Bash maps `/tmp` to the temp folder of the account running the
  // command: the sandbox account's own inside the sandbox, the user's
  // outside. Neither is a place worth a prompt, and a prompt would run the
  // command unsandboxed once approved.
  if (/^\/tmp(\/|$)/.test(tok.replace(/["'`]/g, ""))) return { target: tok, escapes: false };
  const base = cwd === undefined ? root : path.win32.resolve(root, cwd);
  const target = winPathCandidate(tok, { root: base, home: opts.home ?? os.homedir(), env: opts.env ?? process.env });
  if (target === undefined) return undefined;
  const inside = [root, ...alsoInside].some((dir) => !isOutsideWin(dir, target));
  // Lexical check always; on a real Windows host also the canonical one, so
  // a junction inside the project cannot hide an escape.
  const escapes = !inside || (process.platform === "win32" && bashPathEscapes(root, target, alsoInside));
  return { target, escapes };
}

/**
 * Normalize a bash word for path judgement, undoing the spellings that hid a
 * path from the detector: `$'/etc/x'` (ANSI-C string), `\/etc/x` (escaped
 * slash), `"$HOME"/.bashrc` (quotes glued around an expansion), `$HOME` and
 * `${HOME}`. Other variables are left as is (they can't be resolved here).
 */
export function normalizeBashToken(raw: string): string {
  let t = raw;
  if (t.startsWith("$'")) t = t.slice(2).replace(/'$/, ""); // the parser may already have stripped the closing quote
  t = t.replace(/\\(.)/g, "$1"); // \x → x
  t = t.replace(/["']/g, "");
  const home = os.homedir();
  t = t.replace(/^\$\{HOME\}|^\$HOME(?=$|\/)/, home);
  return t;
}

/**
 * The path-carrying part of a token: `--git-dir=/x` → `/x`, `if=/x` → `/x`,
 * `-C/etc` → `/etc`; anything else unchanged.
 */
export function pathPartOfToken(tok: string): string {
  const eq = tok.match(/^-{0,2}[A-Za-z0-9_.-]+=(.+)$/);
  if (eq) return eq[1];
  // `-C/etc`, `-I/usr/include`: a short flag with the value glued on. A token
  // that merely starts with a dash (`--- which node/npm ---`, an echo label) is no flag.
  if (/^-{1,2}[A-Za-z0-9]\S*\//.test(tok)) return tok.slice(tok.indexOf("/"));
  return tok;
}

/**
 * Short option letters that take an argument when clustered (`-vf FILE`).
 * The first such letter in a cluster decides what the rest of the cluster
 * is: attached argument (`-e/pattern`) or the next word (`-ve /pattern`).
 */
interface ShortOpts {
  script: string;
  file: string;
  value: string;
}

/**
 * Programs whose program text is passed as an argument: a sed address like
 * `/git-authentication/,/^## /p`, an awk pattern `/x/ {print}` or a grep
 * pattern `/.venv/` starts with a slash but names no path. `scriptOpt`
 * options take the program as the next argument (also as the last letter of
 * a combined flag, `sed -ne`, `perl -pe`, `grep -ve`); `fileOpt` options
 * take a file, which stays judged; `valueOpt` options consume the next
 * argument for something that is no path (a field separator, an assignment,
 * a match glob); `positional` says the first non-option argument is the program when
 * no script option and no `-f` file was given (perl and ruby take a script
 * FILE there, which is a path and stays judged). `short` covers clustered
 * short options for grep/rg so `-vf FILE` and `-ev FILE` mean what getopt means.
 */
const SCRIPT_PROGRAMS: Record<string, { scriptOpt: RegExp; fileOpt: RegExp; valueOpt: RegExp; positional: boolean; short?: ShortOpts }> = {
  sed: { scriptOpt: /^(-[a-zA-Z]*e|--expression)$/, fileOpt: /^(-f|--file)$/, valueOpt: /^(-l|--line-length)$/, positional: true },
  awk: { scriptOpt: /^(-[a-zA-Z]*e|--source)$/, fileOpt: /^(-f|--file)$/, valueOpt: /^(-F|-v|--assign|--field-separator)$/, positional: true },
  perl: { scriptOpt: /^-[a-zA-Z0-9]*[eE]$/, fileOpt: /^-I$/, valueOpt: /^$/, positional: false },
  ruby: { scriptOpt: /^-[a-zA-Z0-9]*e$/, fileOpt: /^-I$/, valueOpt: /^$/, positional: false },
  grep: {
    scriptOpt: /^--regexp$/,
    fileOpt: /^(--file|--exclude-from)$/,
    valueOpt: /^(--exclude|--include|--exclude-dir|--after-context|--before-context|--context|--max-count|--directories|--devices|--binary-files|--label|--group-separator)$/,
    positional: true,
    short: { script: "e", file: "f", value: "ABCmdD" },
  },
  rg: {
    scriptOpt: /^--regexp$/,
    fileOpt: /^(--file|--ignore-file|--pre)$/,
    valueOpt: /^(--glob|--iglob|--exclude|--include|--type|--type-not|--type-add|--type-clear|--max-count|--max-depth|--max-columns|--max-filesize|--after-context|--before-context|--context|--encoding|--engine|--sort|--sortr|--color|--colors|--path-separator|--threads|--replace|--pre-glob|--field-context-separator|--field-match-separator|--context-separator|--hyperlink-format|--size|--dfa-size-limit|--regex-size-limit)$/,
    positional: true,
    short: { script: "e", file: "f", value: "gABCmjdMErtT" },
  },
};
for (const a of ["gawk", "mawk", "nawk"]) SCRIPT_PROGRAMS[a] = SCRIPT_PROGRAMS.awk;
for (const a of ["egrep", "fgrep"]) SCRIPT_PROGRAMS[a] = SCRIPT_PROGRAMS.grep;

/** `--long=value` options whose value is program text or otherwise no path. */
const NON_PATH_EQ_RE = /^--(expression|source|regexp|glob|iglob|exclude-dir|exclude|include|after-context|before-context|context|max-count|max-depth|max-columns|max-filesize|directories|devices|binary-files|label|group-separator|type-add|type-not|type-clear|type|encoding|engine|sortr|sort|colors|color|colour|colours|path-separator|threads|replace|pre-glob|field-context-separator|field-match-separator|context-separator|hyperlink-format|size|dfa-size-limit|regex-size-limit)=/;

/** What a single-dash short-option cluster does: an argument option or plain flags. */
function shortCluster(a: string, short: ShortOpts): { kind: "script" | "file" | "value"; attached: string } | { kind: "flags" } | undefined {
  if (!/^-[A-Za-z0-9]/.test(a) || a.startsWith("--")) return undefined;
  for (let k = 1; k < a.length; k++) {
    const ch = a[k];
    const attached = a.slice(k + 1);
    if (short.script.includes(ch)) return { kind: "script", attached };
    if (short.file.includes(ch)) return { kind: "file", attached };
    if (short.value.includes(ch)) return { kind: "value", attached };
  }
  return { kind: "flags" };
}

/**
 * The arguments of `name` that may name paths: the program text of a script
 * program (see SCRIPT_PROGRAMS) is left out. Other commands keep every
 * argument. `name` may be a path to the program.
 */
export function pathArgs(name: string, args: readonly string[]): string[] {
  const prog = SCRIPT_PROGRAMS[path.basename(name).replace(/\.exe$/i, "")];
  if (!prog) return [...args];
  const out: string[] = [];
  let scriptGiven = false;
  let positionalSeen = false;
  let i = 0;
  // Pass one: does a script option or a script file appear anywhere? Then
  // the first positional is an input file, not the program. A `-f` cluster
  // (`-vf FILE`) supplies the patterns just like `-f FILE`.
  for (const a of args) {
    if (prog.scriptOpt.test(a) || /^(-f|--file)$/.test(a) || /^--(expression|source|file|regexp)=/.test(a)) scriptGiven = true;
    else if (prog.short) {
      const c = shortCluster(a, prog.short);
      if (c && (c.kind === "script" || c.kind === "file")) scriptGiven = true;
    }
  }
  while (i < args.length) {
    const a = args[i];
    if (a === "--") {
      // After `--` nothing is an option any more, but the program text still
      // takes the first positional slot (`sed -- /x/p file`, `grep -- /x/ file`).
      let rest = args.slice(i + 1);
      if (prog.positional && !scriptGiven && !positionalSeen && rest.length > 0) {
        positionalSeen = true;
        rest = rest.slice(1);
      }
      out.push(...rest);
      break;
    }
    if (prog.short) {
      const c = shortCluster(a, prog.short);
      if (c && c.kind === "script") {
        i += c.attached ? 1 : 2; // the pattern is text, not a path
        continue;
      }
      if (c && c.kind === "value") {
        i += c.attached ? 1 : 2; // e.g. `-m 1`, `-g '*.ts'`
        continue;
      }
      if (c && c.kind === "file") {
        if (c.attached) out.push(c.attached); // `-f/etc/patterns` names a path: judged
        else out.push(a, ...(i + 1 < args.length ? [args[i + 1]] : []));
        i += c.attached ? 1 : 2;
        continue;
      }
    }
    if (prog.scriptOpt.test(a)) {
      i += 2; // the option and the program text
      continue;
    }
    if (NON_PATH_EQ_RE.test(a)) {
      i += 1;
      continue;
    }
    if (prog.fileOpt.test(a)) {
      out.push(a, ...(i + 1 < args.length ? [args[i + 1]] : [])); // `-f file` names a path: judged
      i += 2;
      continue;
    }
    if (prog.valueOpt.test(a)) {
      i += 2;
      continue;
    }
    if (a.startsWith("-") && a !== "-") {
      out.push(a);
      i += 1;
      continue;
    }
    if (prog.positional && !scriptGiven && !positionalSeen) {
      positionalSeen = true; // the program text
      i += 1;
      continue;
    }
    out.push(a);
    i += 1;
  }
  return out;
}

/**
 * Returns a human-readable reason to prompt before running `command`, or
 * undefined when the heuristic finds nothing concerning. `root` is the project
 * directory used to classify path tokens as in/out of project; `alsoInside`
 * lists further in-bounds roots (the sandbox-writable dirs, e.g. `/tmp`).
 */
/**
 * The absolute path a (normalized) bash token names, or undefined when it
 * names none worth judging: absolute paths, `~`/`~/x`, anything with a `/`,
 * `..`, and - with `bare` - a plain word that is a SYMLINK in the project
 * root (`cat data` with `data -> ~/secret.txt`; a plain in-project file
 * or directory is in-project by definition, so only links cost an lstat).
 * Flags are never bare paths; `~user` is handled by the callers.
 */
export function tokenTarget(tok: string, root: string, bare: boolean): string | undefined {
  const p = pathPartOfToken(tok);
  if (p.startsWith("/")) return p;
  if (p === "~" || p.startsWith("~/")) return path.join(os.homedir(), p.slice(1));
  if (p.includes("/") || p === "..") return path.resolve(root, p);
  if (!bare || !p || p.startsWith("-") || p === "." || /[*?[\]{}$`\0]/.test(p)) return undefined;
  try {
    return lstatSync(path.join(root, p)).isSymbolicLink() ? path.resolve(root, p) : undefined;
  } catch {
    return undefined;
  }
}

export function bashConfirmReason(
  command: string,
  root: string,
  alsoInside: readonly string[] = [],
  opts: PathCheckOptions = {},
): string | undefined {
  if (PRIVILEGE_RE.test(command)) return "privilege escalation";
  if (/(^|[;&|(]\s*)(cd|pushd)(\s+-)?\s*($|[;&|)])/.test(command)) return "path outside project: cd";
  // Without a parser, quoting is invisible: a script program's text is
  // dropped by pathArgs where it is one word, and a slash-token of its that
  // names nothing on disk (a regex fragment, `/^##` or `/p`) is not a path.
  const words: string[] = [];
  for (const segment of command.split(/[;|&()]+/)) {
    const seg = segment.split(/[\s<>]+/).filter(Boolean);
    const headAt = seg.findIndex((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
    const head = headAt >= 0 ? seg[headAt].replace(/["'`]/g, "") : undefined;
    const kept = head && SCRIPT_PROGRAMS[path.basename(head)] ? [...seg.slice(0, headAt + 1), ...pathArgs(head, seg.slice(headAt + 1).map((w) => w.replace(/^["'`]+|["'`]+$/g, "")))] : seg;
    const scripted = Boolean(head && SCRIPT_PROGRAMS[path.basename(head)]);
    for (const w of kept) {
      if (scripted) {
        const bare = w.replace(/["'`]/g, "");
        // Program text, not a path: a quote inside the word (a quoted script
        // split at its spaces), regex characters, or a one-segment name that
        // does not exist (`/p`, `/d`). A quoted file (`'/etc/hosts'`) stays.
        const quoteInside = !/^["'`]*[^"'`]*["'`]*$/.test(w);
        if (bare.startsWith("/") && (quoteInside || /[\^$*+?|()[\]{}#,\\]/.test(bare) || (!bare.slice(1).includes("/") && !existsSync(bare)))) continue;
      }
      words.push(w);
    }
  }
  for (const raw of words) {
    const tok = normalizeBashToken(raw);
    if (!tok) continue;
    const win = winTokenEscape(raw, root, alsoInside, opts); // raw: normalizeBashToken would eat the backslashes
    if (win) {
      if (win.escapes) return `path outside project: ${raw}`;
      continue;
    }
    if (/^~[^/]/.test(tok)) return `path outside project: ${raw}`;
    const target = tokenTarget(tok, root, true);
    if (target === undefined || SAFE_OUTSIDE_RE.test(target)) continue;
    if (bashPathEscapes(root, target, alsoInside)) return `path outside project: ${raw}`;
  }
  return undefined;
}
