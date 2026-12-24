/**
 * Session scratch directory — the per-session temp folder the agent is told
 * to use for throwaway files, so temporary work lands neither in the project
 * nor on top of whatever else is going on in /tmp.
 *
 * Layout: `<base>/<session-id>/`. The base is `/tmp/pi` on Linux and macOS
 * (macOS canonicalizes it to /private/tmp/pi; the runtime handles both) and
 * `<os.tmpdir()>/pi` elsewhere (Windows has no /tmp — and no OS sandbox, so
 * there the folder is instruction + policy bounds only). PI_PERMISSION_TMPDIR
 * overrides the base (e.g. a noexec /tmp); otherwise the global config's
 * `scratch.template` (with `{sessionId}`) may give the exact per-session path.
 *
 * Sandbox-wise the base is shared by every pi session on the host: it is in
 * the shipped `allowWrite`. Instruction-wise each session gets its own folder:
 * the awareness prompt names it, and TMPDIR points there inside bash — the
 * runtime's CLAUDE_TMPDIR hook for sandboxed commands, the bash tool's spawn
 * hook for unsandboxed ones.
 *
 * The session folder is ALWAYS sandbox-writable and in-bounds — appended to
 * the active profile by `withScratchDir` — even when a global or project
 * config drops the shared base from `allowWrite`: the instruction to use it
 * must stay truthful. Keyed on pi's session id, a resumed session finds its
 * earlier scratch files; nothing is deleted at shutdown (/reload and resume
 * would lose their files). Instead `sweepScratchDirs` removes sibling folders
 * untouched for SCRATCH_MAX_AGE_MS at every session start, and the current
 * folder is touched on start so a long-lived session isn't swept by a peer.
 *
 * Platform and env are injected so the naming rules unit-test on any OS; only
 * ensure/sweep touch the filesystem, and both are best-effort (never throw).
 */

import { chmodSync, lstatSync, mkdirSync, readdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandHome } from "./resolve.ts";
import type { SandboxProfile } from "./schema.ts";

/** Env var overriding the scratch base directory. */
export const SCRATCH_BASE_ENV = "PI_PERMISSION_TMPDIR";

/** Token a `scratch.template` must contain; expanded to the sanitized session id. */
export const SCRATCH_SESSION_TOKEN = "{sessionId}";

/** Marker file written into extension-created session folders (lets a template sweep tell ours from a user's). */
export const SCRATCH_MARKER = ".pi-permission-modes-scratch";

/** Sibling session folders untouched this long are removed at session start. */
export const SCRATCH_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

/** True when PI_PERMISSION_TMPDIR is set to a non-blank value (the base is then the user's, not the shared default). */
export function scratchBaseOverridden(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env[SCRATCH_BASE_ENV]?.trim());
}

/** The platform default scratch base, ignoring env and config. */
function defaultScratchBase(platform: NodeJS.Platform): string {
  return platform === "linux" || platform === "darwin" ? "/tmp/pi" : path.join(os.tmpdir(), "pi");
}

/** The shared scratch base for this platform (or the env override). */
export function scratchBase(platform: NodeJS.Platform = process.platform, env: NodeJS.ProcessEnv = process.env): string {
  const override = env[SCRATCH_BASE_ENV]?.trim();
  if (override) return path.resolve(override);
  return defaultScratchBase(platform);
}

/** Why a `scratch.template` is invalid, or undefined when it is usable. */
export function scratchTemplateError(template: string): string | undefined {
  const t = template.trim();
  if (!t) return "scratch.template must not be empty";
  if (!t.includes(SCRATCH_SESSION_TOKEN)) return `scratch.template must contain ${SCRATCH_SESSION_TOKEN}`;
  if (t.includes("\0")) return "scratch.template must not contain a NUL byte";
  if (t.split(/[\\/]+/).includes("..")) return "scratch.template must not contain '..' path traversal";
  const expanded = expandHome(t);
  if (!path.isAbsolute(expanded)) return "scratch.template must be an absolute path (or start with ~ / $HOME)";
  return undefined;
}

function expandTemplateWithName(template: string, name: string): string {
  const expanded = expandHome(template.trim());
  return path.resolve(expanded.split(SCRATCH_SESSION_TOKEN).join(name));
}

/**
 * Expand a `scratch.template` for one session: `~`/`$HOME` expand and
 * `{sessionId}` becomes the sanitized session id. The result is the exact
 * session directory (no extra subdirectory added).
 */
export function expandScratchTemplate(
  template: string,
  sessionId: string | undefined,
  fallback?: () => string,
): string {
  return expandTemplateWithName(template, scratchDirName(sessionId, fallback));
}

/**
 * Folder name for a session: the session id reduced to a safe charset (no
 * separators, no leading dots), or a pid+time name when there is no id.
 */
export function scratchDirName(sessionId: string | undefined, fallback: () => string = () => `${process.pid}-${Date.now().toString(36)}`): string {
  const safe = (sessionId ?? "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[._]+/, "");
  return safe || fallback();
}

/**
 * Create the session folder (mode 0700) and, when the base is one of ours and
 * doesn't exist yet, the base too — sticky and world-writable like /tmp, so
 * other users on the host can create their own session folders beside it
 * (`sharedBase:false` for a user-overridden base or custom template: plain
 * mkdir, no chmod). A marker file identifies the folder as ours for the safe
 * template sweep. Touches the folder so the age sweep sees it as live.
 * Returns false when the folder can't be created; nothing throws.
 */
export function ensureScratchDir(dir: string, opts: { sharedBase?: boolean } = {}): boolean {
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const ownRealDir = (p: string): boolean => {
    // lstat: a planted symlink must never pass as our directory, whatever it points at.
    const st = lstatSync(p);
    if (!st.isDirectory()) return false;
    return uid === undefined || st.uid === uid;
  };
  try {
    const base = path.dirname(dir);
    let baseExisted = true;
    try {
      lstatSync(base);
    } catch {
      baseExisted = false;
    }
    if (!baseExisted) {
      mkdirSync(base, { recursive: true });
      if (opts.sharedBase) {
        try {
          chmodSync(base, 0o1777);
        } catch {
          // Windows / unsupported: ignore
        }
      }
    } else if (lstatSync(base).isSymbolicLink()) {
      return false; // the base itself was replaced by a link: refuse, don't follow
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!ownRealDir(dir)) return false; // a symlink or another user's directory under our name
    try {
      chmodSync(dir, 0o700); // umask-proof
    } catch {
      // Windows / unsupported: ignore
    }
    try {
      writeFileSync(path.join(dir, SCRATCH_MARKER), "pi-permission-modes session scratch directory\n", { mode: 0o600 });
    } catch {
      // best-effort: the marker only tells a custom-template sweep this folder is ours
    }
    const now = new Date();
    utimesSync(dir, now, now);
    return true;
  } catch {
    return false;
  }
}

/**
 * Remove sibling session folders under `base` whose mtime is older than
 * `maxAgeMs`, skipping `keep` (the current session), files, and symlinks (not
 * ours — never follow them). Best-effort per entry (another user's folder or
 * a race just skips). Returns the names removed.
 */
export function sweepScratchDirs(
  base: string,
  keep: string,
  opts: { maxAgeMs?: number; now?: number } = {},
): string[] {
  return sweepEntries(base, keep, opts, () => true);
}

/** True when the folder carries the extension's scratch marker file (a regular file, not a symlink). */
export function hasScratchMarker(dir: string): boolean {
  try {
    return lstatSync(path.join(dir, SCRATCH_MARKER)).isFile();
  } catch {
    return false;
  }
}

/** Shared sweep loop: real directories matching `match` and older than maxAge, except `keep`. */
function sweepEntries(
  base: string,
  keep: string,
  opts: { maxAgeMs?: number; now?: number },
  match: (name: string) => boolean,
): string[] {
  const maxAge = opts.maxAgeMs ?? SCRATCH_MAX_AGE_MS;
  const now = opts.now ?? Date.now();
  const keepName = path.basename(keep);
  const removed: string[] = [];
  let names: string[];
  try {
    names = readdirSync(base);
  } catch {
    return removed;
  }
  for (const name of names) {
    if (name === keepName || !match(name)) continue;
    const p = path.join(base, name);
    try {
      const st = lstatSync(p);
      if (!st.isDirectory()) continue;
      if (now - st.mtimeMs < maxAge) continue;
      rmSync(p, { recursive: true, force: true });
      removed.push(name);
    } catch {
      // permission / race: leave it
    }
  }
  return removed;
}

/** The fixed parent + basename pattern of a tempting `scratch.template`, or undefined when the token moves the parent. */
export function scratchTemplateSweepTarget(template: string): { parent: string; match: (name: string) => boolean } | undefined {
  if (scratchTemplateError(template)) return undefined;
  const expanded = path.resolve(expandHome(template.trim()));
  if (!path.basename(expanded).includes(SCRATCH_SESSION_TOKEN)) return undefined;
  if (path.dirname(expanded).includes(SCRATCH_SESSION_TOKEN)) return undefined;
  const parts = path.basename(expanded).split(SCRATCH_SESSION_TOKEN).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const re = new RegExp(`^${parts.join(".*")}$`);
  return { parent: path.dirname(expanded), match: (name) => re.test(name) };
}

/**
 * Safe stale sweep for a custom `scratch.template`: only sibling directories
 * whose name matches the template's basename pattern AND that contain the
 * extension's marker file are removed. The parent of a custom template (e.g.
 * `~/.cache/tmp`) may hold unrelated user directories, so nothing else is
 * touched. Templates whose `{sessionId}` is in a parent segment have no fixed
 * parent; no sweep is done there. Returns the names removed.
 */
export function sweepTemplateScratchDirs(
  template: string,
  keep: string,
  opts: { maxAgeMs?: number; now?: number } = {},
): string[] {
  const target = scratchTemplateSweepTarget(template);
  if (!target) return [];
  return sweepEntries(target.parent, keep, opts, (name) => target.match(name) && hasScratchMarker(path.join(target.parent, name)));
}

/** Result of resolving this session's scratch directory: env > config template > platform default. */
export interface ScratchDirResolution {
  dir: string;
  source: "env" | "config" | "default";
  /** Base directory used for the default/env sweep (for a custom template, the template parent). */
  base: string;
  /** True only for the shared platform default base (sticky/world-writable, safe to sweep all siblings). */
  sharedBase: boolean;
  /** The configured template when source is "config". */
  template?: string;
  /** Warning when a configured template was invalid and the default was used. */
  warning?: string;
}

/** Resolve the session scratch directory with precedence env > config template > platform default. */
export function resolveScratchDir(
  opts: {
    sessionId?: string;
    template?: string;
    platform?: NodeJS.Platform;
    env?: NodeJS.ProcessEnv;
    fallback?: () => string;
  } = {},
): ScratchDirResolution {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const name = scratchDirName(opts.sessionId, opts.fallback);
  const override = env[SCRATCH_BASE_ENV]?.trim();
  if (override) {
    const base = path.resolve(override);
    return { dir: path.join(base, name), source: "env", base, sharedBase: false };
  }
  const template = opts.template?.trim();
  let warning: string | undefined;
  if (template) {
    const invalid = scratchTemplateError(template);
    if (!invalid) {
      const dir = expandTemplateWithName(template, name);
      return { dir, source: "config", base: path.dirname(dir), sharedBase: false, template };
    }
    warning = `permission-mode: ignoring ${invalid}; using the default scratch base`;
  }
  const base = defaultScratchBase(platform);
  return {
    dir: path.join(base, name),
    source: "default",
    base,
    sharedBase: true,
    ...(warning ? { warning } : {}),
  };
}

/**
 * The active profile with the session scratch folder appended to `allowWrite`
 * — the "effective" profile the sandbox is initialized with, the bounds are
 * computed from, and `/sandbox` displays. Unchanged when the mode doesn't
 * sandbox (its allowWrite is meaningless) or there is no scratch folder.
 */
export function withScratchDir(profile: SandboxProfile, dir: string | undefined): SandboxProfile {
  if (!dir || !profile.enabled) return profile;
  const allowWrite = profile.allowWrite ?? [];
  if (allowWrite.includes(dir)) return profile;
  return { ...profile, allowWrite: [...allowWrite, dir] };
}
