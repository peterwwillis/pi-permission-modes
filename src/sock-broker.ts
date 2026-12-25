/**
 * Linux path-scoped Unix socket broker: locations, kernel probe, and the
 * per-command environment that configures the supervisor and loader.
 *
 * Pure except for the file checks in resolveLinuxBroker/brokerBinaryPath.
 */

import { accessSync, constants, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { unixSocketPaths } from "./config-load.ts";
import { expandHome } from "./resolve.ts";

/** `seccomp.argv0` value that tells the broker binary to act as the loader. */
export const BROKER_ARGV0 = "pi-sock-loader";

/** Directory name under `bin/` for a Node process.arch, or undefined. */
export function brokerArchDir(arch: string): string | undefined {
  return arch === "x64" ? "linux-x64" : arch === "arm64" ? "linux-arm64" : undefined;
}

/** The bundled broker binary for this arch, if it exists and is executable. */
export function bundledBrokerPath(
  arch: string,
  moduleUrl: string = import.meta.url,
  isExecutable: (p: string) => boolean = executable,
): string | undefined {
  const dir = brokerArchDir(arch);
  if (!dir) return undefined;
  const p = fileURLToPath(new URL(`../bin/${dir}/pi-sock-broker`, moduleUrl));
  return isExecutable(p) ? p : undefined;
}

function executable(p: string): boolean {
  try {
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** A reason the kernel cannot run the broker, or undefined when it can. */
export function kernelBrokerProblem(release: string, ptraceScope: string | null | undefined): string | undefined {
  const m = /^(\d+)\.(\d+)/.exec(release.trim());
  if (!m) return `cannot parse kernel release "${release}"`;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  if (major < 5 || (major === 5 && minor < 9)) {
    return `kernel ${major}.${minor} lacks seccomp notify ADDFD (needs 5.9+)`;
  }
  if (ptraceScope !== null && ptraceScope !== undefined) {
    const v = Number(ptraceScope.trim());
    if (Number.isFinite(v) && v > 1) {
      return `yama.ptrace_scope=${v} blocks the supervisor from reading the traced child (needs <= 1)`;
    }
  }
  return undefined;
}

export function readPtraceScope(): string | null {
  try {
    return os.platform() === "linux" ? readFileSync("/proc/sys/kernel/yama/ptrace_scope", "utf8") : null;
  } catch {
    return null;
  }
}

/** First executable named `name` on PATH. */
export function findOnPath(
  name: string,
  pathEnv: string = process.env.PATH ?? "",
  isExecutable: (p: string) => boolean = executable,
): string | undefined {
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, name);
    if (isExecutable(p)) return p;
  }
  return undefined;
}

export interface LinuxBroker {
  path: string;
  realBwrap: string;
}

export type BrokerResolution = { ok: true; broker: LinuxBroker } | { ok: false; reason: string };

/**
 * Resolve the Linux broker executable and its real bwrap. An absolute
 * executable path in the global config overrides the bundled binary.
 */
export function resolveLinuxBroker(opts: {
  override?: string;
  platform?: NodeJS.Platform;
  arch?: string;
  release?: string;
  ptraceScope?: string | null;
  bwrapPath?: string;
  pathEnv?: string;
  moduleUrl?: string;
  isExecutable?: (p: string) => boolean;
} = {}): BrokerResolution {
  const platform = opts.platform ?? process.platform;
  if (platform !== "linux") return { ok: false, reason: "not Linux" };
  const arch = opts.arch ?? process.arch;
  const isExec = opts.isExecutable ?? executable;
  const override = opts.override?.trim();
  let bin: string | undefined;
  if (override) {
    const expanded = path.resolve(expandHome(override));
    if (!path.isAbsolute(expandHome(override))) return { ok: false, reason: "unixSocketBroker must be an absolute path" };
    if (!isExec(expanded)) return { ok: false, reason: `unixSocketBroker is not executable: ${expanded}` };
    bin = expanded;
  } else {
    bin = bundledBrokerPath(arch, opts.moduleUrl, isExec);
    if (!bin) {
      const dir = brokerArchDir(arch);
      return {
        ok: false,
        reason: dir ? `bundled broker missing: bin/${dir}/pi-sock-broker` : `unsupported architecture: ${arch}`,
      };
    }
  }
  const problem = kernelBrokerProblem(opts.release ?? os.release(), opts.ptraceScope === undefined ? readPtraceScope() : opts.ptraceScope);
  if (problem) return { ok: false, reason: problem };
  const realBwrap = opts.bwrapPath ?? findOnPath("bwrap", opts.pathEnv, isExec);
  if (!realBwrap) return { ok: false, reason: "bubblewrap (bwrap) not found on PATH" };
  return { ok: true, broker: { path: bin, realBwrap } };
}

export interface BrokerEnvInput {
  profile: { allowUnixSockets?: string[]; allowWrite?: string[] };
  broker: LinuxBroker;
  cwd: string;
  networkFiltered: boolean;
  extrasAllowWrite?: readonly string[];
  keepWritable?: readonly string[];
  tmpdir?: string;
  env?: NodeJS.ProcessEnv;
  logPath?: string;
}

/**
 * Per-command broker environment. Values are read by the supervisor and
 * stripped before it execs bwrap. Allowlist paths inside a sandbox-writable
 * root are dropped and returned in `dropped`.
 */
export function linuxBrokerEnv(input: BrokerEnvInput): { env: Record<string, string>; dropped: string[] } {
  const env: Record<string, string> = {
    PI_SOCK_REAL_BWRAP: input.broker.realBwrap,
    PI_SOCK_NET: input.networkFiltered ? "filtered" : "open",
  };
  const roots = new Set<string>();
  const addRoot = (p: string | undefined): void => {
    if (!p) return;
    roots.add(path.resolve(input.cwd, expandHome(p)));
  };
  for (const p of input.profile.allowWrite ?? []) addRoot(p);
  for (const p of input.extrasAllowWrite ?? []) addRoot(p);
  for (const p of input.keepWritable ?? []) addRoot(p);
  if (input.tmpdir) {
    addRoot(input.tmpdir);
    addRoot(path.dirname(input.tmpdir));
  }
  addRoot("/tmp/claude");
  const home = input.env?.HOME;
  if (home) {
    addRoot(path.join(home, ".npm/_logs"));
    addRoot(path.join(home, ".claude/debug"));
  }

  const sockets = unixSocketPaths(input.profile.allowUnixSockets, input.env ?? process.env);
  const dropped: string[] = [];
  const kept: string[] = [];
  for (const s of sockets) {
    const under = [...roots].some((r) => s === r || s.startsWith(r + path.sep));
    if (under) dropped.push(s);
    else if (!kept.includes(s)) kept.push(s);
  }
  kept.forEach((s, i) => {
    env[`PI_SOCK_ALLOW_${i}`] = s;
  });
  if (input.logPath) env.PI_SOCK_LOG = input.logPath;
  return { env, dropped };
}
