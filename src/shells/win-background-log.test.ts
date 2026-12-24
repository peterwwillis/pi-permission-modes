/**
 * The log of a background shell.
 *
 * Git Bash (the MSYS2 runtime) cannot write the log file descriptor that Node
 * opened and handed over: the write fails with "Bad file descriptor", the
 * shell exits 1 and the log stays empty. The Windows launchers therefore give
 * the child pipes, and Node appends the bytes to the same log file.
 *
 * The launchers are driven the way the extension drives them: the shell comes
 * from pi's `getShellConfig()`, never from a hardcoded Git Bash path.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { backgroundStdio, type ShellLauncher, ShellManager } from "./shells.ts";

// The host launcher needs pi's SDK (it resolves the shell with
// getShellConfig); without the SDK there is no shell to start.
const hostLaunch = await (async () => {
  try {
    return await import("./host-launch.ts");
  } catch {
    return undefined;
  }
})();

const hostConfig = hostLaunch
  ? (() => {
      try {
        return hostLaunch.hostShellConfig();
      } catch {
        return undefined;
      }
    })()
  : undefined;

const skipSdk = hostLaunch ? false : "pi SDK not installed (run npm install)";
const skipWin = process.platform === "win32" ? false : "Windows-only: the Git Bash background log";
const skipShell = hostConfig ? false : "no bash shell found on this machine";
const skipTransport =
  hostConfig?.commandTransport === "stdin" ? "legacy WSL shell: the command travels over stdin, not this path" : false;

const until = async (cond: () => boolean, ms = 20_000): Promise<void> => {
  const end = Date.now() + ms;
  while (!cond() && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
};

function harness() {
  const base = mkdtempSync(path.join(tmpdir(), "perm-bg-log-"));
  const manager = new ShellManager({
    baseDir: path.join(base, "shells"),
    cwd: base,
    maxConcurrent: 4,
    platform: "win32",
  });
  return { base, manager, cleanup: () => rmSync(base, { recursive: true, force: true }) };
}

// Given the log descriptor, Windows gets pipes for the shell's output and the other platforms keep the descriptor.
test("backgroundStdio: Windows hands the child pipes, elsewhere the log descriptor", () => {
  assert.deepEqual(backgroundStdio(7, "win32"), ["ignore", "pipe", "pipe"]);
  assert.deepEqual(backgroundStdio(7, "linux"), ["ignore", 7, 7]);
  assert.deepEqual(backgroundStdio(7, "darwin"), ["ignore", 7, 7]);
  assert.deepEqual(backgroundStdio(7, "win32", true), ["pipe", "pipe", "pipe"]);
  assert.deepEqual(backgroundStdio(7, "linux", true), ["pipe", 7, 7]);
});

// Given a shell started with pipes, output from both streams must reach the log.
test("ShellManager: the output of a child with pipes is appended to the log", async () => {
  const h = harness();
  try {
    const launcher: ShellLauncher = async ({ command, cwd }) => {
      const child = spawn(process.execPath, ["-e", command], { cwd, stdio: ["ignore", "pipe", "pipe"] });
      child.unref();
      return { child, sandboxed: false };
    };
    const r = await h.manager.start("process.stdout.write('OUT\\n'); process.stderr.write('ERR\\n');", launcher);
    await until(() => h.manager.get(r.id)?.status === "exited");
    const rec = h.manager.get(r.id)!;
    assert.equal(rec.status, "exited");
    assert.equal(rec.exitCode, 0);
    // The two pipes arrive independently, so do not require an order between stdout and stderr.
    assert.deepEqual(readFileSync(r.logFile, "utf8").trimEnd().split("\n").sort(), ["ERR", "OUT"]);
  } finally {
    h.cleanup();
  }
});

// Given piped output with invalid UTF-8, ShellManager must keep the raw bytes in the log.
test("ShellManager: the bytes of a piped output reach the log unchanged", async () => {
  const h = harness();
  try {
    const launcher: ShellLauncher = async ({ command, cwd }) => {
      const child = spawn(process.execPath, ["-e", command], { cwd, stdio: ["ignore", "pipe", "pipe"] });
      child.unref();
      return { child, sandboxed: false };
    };
    const bytes = Buffer.from([0x00, 0xff, 0xfe, 0x41, 0x0a]);
    const r = await h.manager.start(`process.stdout.write(Buffer.from([${[...bytes].join(",")}]));`, launcher);
    await until(() => h.manager.get(r.id)?.status === "exited");
    assert.equal(h.manager.get(r.id)?.exitCode, 0);
    assert.deepEqual(readFileSync(r.logFile), bytes);
  } finally {
    h.cleanup();
  }
});

// Give a fake shell config and get the child's output, from its pipes or the log descriptor.
async function fakeHostShell(config: { args: string[]; commandTransport?: string }, command: string): Promise<string> {
  const dir = mkdtempSync(path.join(tmpdir(), "perm-host-launch-"));
  const logFile = path.join(dir, "out.log");
  const logFd = openSync(logFile, "a");
  try {
    const child = hostLaunch!.launchHostShell(
      { command, cwd: dir, logFd, env: { ...process.env } },
      { shell: process.execPath, args: config.args, commandTransport: config.commandTransport },
    );
    let piped = "";
    child.stdout?.on("data", (chunk: Buffer) => (piped += chunk.toString("utf8")));
    child.stderr?.on("data", (chunk: Buffer) => (piped += chunk.toString("utf8")));
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("the fake host shell did not close")), 10_000);
      child.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
      child.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
    return piped || (existsSync(logFile) ? readFileSync(logFile, "utf8") : "");
  } finally {
    closeSync(logFd);
    rmSync(dir, { recursive: true, force: true });
  }
}

// The launcher puts the command in the env variable, on stdin or in argv as the transport asks.
test("host launcher: env, stdin and argv transports reach the shell as pi sends them", { skip: skipSdk }, async () => {
  assert.deepEqual(
    hostLaunch!.planHostLaunch({ shell: "bash", args: ["-c", "runner"], commandTransport: "env" }, "echo env", { PATH: "x" }, "PI_TEST_COMMAND"),
    { args: ["-c", "runner"], env: { PATH: "x", PI_TEST_COMMAND: "echo env" }, stdin: false },
  );
  assert.deepEqual(
    hostLaunch!.planHostLaunch({ shell: "bash", args: ["-c"], commandTransport: "stdin" }, "echo stdin", { PATH: "x" }),
    { args: ["-c"], env: { PATH: "x" }, stdin: true },
  );
  assert.deepEqual(
    hostLaunch!.planHostLaunch({ shell: "bash", args: ["-c"] }, "echo argv", { PATH: "x" }),
    { args: ["-c", "echo argv"], env: { PATH: "x" }, stdin: false },
  );
  const envVar = hostLaunch!.hostCommandEnvVar();
  const fromEnv = await fakeHostShell(
    { args: ["-e", "process.stdout.write(process.env[process.argv[1]] ?? 'missing')", envVar], commandTransport: "env" },
    "echo from-env",
  );
  assert.equal(fromEnv, "echo from-env");
  const fromStdin = await fakeHostShell(
    {
      args: ["-e", "let s='';process.stdin.on('data',c=>s+=c);process.stdin.on('end',()=>process.stdout.write(s))"],
      commandTransport: "stdin",
    },
    "echo from-stdin",
  );
  assert.equal(fromStdin, "echo from-stdin");
  const fromArgv = await fakeHostShell(
    { args: ["-e", "process.stdout.write(process.argv[1] ?? 'missing')"] },
    "echo from-argv",
  );
  assert.equal(fromArgv, "echo from-argv");
});

// Given the Windows host launcher, a Git Bash background command keeps both outputs and its exit code in the log.
test("Windows: a background shell through the host launcher writes its output to the log and keeps its exit code", { skip: skipSdk || skipWin || skipShell || skipTransport }, async () => {
  const h = harness();
  try {
    const launcher: ShellLauncher = async ({ command, cwd, logFd }) => {
      const child = hostLaunch!.launchHostShell({ command, cwd, logFd, env: { ...process.env } });
      return { child, sandboxed: false };
    };
    const r = await h.manager.start("echo OUT-LINE; echo ERR-LINE 1>&2; exit 7", launcher);
    await until(() => h.manager.get(r.id)?.status === "exited");
    const rec = h.manager.get(r.id)!;
    assert.equal(rec.status, "exited", `the shell did not finish: ${JSON.stringify(rec)}`);
    assert.equal(rec.exitCode, 7);
    const log = readFileSync(r.logFile, "utf8");
    assert.match(log, /OUT-LINE/);
    assert.match(log, /ERR-LINE/);
  } finally {
    h.cleanup();
  }
});
