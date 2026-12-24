/**
 * The host launcher for a background shell: no sandbox, the shell pi itself
 * would run.
 *
 * It lives here, apart from the extension wiring, so the Windows path can be
 * driven on its own: the shell comes from pi's `getShellConfig()` (never a
 * hardcoded Git Bash path) and the command travels the way pi's bash tool
 * sends it.
 */

import { type ChildProcess, spawn } from "node:child_process";
import * as piSdk from "@earendil-works/pi-coding-agent";
import { backgroundStdio } from "./shells.ts";

/** The shell pi resolved for this machine: the program, its arguments and how the command reaches it. */
export interface HostShellConfig {
  /** The shell program (Git Bash's bash.exe on Windows). */
  shell: string;
  /** The arguments the shell is started with. */
  args: string[];
  /** How the command reaches the shell: "env" (an environment variable), "stdin" (legacy WSL) or argv. */
  commandTransport?: string;
}

/** The shell pi resolves for this machine. */
export function hostShellConfig(): HostShellConfig {
  const sh = piSdk.getShellConfig();
  return { shell: sh.shell, args: [...sh.args], commandTransport: (sh as { commandTransport?: string }).commandTransport };
}

/** The environment variable pi uses when the shell's transport is "env" (older pi builds know only the literal). */
export function hostCommandEnvVar(): string {
  return (piSdk as { SHELL_COMMAND_ENV_VAR?: string }).SHELL_COMMAND_ENV_VAR ?? "PI_BASH_COMMAND";
}

/** What the shell launch receives: its argv, its environment and whether the command goes to stdin. */
export interface HostLaunchPlan {
  args: string[];
  env: NodeJS.ProcessEnv;
  stdin: boolean;
}

/**
 * Put the command where the shell's transport reads it: the environment
 * ("env"), stdin ("stdin", the legacy WSL launcher) or the last argv argument
 * (argv, and older pi builds with no declared transport).
 */
export function planHostLaunch(
  sh: HostShellConfig,
  command: string,
  baseEnv: NodeJS.ProcessEnv,
  commandEnvVar: string = hostCommandEnvVar(),
): HostLaunchPlan {
  const env = { ...baseEnv };
  const args = [...sh.args];
  if (sh.commandTransport === "env") {
    env[commandEnvVar] = command;
    return { args, env, stdin: false };
  }
  if (sh.commandTransport === "stdin") return { args, env, stdin: true };
  args.push(command);
  return { args, env, stdin: false };
}

/** What a host shell needs to start. */
export interface HostShellLaunchOptions {
  /** The command the shell runs. */
  command: string;
  /** The working directory of the shell. */
  cwd: string;
  /** The log file descriptor of this shell (Windows does not use it: the output comes back through pipes). */
  logFd: number;
  /** The environment of the shell, already prepared by the caller. */
  env: NodeJS.ProcessEnv;
}

/**
 * Start a background shell on the host.
 *
 * Windows Git Bash carries the command in PI_BASH_COMMAND
 * (commandTransport "env"): bash parses its own command line with the
 * Cygwin runtime, which truncates long or multi-line commands, so pi
 * passes the command through the environment instead. Appending it to
 * argv there reaches a runner that expects the variable and exits 127.
 * The legacy WSL launcher takes the command over stdin; appending it to argv
 * there hits the quoting problems pi avoids.
 *
 * The output goes to pipes on Windows and to the log descriptor elsewhere
 * (see `backgroundStdio`): the MSYS2 runtime cannot write a descriptor that
 * Node inherited, and the log would stay empty.
 */
export function launchHostShell(opts: HostShellLaunchOptions, sh: HostShellConfig = hostShellConfig()): ChildProcess {
  const plan = planHostLaunch(sh, opts.command, opts.env);
  const child = spawn(sh.shell, plan.args, {
    cwd: opts.cwd,
    env: plan.env,
    detached: process.platform !== "win32",
    windowsHide: true,
    stdio: backgroundStdio(opts.logFd, process.platform, plan.stdin),
  });
  if (plan.stdin) {
    // A shell that exits before reading closes the pipe: its exit code reports
    // that, not an unhandled stream error in pi.
    child.stdin?.on("error", () => {});
    child.stdin?.end(opts.command);
  }
  child.unref();
  return child;
}
