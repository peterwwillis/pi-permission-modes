/**
 * Footer status indicator rendering for the current permission mode.
 */

import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { ModeDef } from "./schema.ts";
import { networkFiltered, type SandboxController } from "./sandbox.ts";

/** Transient runtime state shown next to the mode chip. */
export interface StatusExtra {
  /** A long-running sandbox step in flight (the Windows install and its profile grant), with its elapsed time; shown instead of the warn. */
  busy?: string;
  /** Background shells running (named while a profile is pending on them). */
  shellsRunning?: number;
  /** Auto: a verdict is pending (the tool call waits for the classifier). */
  judging?: boolean;
}

/** Footer rendering options: shortcut hints and an optional custom template. */
export interface StatusOptions extends StatusExtra {
  /** Full replacement template. Undefined preserves the historical layout. */
  format?: string;
  /** Configured mode-cycle keys joined with `/`; empty disables the hint. Default `alt+m`. */
  modeShortcut?: string;
  /** Configured network-toggle keys joined with `/`; empty disables the hint. Default `alt+n`. */
  networkShortcut?: string;
}

const DEFAULT_MODE_SHORTCUT = "alt+m";
const DEFAULT_NETWORK_SHORTCUT = "alt+n";

/** Render a template while keeping dynamic values semantically colored. */
function renderTemplate(
  ctx: Pick<ExtensionContext, "ui">,
  mode: ModeDef,
  enforcing: boolean,
  networkOpen: boolean,
  options: { format: string; modeShortcut: string; networkShortcut: string },
): string {
  const t = ctx.ui.theme;
  let networkState: string;
  if (enforcing && networkFiltered(mode.sandbox)) {
    networkState = networkOpen ? t.fg("warning", "open") : t.fg("success", "filtered");
  } else if (enforcing) {
    networkState = t.fg("dim", "unrestricted"); // no allowlist configured: the runtime does not filter
  } else {
    networkState = t.fg("dim", "open");
  }
  const replacements: Record<string, string> = {
    "%m": t.fg(mode.color, mode.label),
    "%M": options.modeShortcut ? t.fg("dim", options.modeShortcut) : "",
    "%n": networkState,
    "%N": options.networkShortcut ? t.fg("dim", options.networkShortcut) : "",
  };
  return options.format.replace(/%[mMnN]/g, (token) => replacements[token]);
}

/**
 * Render the `perm` status chip. The default layout remains backward-compatible;
 * `statusFormat` can replace it with %m/%M/%n/%N placeholders. A degraded
 * sandbox warning and transient state markers are always visible, including
 * when a custom format omits the mode or network placeholders.
 *
 * The shortcut hints use the configured keys; an empty shortcut removes the
 * hint cleanly (the parentheses are dropped too).
 */
export function updateStatus(
  ctx: Pick<ExtensionContext, "ui">,
  mode: ModeDef,
  sandbox: Pick<SandboxController, "ready" | "warn" | "disabled"> & { switching?: boolean; pendingProfile?: unknown },
  networkOpen: boolean,
  options: StatusOptions = {},
): void {
  const { busy, shellsRunning = 0, judging = false, format } = options;
  const modeShortcut = options.modeShortcut ?? DEFAULT_MODE_SHORTCUT;
  const networkShortcut = options.networkShortcut ?? DEFAULT_NETWORK_SHORTCUT;
  const t = ctx.ui.theme;
  const enforcing = mode.sandbox.enabled && sandbox.ready;
  const warning =
    !busy && mode.sandbox.enabled && sandbox.warn && !sandbox.disabled ? `(!) ${sandbox.warn}` : undefined;

  // A profile switch in flight (the runtime re-initializes; on Windows it
  // re-stamps permission entries over the project) is marked: the mode has
  // changed, the sandbox follows in a moment.
  let state: string | undefined;
  if (judging) state = t.fg("warning", "(judging...)");
  else if (busy) state = t.fg("warning", `(sandbox: ${busy})`);
  else if (enforcing && sandbox.pendingProfile)
    state = t.fg("warning", `(sandbox profile pending: ${shellsRunning} shell(s))`);
  else if (enforcing && sandbox.switching) state = t.fg("warning", "(applying sandbox profile...)");

  let status: string;
  if (format !== undefined) {
    status = renderTemplate(ctx, mode, enforcing, networkOpen, { format, modeShortcut, networkShortcut });
    const suffix = [state, warning ? t.fg("error", warning) : undefined].filter((part): part is string => !!part);
    if (suffix.length > 0) status = [status, ...suffix].filter(Boolean).join(" ");
  } else {
    status = t.fg(mode.color, mode.label);
    if (state) {
      status += " " + state;
    } else {
      const modeHint = enforcing
        ? `sandboxed in project dir${modeShortcut ? `, ${modeShortcut}` : ""}`
        : modeShortcut;
      if (modeHint) status += " " + t.fg("dim", `(${modeHint})`);
    }
    if (warning) status += " " + t.fg("error", warning);
    if (enforcing && networkFiltered(mode.sandbox)) {
      const shortcut = networkShortcut ? ` (${networkShortcut})` : "";
      status +=
        "  " +
        (networkOpen
          ? t.fg("warning", `Network: open${shortcut}`)
          : t.fg("success", `Network: filtered${shortcut}`));
    } else if (enforcing) {
      status += "  " + t.fg("dim", "Network: unrestricted"); // no allowlist configured: the runtime does not filter
    } else {
      status += "  " + t.fg("dim", "Network: open");
    }
  }
  if (shellsRunning > 0) status += "  " + t.fg("warning", `Shells: ${shellsRunning}`);
  ctx.ui.setStatus("perm", status);
}
