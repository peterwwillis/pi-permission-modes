import assert from "node:assert/strict";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import test from "node:test";
import type { SandboxController } from "./sandbox.ts";
import type { ModeDef } from "./schema.ts";
import { updateStatus, type StatusOptions } from "./status.ts";

const ctx = () => {
  let status = "";
  return {
    ui: { theme: { fg: (_c: string, t: string) => t }, setStatus: (_k: string, v: string) => void (status = v) },
    get status() {
      return status;
    },
  };
};
const mode = (sandbox: ModeDef["sandbox"]): ModeDef => ({ label: "Build", color: "accent", sandbox, permission: {} });

test("updateStatus: a switch in flight is marked while the sandbox enforces", () => {
  const c = ctx();
  updateStatus(c as never, mode({ enabled: true, writable: true, network: { allowedDomains: ["a.com"] } }), { ready: true, warn: undefined, disabled: false, switching: true }, false);
  assert.match(c.status, /\(applying sandbox profile\.\.\.\)/);
  assert.doesNotMatch(c.status, /sandboxed in project dir/);
  updateStatus(c as never, mode({ enabled: true, writable: true }), { ready: false, warn: "x", disabled: false, switching: true }, false);
  assert.doesNotMatch(c.status, /applying sandbox profile/);
  // A long sandbox step (the Windows install) shows as busy, in place of the warn and the switch mark.
  updateStatus(c as never, mode({ enabled: true, writable: true }), { ready: false, warn: "x", disabled: false, switching: true }, false, { busy: "profile read grant, 42 s" });
  assert.equal(c.status, "Build (sandbox: profile read grant, 42 s)  Network: open");
});

test("updateStatus: filtered / open / unrestricted / degraded", () => {
  const ready = { ready: true, warn: undefined, disabled: false };
  let c = ctx();
  updateStatus(c as never, mode({ enabled: true, writable: true, network: { allowedDomains: ["a.com"] } }), ready, false);
  assert.equal(c.status, "Build (sandboxed in project dir, alt+m)  Network: filtered (alt+n)");
  c = ctx();
  updateStatus(c as never, mode({ enabled: true, writable: true, network: { allowedDomains: [] } }), ready, true);
  assert.equal(c.status, "Build (sandboxed in project dir, alt+m)  Network: open (alt+n)");
  // No allowlist configured: the runtime does not filter, and the chip must not claim it does.
  c = ctx();
  updateStatus(c as never, mode({ enabled: true, writable: true }), ready, false);
  assert.equal(c.status, "Build (sandboxed in project dir, alt+m)  Network: unrestricted");
  c = ctx();
  updateStatus(c as never, mode({ enabled: true, writable: true, network: { allowedDomains: ["a.com"] } }), { ready: false, warn: "sandbox init failed", disabled: false }, false);
  assert.equal(c.status, "Build (alt+m) (!) sandbox init failed  Network: open");
});

test("updateStatus: the warn is suppressed under --no-sandbox, and a mode without a sandbox never claims one", () => {
  // Ported from PR #9 by ammoniak.
  let c = ctx();
  updateStatus(c as never, mode({ enabled: true, writable: true, network: { allowedDomains: ["a.com"] } }), { ready: false, warn: "some warning", disabled: true }, false);
  assert.equal(c.status, "Build (alt+m)  Network: open", "disabled on purpose: no (!) for a warn that explains an unwanted sandbox");
  c = ctx();
  updateStatus(c as never, mode({ enabled: false, writable: true }), { ready: true, warn: undefined, disabled: false }, false);
  assert.equal(c.status, "Build (alt+m)  Network: open", "sandbox off in the mode: neither sandboxed nor filtered, whatever the controller says");
  c = ctx();
  updateStatus(c as never, mode({ enabled: true, writable: true, network: { allowedDomains: ["a.com"] } }), { ready: false, warn: undefined, disabled: false }, true);
  assert.equal(c.status, "Build (alt+m)  Network: open", "not ready and no reason yet: plain, and the open toggle is not shown as a chip");
});

test("updateStatus: a pending verdict shows (judging...) in place of the sandbox text", () => {
  const c = ctx();
  const mode = { label: "Auto", color: "warning", sandbox: { enabled: true, writable: true, network: { allowedDomains: ["a"] } }, permission: {} } as never;
  updateStatus(c as never, mode, { ready: true, warn: undefined, disabled: false }, false, { judging: true });
  assert.match(c.status, /^Auto \(judging\.\.\.\)  Network: filtered/);
  updateStatus(c as never, mode, { ready: true, warn: undefined, disabled: false }, false, { judging: false });
  assert.match(c.status, /^Auto \(sandboxed in project dir, alt\+m\)/);
});

// --- configurable footer templates and shortcut hints (PR #1) ---

const templateMode: ModeDef = {
  label: "Build",
  color: "accent",
  sandbox: { enabled: true, writable: true, network: { allowedDomains: ["a.com"] } },
  permission: {},
};

function render(
  sandboxState: { ready: boolean; warn?: string; disabled?: boolean },
  networkOpen: boolean,
  options: StatusOptions,
  m: ModeDef = templateMode,
): string {
  let status = "";
  const context = {
    ui: {
      theme: { fg: (color: string, text: string) => `{${color}:${text}}` },
      setStatus: (_key: string, value: string) => {
        status = value;
      },
    },
  } as unknown as ExtensionContext;
  updateStatus(context, m, sandboxState as SandboxController, networkOpen, options);
  return status;
}

test("default layout is preserved while shortcut text is dynamic", () => {
  assert.equal(
    render({ ready: true }, false, { modeShortcut: "alt+m", networkShortcut: "alt+n" }),
    "{accent:Build} {dim:(sandboxed in project dir, alt+m)}  {success:Network: filtered (alt+n)}",
  );
  assert.equal(
    render({ ready: false, disabled: true }, false, { modeShortcut: "ctrl+m/alt+m", networkShortcut: "ctrl+n" }),
    "{accent:Build} {dim:(ctrl+m/alt+m)}  {dim:Network: open}",
  );
  assert.equal(
    render(
      { ready: false, warn: "sandbox-runtime missing", disabled: false },
      false,
      { modeShortcut: "alt+m", networkShortcut: "alt+n" },
    ),
    "{accent:Build} {dim:(alt+m)} {error:(!) sandbox-runtime missing}  {dim:Network: open}",
  );
});

test("disabled shortcuts disappear cleanly from the default layout", () => {
  assert.equal(
    render({ ready: true }, false, { modeShortcut: "", networkShortcut: "" }),
    "{accent:Build} {dim:(sandboxed in project dir)}  {success:Network: filtered}",
  );
  // No allowlist configured: the chip says unrestricted, with no shortcut hint.
  assert.equal(
    render({ ready: true }, false, { modeShortcut: "", networkShortcut: "" }, mode({ enabled: true, writable: true })),
    "{accent:Build} {dim:(sandboxed in project dir)}  {dim:Network: unrestricted}",
  );
});

test("custom statusFormat replaces all placeholders with semantic colors", () => {
  const format = "%m [%M] · Network %n [%N] · %m";
  assert.equal(
    render(
      { ready: true },
      false,
      { format, modeShortcut: "ctrl+m/alt+m", networkShortcut: "ctrl+n/alt+n" },
    ),
    "{accent:Build} [{dim:ctrl+m/alt+m}] · Network {success:filtered} [{dim:ctrl+n/alt+n}] · {accent:Build}",
  );
  assert.equal(
    render({ ready: true }, true, { format: "%n", modeShortcut: "", networkShortcut: "" }),
    "{warning:open}",
  );
  assert.equal(
    render({ ready: false }, false, { format: "%n", modeShortcut: "", networkShortcut: "" }),
    "{dim:open}",
  );
  assert.equal(
    render({ ready: true }, false, { format: "%n", modeShortcut: "", networkShortcut: "" }, mode({ enabled: true, writable: true })),
    "{dim:unrestricted}",
  );
  // Literal text, unknown tokens and stray percent signs pass through unchanged.
  assert.equal(
    render({ ready: true }, false, { format: "100% %x %", modeShortcut: "", networkShortcut: "" }),
    "100% %x %",
  );
});

test("sandbox degradation warning is appended even with a custom format", () => {
  assert.equal(
    render(
      { ready: false, warn: "sandbox-runtime missing", disabled: false },
      false,
      { format: "custom", modeShortcut: "alt+m", networkShortcut: "alt+n" },
    ),
    "custom {error:(!) sandbox-runtime missing}",
  );
  assert.equal(
    render(
      { ready: false, warn: "sandbox-runtime missing", disabled: false },
      false,
      { format: "", modeShortcut: "alt+m", networkShortcut: "alt+n" },
    ),
    "{error:(!) sandbox-runtime missing}",
  );
});

test("transient states stay visible with a custom format and the warn is suppressed while busy", () => {
  assert.equal(
    render(
      { ready: false, warn: "x", disabled: false },
      false,
      { format: "%m", modeShortcut: "", networkShortcut: "", busy: "install, 3 s" },
    ),
    "{accent:Build} {warning:(sandbox: install, 3 s)}",
  );
  assert.equal(
    render({ ready: true }, false, { format: "%m", modeShortcut: "", networkShortcut: "", judging: true }),
    "{accent:Build} {warning:(judging...)}",
  );
});
