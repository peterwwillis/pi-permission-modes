import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  auditStaleDefaults,
  compareVersions,
  configLeaves,
  defaultsChangedSince,
  defaultsFor,
  describeStale,
  extensionVersion,
  loadDefaultsHistory,
  readAuditState,
  writeAuditState,
} from "./config-audit.ts";
import { loadStockDefaults, stockDefaultsFile } from "./config-load.ts";

// A miniature defaults lineage: 1.0 shipped /tmp, 2.0 narrowed to /tmp/pi.
const OLD = { defaultMode: "default", cycleOrder: ["default"], modes: { default: { label: "D", sandbox: { allowWrite: [".", "/tmp"] }, permission: { write: "ask" } } } };
const NEW = { defaultMode: "default", cycleOrder: ["default"], modes: { default: { label: "D", sandbox: { allowWrite: [".", "/tmp/pi"] }, permission: { write: "ask" } } } };
const HISTORY = [{ from: "1.0.0", to: "1.2.1", defaults: OLD }];
const CURRENT = { version: "2.0.0", defaults: NEW };

test("compareVersions: numeric, per component", () => {
  assert.equal(compareVersions("2.2.1", "2.10.0"), -1);
  assert.equal(compareVersions("2.2.1", "2.2.1"), 0);
  assert.equal(compareVersions("3.0.0", "2.9.9"), 1);
  assert.equal(compareVersions("2.3.0-rc.1", "2.3.0"), 0); // pre-release tag ignored
});

test("configLeaves: top-level keys, mode/group fields, and sandbox/permission children", () => {
  const leaves = configLeaves({ defaultMode: "x", modes: { m: { label: "L", hideTools: ["a"], sandbox: { enabled: true, network: { allowedDomains: [] } }, permission: { bash: { "*": "ask" } } } }, groups: { g: { sandbox: { allowWrite: ["."] }, permission: { read: "allow" }, extends: [] } } });
  assert.deepEqual([...leaves.keys()], ["defaultMode", "modes.m.label", "modes.m.hideTools", "modes.m.sandbox.enabled", "modes.m.sandbox.network", "modes.m.permission.bash", "groups.g.sandbox.allowWrite", "groups.g.permission.read", "groups.g.extends"]);
  assert.deepEqual(configLeaves(null).size, 0);
});

test("defaultsFor: current version, a covered range, or undefined", () => {
  assert.equal(defaultsFor("2.0.0", CURRENT, HISTORY), NEW);
  assert.equal(defaultsFor("1.1.0", CURRENT, HISTORY), OLD);
  assert.equal(defaultsFor("1.2.1", CURRENT, HISTORY), OLD); // inclusive upper bound
  assert.equal(defaultsFor("1.3.0", CURRENT, HISTORY), undefined);
});

test("auditStaleDefaults: stale vs redundant vs custom vs unknown", () => {
  const raw = {
    defaultMode: "default", // equals current: redundant, silent
    modes: {
      default: {
        sandbox: { allowWrite: [".", "/tmp"] }, // equals the OLD default only: STALE
        permission: { write: "deny" }, // equals no default: custom, silent
      },
      review: { sandbox: { allowWrite: [".", "/tmp"] } }, // custom mode: nothing to compare, silent
    },
  };
  const findings = auditStaleDefaults(raw, CURRENT, HISTORY);
  assert.deepEqual(findings, [
    { path: "modes.default.sandbox.allowWrite", value: [".", "/tmp"], currentValue: [".", "/tmp/pi"], from: "1.0.0", to: "1.2.1" },
  ]);
  assert.match(describeStale(findings[0]), /modes\.default\.sandbox\.allowWrite still holds the 1\.0\.0 to 1\.2\.1 default \[".","\/tmp"\]; the current default is \[".","\/tmp\/pi"\]/);
  // Pattern-map order is semantic: a reordered map is not "the same default".
  const reordered = { modes: { default: { permission: { write: "ask" } } } };
  assert.deepEqual(auditStaleDefaults(reordered, CURRENT, HISTORY), []); // equals current → silent
});

test("auditStaleDefaults: group values are audited like mode values", () => {
  // A `/perm init` copy now keeps its policy in `groups`; an outdated group
  // value must be reported just like an outdated mode value.
  const withGroups = (allowWrite: string[]) => ({
    defaultMode: "default",
    cycleOrder: ["default"],
    groups: { base: { sandbox: { allowWrite, denyRead: ["~/.ssh"] }, permission: { read: "allow" } } },
    modes: { default: { label: "D", color: "muted", sandbox: { enabled: true, writable: true }, permission: { read: "ask" } } },
  });
  const current = { version: "2.0.0", defaults: withGroups([".", "/tmp/pi"]) };
  const history = [{ from: "1.0.0", to: "1.2.1", defaults: withGroups([".", "/tmp"]) }];
  const raw = { groups: { base: { sandbox: { allowWrite: [".", "/tmp"] } } } };
  assert.deepEqual(auditStaleDefaults(raw, current, history), [
    { path: "groups.base.sandbox.allowWrite", value: [".", "/tmp"], currentValue: [".", "/tmp/pi"], from: "1.0.0", to: "1.2.1" },
  ]);
  // A copy of the current groups is silent.
  assert.deepEqual(auditStaleDefaults(withGroups([".", "/tmp/pi"]), current, history), []);
});

test("configLeaves: a mode's description is text, not behavior, so it is never audited", () => {
  const withDesc = (d: string) => ({
    defaultMode: "default",
    cycleOrder: ["default"],
    modes: { default: { label: "D", color: "muted", description: d, sandbox: { enabled: true, writable: true, allowWrite: ["."] }, permission: { read: "ask" } } },
  });
  assert.equal([...configLeaves(withDesc("some text")).keys()].some((k) => k.includes("description")), false);
  // Neither an old description nor a changed one is reported.
  const current = { version: "2.0.0", defaults: withDesc("new text") };
  const history = [{ from: "1.0.0", to: "1.0.0", defaults: withDesc("old text") }];
  assert.deepEqual(auditStaleDefaults({ modes: { default: { description: "old text" } } }, current, history), []);
  assert.deepEqual(defaultsChangedSince("1.0.0", current, history), []);
});

test("defaultsChangedSince: groups/extends scaffolding is not reported as a changed default field", () => {
  const old = { defaultMode: "default", cycleOrder: ["default"], modes: { default: { label: "D", color: "muted", sandbox: { enabled: true, writable: true, allowWrite: ["."] } } } };
  const cur = { defaultMode: "default", cycleOrder: ["default"], groups: { base: { sandbox: { allowWrite: ["."] } } }, modes: { default: { label: "D", color: "muted", sandbox: { enabled: true, writable: true, allowWrite: ["."] }, extends: ["base"] } } };
  const history = [{ from: "1.0.0", to: "1.0.0", defaults: old }];
  assert.deepEqual(defaultsChangedSince("1.0.0", { version: "2.0.0", defaults: cur }, history), []);
  // A real change inside a group still shows up through the expanded mode.
  const changed = JSON.parse(JSON.stringify(cur)) as typeof cur;
  changed.modes.default.sandbox.allowWrite.push("/tmp/pi");
  assert.deepEqual(defaultsChangedSince("1.0.0", { version: "2.0.0", defaults: changed }, history), ["modes.default.sandbox.allowWrite"]);
});

test("auditStaleDefaults: acknowledgeDefaults silences only while defaults are unchanged since then", () => {
  const raw = { modes: { default: { sandbox: { allowWrite: [".", "/tmp"] } } } };
  assert.equal(auditStaleDefaults(raw, CURRENT, HISTORY, "2.0.0").length, 0); // reviewed against current
  assert.equal(auditStaleDefaults(raw, CURRENT, HISTORY, "1.2.1").length, 1); // reviewed against the OLD defaults: still stale
  assert.equal(auditStaleDefaults(raw, CURRENT, HISTORY, "9.9.9").length, 1); // unknown version: ignored
});

test("defaultsChangedSince: leaf paths that differ between an old version and now; a whole new mode is one entry", () => {
  assert.deepEqual(defaultsChangedSince("1.0.0", CURRENT, HISTORY), ["modes.default.sandbox.allowWrite"]);
  const withAuto = { version: "9.0.0", defaults: { ...(NEW as object), modes: { ...(NEW as { modes: object }).modes, auto: { label: "Auto", sandbox: { enabled: true } } } } };
  assert.deepEqual(defaultsChangedSince("1.0.0", withAuto, HISTORY), ["modes.default.sandbox.allowWrite", "modes.auto (new mode)"]);
  assert.deepEqual(defaultsChangedSince("2.0.0", CURRENT, HISTORY), []);
  assert.deepEqual(defaultsChangedSince("0.1.0", CURRENT, HISTORY), []); // unknown: nothing to say
});

test("shipped data: history parses, covers 2.0.0 to 2.7.2, differs from the current defaults", () => {
  const history = loadDefaultsHistory();
  assert.ok(history.length >= 1);
  assert.equal(history[0].from, "2.0.0");
  assert.equal(history[0].to, "2.2.1");
  assert.equal(history[1].from, "2.3.0");
  assert.equal(history[1].to, "2.3.1");
  assert.equal(history[2].from, "2.4.0");
  assert.equal(history[2].to, "2.7.2"); // the Auto mode joined the defaults and the cycle in 2.8.0
  const current = { version: extensionVersion(), defaults: loadStockDefaults() };
  for (const h of history) {
    const changed = defaultsChangedSince(h.from, current, history);
    assert.ok(changed.length > 0, `history ${h.from}-${h.to} must differ from the current defaults`);
    assert.ok(
      !changed.some((p) => p.startsWith("groups.") || p.endsWith(".extends")),
      `group/extends scaffolding must not be reported as a changed default: ${changed.join(", ")}`,
    );
  }
  // The real regression this exists for: a 2.2.x /perm init copy still says /tmp.
  const oldCopy = JSON.parse(JSON.stringify(history[0].defaults)) as Record<string, unknown>;
  const stale = auditStaleDefaults(oldCopy, current, history);
  assert.deepEqual(
    stale.map((f) => f.path).sort(),
    ["cycleOrder", ...["build", "default", "plan"].flatMap((m) => [`modes.${m}.sandbox.allowWrite`, `modes.${m}.sandbox.denyRead`])].sort(),
  );
  // Ranges are reported per value: allowWrite changed in 2.3.0, denyRead in 2.4.0, cycleOrder in 2.8.0.
  assert.equal(stale.find((f) => f.path === "modes.build.sandbox.allowWrite")?.to, "2.2.1");
  assert.equal(stale.find((f) => f.path === "modes.build.sandbox.denyRead")?.to, "2.3.1");
  assert.equal(stale.find((f) => f.path === "cycleOrder")?.to, "2.7.2");
  // And a verbatim copy of the CURRENT defaults is fully silent.
  const freshCopy = JSON.parse(readFileSync(stockDefaultsFile(), "utf-8")) as Record<string, unknown>;
  assert.deepEqual(auditStaleDefaults(freshCopy, current, history), []);
  assert.match(extensionVersion(), /^\d+\.\d+\.\d+/);
});

test("audit state: round-trips, tolerates garbage and a missing file", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "perm-audit-"));
  try {
    assert.deepEqual(readAuditState(dir), {});
    assert.equal(writeAuditState(dir, { lastVersion: "2.2.1" }), true);
    assert.deepEqual(readAuditState(dir), { lastVersion: "2.2.1" });
    // The Auto probe's result per classifier model rides along; junk values are dropped.
    assert.equal(writeAuditState(dir, { lastVersion: "2.2.1", thinkingFormats: { "p/m": "qwen" } }), true);
    assert.deepEqual(readAuditState(dir), { lastVersion: "2.2.1", thinkingFormats: { "p/m": "qwen" } });
    writeFileSync(path.join(dir, "permission-mode", "state.json"), JSON.stringify({ thinkingFormats: { "p/m": 3, "q/n": "zai" } }));
    assert.deepEqual(readAuditState(dir), { thinkingFormats: { "q/n": "zai" } });
    writeFileSync(path.join(dir, "permission-mode", "state.json"), "{ not json");
    assert.deepEqual(readAuditState(dir), {});
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
