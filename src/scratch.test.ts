import assert from "node:assert/strict";
import { existsSync, lstatSync, lutimesSync, mkdirSync, mkdtempSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import os, { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  SCRATCH_BASE_ENV,
  SCRATCH_MARKER,
  SCRATCH_MAX_AGE_MS,
  SCRATCH_SESSION_TOKEN,
  ensureScratchDir,
  expandScratchTemplate,
  hasScratchMarker,
  resolveScratchDir,
  scratchBase,
  scratchBaseOverridden,
  scratchDirName,
  scratchTemplateError,
  sweepScratchDirs,
  sweepTemplateScratchDirs,
  withScratchDir,
} from "./scratch.ts";

test("scratchBase: /tmp/pi on Linux and macOS, os.tmpdir()/pi elsewhere, env override wins", () => {
  assert.equal(scratchBase("linux", {}), "/tmp/pi");
  assert.equal(scratchBase("darwin", {}), "/tmp/pi");
  assert.equal(scratchBase("win32", {}), path.join(os.tmpdir(), "pi"));
  assert.equal(scratchBase("linux", { [SCRATCH_BASE_ENV]: "/var/scratch/" }), path.resolve("/var/scratch/"));
  assert.equal(scratchBase("win32", { [SCRATCH_BASE_ENV]: "  " }), path.join(os.tmpdir(), "pi")); // blank = unset
});

test("scratchDirName: session id reduced to a safe folder name, fallback when absent", () => {
  assert.equal(scratchDirName("2026-09-22T10-11-12_abc-123"), "2026-09-22T10-11-12_abc-123");
  assert.equal(scratchDirName("../evil/../id"), "evil_.._id"); // separators squashed, leading dots dropped
  assert.equal(scratchDirName("...", () => "fb"), "fb"); // nothing safe left → fallback
  assert.match(scratchDirName("..."), /^\d+-[a-z0-9]+$/); // default fallback: pid-time
  assert.equal(scratchDirName(undefined, () => "fb"), "fb");
  assert.equal(scratchDirName("", () => "fb"), "fb");
});

test("ensureScratchDir: creates base + private session folder, touches it, never throws", () => {
  const root = mkdtempSync(path.join(tmpdir(), "perm-scratch-"));
  try {
    const dir = path.join(root, "pi", "sess-1");
    assert.equal(ensureScratchDir(dir, { sharedBase: true }), true);
    assert.ok(existsSync(dir));
    if (process.platform !== "win32") {
      assert.equal(statSync(dir).mode & 0o777, 0o700);
      assert.equal(statSync(path.join(root, "pi")).mode & 0o7777, 0o1777); // sticky, like /tmp
    }
    // Idempotent, and refreshes the mtime (a resumed session isn't swept).
    utimesSync(dir, new Date(0), new Date(0));
    assert.equal(ensureScratchDir(dir), true);
    assert.ok(Date.now() - statSync(dir).mtimeMs < 60_000);
    // A pre-existing user-overridden base is left alone (no chmod).
    const custom = path.join(root, "custom");
    mkdirSync(custom, { mode: 0o755 });
    assert.equal(ensureScratchDir(path.join(custom, "s"), { sharedBase: false }), true);
    if (process.platform !== "win32") assert.equal(statSync(custom).mode & 0o7777, 0o755);
    // Unwritable location → false, no throw.
    writeFileSync(path.join(root, "file"), "");
    assert.equal(ensureScratchDir(path.join(root, "file", "x")), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("sweepScratchDirs: removes stale sibling folders only", () => {
  const base = mkdtempSync(path.join(tmpdir(), "perm-sweep-"));
  try {
    const now = Date.now();
    const old = new Date(now - SCRATCH_MAX_AGE_MS - 1000);
    const mk = (name: string, when?: Date) => {
      const p = path.join(base, name);
      mkdirSync(p);
      writeFileSync(path.join(p, "f"), "x");
      if (when) utimesSync(p, when, when);
      return p;
    };
    const current = mk("current", old); // stale by mtime, but it's ours → kept
    mk("stale", old);
    mk("fresh");
    writeFileSync(path.join(base, "stale-file"), ""); // a file is not a session folder
    utimesSync(path.join(base, "stale-file"), old, old);
    mkdirSync(path.join(base, "target"));
    symlinkSync(path.join(base, "target"), path.join(base, "stale-link"));
    lutimesSync(path.join(base, "stale-link"), old, old); // stale link: skipped via lstat, target untouched

    assert.deepEqual(sweepScratchDirs(base, current, { now }), ["stale"]);
    assert.ok(existsSync(current));
    assert.ok(existsSync(path.join(base, "fresh")));
    assert.ok(existsSync(path.join(base, "stale-file")));
    assert.ok(lstatSync(path.join(base, "stale-link")).isSymbolicLink());
    assert.ok(existsSync(path.join(base, "target")));
    assert.ok(!existsSync(path.join(base, "stale")));
    // Missing base: nothing to do, no throw.
    assert.deepEqual(sweepScratchDirs(path.join(base, "nope"), current), []);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("withScratchDir: appends the folder to a sandboxed profile's allowWrite only", () => {
  const p = { enabled: true, writable: true, allowWrite: [".", "/tmp/pi"] };
  assert.deepEqual(withScratchDir(p, "/tmp/pi/s1").allowWrite, [".", "/tmp/pi", "/tmp/pi/s1"]);
  assert.equal(withScratchDir(p, undefined), p);
  assert.deepEqual(withScratchDir({ enabled: true, writable: true }, "/tmp/pi/s1").allowWrite, ["/tmp/pi/s1"]);
  const yolo = { enabled: false, writable: true };
  assert.equal(withScratchDir(yolo, "/tmp/pi/s1"), yolo); // unsandboxed: allowWrite is meaningless
  const already = { enabled: true, writable: true, allowWrite: ["/tmp/pi/s1"] };
  assert.equal(withScratchDir(already, "/tmp/pi/s1"), already);
});

test("ensureScratchDir: refuses a planted symlink in place of the session dir or the base", () => {
  if (process.platform === "win32") return;
  const root = mkdtempSync(path.join(tmpdir(), "perm-scratch-link-"));
  try {
    const base = path.join(root, "pi");
    const victim = path.join(root, "victim");
    mkdirSync(base, { mode: 0o1777 });
    mkdirSync(victim, { mode: 0o755 });
    // Session dir replaced by a link to the victim: must be refused, victim untouched.
    symlinkSync(victim, path.join(base, "sess-a"));
    assert.equal(ensureScratchDir(path.join(base, "sess-a"), { sharedBase: true }), false);
    assert.equal(statSync(victim).mode & 0o777, 0o755);
    // Base itself replaced by a link: refused too.
    const base2 = path.join(root, "pi2");
    symlinkSync(victim, base2);
    assert.equal(ensureScratchDir(path.join(base2, "sess-b"), { sharedBase: true }), false);
    // A real directory still works.
    assert.equal(ensureScratchDir(path.join(base, "sess-c"), { sharedBase: true }), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("scratchBaseOverridden: blank counts as unset (consistent with scratchBase)", () => {
  assert.equal(scratchBaseOverridden({}), false);
  assert.equal(scratchBaseOverridden({ [SCRATCH_BASE_ENV]: "  " }), false);
  assert.equal(scratchBaseOverridden({ [SCRATCH_BASE_ENV]: "/x" }), true);
});

test("scratch template: expands ~/$HOME and sanitized session id to the exact session directory", () => {
  const home = os.homedir();
  assert.equal(
    expandScratchTemplate("~/.cache/tmp/pi-{sessionId}", "2026-09-22T10-11-12_abc-123"),
    path.join(home, ".cache/tmp/pi-2026-09-22T10-11-12_abc-123"),
  );
  assert.equal(
    expandScratchTemplate("$HOME/.cache/tmp/pi-{sessionId}", "../evil/../id"),
    path.join(home, ".cache/tmp/pi-evil_.._id"),
  );
  assert.equal(expandScratchTemplate("/var/scratch/s-{sessionId}", undefined, () => "fb"), "/var/scratch/s-fb");
  assert.ok(SCRATCH_SESSION_TOKEN.includes("sessionId"));
});

test("scratchTemplateError: rejects missing token, relative paths, traversal and emptiness", () => {
  assert.match(scratchTemplateError("/tmp/pi") ?? "", /must contain \{sessionId\}/);
  assert.match(scratchTemplateError(".cache/pi-{sessionId}") ?? "", /absolute/);
  assert.match(scratchTemplateError("/tmp/../pi-{sessionId}") ?? "", /traversal|\.\./);
  assert.match(scratchTemplateError("~/x/../pi-{sessionId}") ?? "", /traversal|\.\./);
  assert.match(scratchTemplateError("   ") ?? "", /empty/);
  assert.equal(scratchTemplateError("/tmp/pi-{sessionId}"), undefined);
  assert.equal(scratchTemplateError("~/.cache/tmp/pi-{sessionId}"), undefined);
  assert.equal(scratchTemplateError("$HOME/.cache/tmp/pi-{sessionId}"), undefined);
});

test("resolveScratchDir: precedence env > config template > platform default; invalid template warns", () => {
  const template = "~/.cache/tmp/pi-{sessionId}";
  const env = resolveScratchDir({
    sessionId: "s1",
    template,
    platform: "linux",
    env: { [SCRATCH_BASE_ENV]: "/var/scratch" },
  });
  assert.equal(env.source, "env");
  assert.equal(env.dir, "/var/scratch/s1");
  assert.equal(env.sharedBase, false);

  const cfg = resolveScratchDir({ sessionId: "s1", template, platform: "linux", env: {} });
  assert.equal(cfg.source, "config");
  assert.equal(cfg.dir, path.join(os.homedir(), ".cache/tmp/pi-s1"));
  assert.equal(cfg.sharedBase, false);
  assert.equal(cfg.template, template);

  const def = resolveScratchDir({ sessionId: "s1", platform: "linux", env: {} });
  assert.equal(def.source, "default");
  assert.equal(def.dir, "/tmp/pi/s1");
  assert.equal(def.sharedBase, true);

  const win = resolveScratchDir({ sessionId: "s1", platform: "win32", env: {} });
  assert.equal(win.dir, path.join(os.tmpdir(), "pi", "s1"));

  const blankEnv = resolveScratchDir({
    sessionId: "s1",
    template: "/x/pi-{sessionId}",
    platform: "linux",
    env: { [SCRATCH_BASE_ENV]: "  " },
  });
  assert.equal(blankEnv.source, "config");
  assert.equal(blankEnv.dir, "/x/pi-s1");

  const bad = resolveScratchDir({
    sessionId: "s1",
    template: "/tmp/bad/{sessionId}/../x",
    platform: "linux",
    env: {},
  });
  assert.equal(bad.source, "default");
  assert.equal(bad.dir, "/tmp/pi/s1");
  assert.match(bad.warning ?? "", /\.\./);
});

test("ensureScratchDir: custom-template parent is not chmodded to 1777, marker written", () => {
  const root = mkdtempSync(path.join(tmpdir(), "perm-template-parent-"));
  try {
    const parent = path.join(root, "cache", "tmp");
    const dir = path.join(parent, "pi-s1");
    assert.equal(ensureScratchDir(dir, { sharedBase: false }), true);
    if (process.platform !== "win32") {
      assert.notEqual(statSync(parent).mode & 0o7777, 0o1777);
      assert.equal(statSync(dir).mode & 0o777, 0o700);
    }
    assert.ok(existsSync(path.join(dir, SCRATCH_MARKER)));
    assert.equal(hasScratchMarker(dir), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("sweepTemplateScratchDirs: removes only stale template-matching marked folders, unrelated siblings stay", () => {
  const root = mkdtempSync(path.join(tmpdir(), "perm-template-sweep-"));
  try {
    const parent = path.join(root, "tmp");
    mkdirSync(parent);
    const now = Date.now();
    const old = new Date(now - SCRATCH_MAX_AGE_MS - 1000);
    const template = path.join(parent, "pi-{sessionId}");
    const mk = (name: string, marker: boolean, when?: Date) => {
      const p = path.join(parent, name);
      mkdirSync(p);
      writeFileSync(path.join(p, "f"), "x");
      if (marker) writeFileSync(path.join(p, SCRATCH_MARKER), "marker");
      if (when) utimesSync(p, when, when);
      return p;
    };
    const current = mk("pi-current", true, old); // stale by mtime, but it is ours -> kept
    mk("pi-stale", true, old);
    mk("pi-fresh", true);
    mk("pi-unmarked", false, old); // matches template pattern but no marker -> kept
    mk("old-notes", true, old); // marked but does not match template pattern -> kept
    mk("unrelated-user-dir", false, old); // unrelated sibling -> kept
    mkdirSync(path.join(parent, "target"));
    symlinkSync(path.join(parent, "target"), path.join(parent, "pi-link"));
    lutimesSync(path.join(parent, "pi-link"), old, old); // link matching pattern: skipped via lstat

    assert.deepEqual(sweepTemplateScratchDirs(template, current, { now }), ["pi-stale"]);
    assert.ok(!existsSync(path.join(parent, "pi-stale")));
    assert.ok(existsSync(current));
    assert.ok(existsSync(path.join(parent, "pi-fresh")));
    assert.ok(existsSync(path.join(parent, "pi-unmarked")));
    assert.ok(existsSync(path.join(parent, "old-notes")));
    assert.ok(existsSync(path.join(parent, "unrelated-user-dir")));
    assert.ok(lstatSync(path.join(parent, "pi-link")).isSymbolicLink());
    assert.ok(existsSync(path.join(parent, "target")));

    // Token in a parent segment has no fixed parent: no sweep.
    assert.deepEqual(sweepTemplateScratchDirs(path.join(parent, "{sessionId}", "scratch"), current, { now }), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
