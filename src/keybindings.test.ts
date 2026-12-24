import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { keyIdentity, loadPermissionKeybindings, loadReservedKeys, shortcutText } from "./keybindings.ts";

test("defaults: mode and network shortcuts remain alt+m / alt+n", () => {
  const bindings = loadPermissionKeybindings(undefined);
  assert.deepEqual(bindings.sandbox, ["alt+m"]);
  assert.deepEqual(bindings.network, ["alt+n"]);
  assert.equal(bindings.warnings.length, 0);
  assert.equal(shortcutText(bindings.sandbox), "alt+m");
});

test("accepts strings and arrays, normalizes, deduplicates, and displays with slash", () => {
  const bindings = loadPermissionKeybindings({
    sandbox: [" CTRL+M ", "ctrl+m", "alt+pageDown"],
    network: "shift+f12",
  });
  assert.deepEqual(bindings.sandbox, ["ctrl+m", "alt+pageDown"]);
  assert.deepEqual(bindings.network, ["shift+f12"]);
  assert.equal(shortcutText(bindings.sandbox), "ctrl+m/alt+pageDown");
  assert.equal(bindings.warnings.length, 0);
});

test("empty arrays explicitly disable either shortcut", () => {
  const bindings = loadPermissionKeybindings({ sandbox: [], network: [] });
  assert.deepEqual(bindings.sandbox, []);
  assert.deepEqual(bindings.network, []);
  assert.equal(shortcutText(bindings.network), "");
});

test("filters invalid array entries while retaining valid keys", () => {
  const bindings = loadPermissionKeybindings({
    sandbox: ["ctrl+shift+x", "hyper+x", 42, ""],
    network: ["alt+n", "alt+alt+n"],
  });
  assert.deepEqual(bindings.sandbox, ["ctrl+shift+x"]);
  assert.deepEqual(bindings.network, ["alt+n"]);
  assert.ok(bindings.warnings.some((warning) => /keyBindings\.sandbox/.test(warning)));
  assert.ok(bindings.warnings.some((warning) => /keyBindings\.network/.test(warning)));
});

test("malformed values and all-invalid nonempty arrays fall back safely", () => {
  const bindings = loadPermissionKeybindings({ sandbox: { key: "ctrl+m" }, network: ["not-a-key"] });
  assert.deepEqual(bindings.sandbox, ["alt+m"]);
  assert.deepEqual(bindings.network, ["alt+n"]);
  assert.ok(bindings.warnings.length >= 2);

  const malformedRoot = loadPermissionKeybindings("alt+x");
  assert.deepEqual(malformedRoot.sandbox, ["alt+m"]);
  assert.deepEqual(malformedRoot.network, ["alt+n"]);
  assert.ok(malformedRoot.warnings.some((warning) => /must be a JSON object/.test(warning)));
});

test("built-in / reserved pi keys are rejected with a warning and omitted", () => {
  const reservedKeys = new Set([keyIdentity("ctrl+p"), keyIdentity("shift+tab")]);
  const bindings = loadPermissionKeybindings(
    { sandbox: ["alt+m", "ctrl+p"], network: ["alt+n", "shift+tab"] },
    { reservedKeys },
  );
  assert.deepEqual(bindings.sandbox, ["alt+m"]);
  assert.deepEqual(bindings.network, ["alt+n"]);
  assert.ok(bindings.warnings.some((w) => /ctrl\+p/.test(w) && /built-in pi shortcut/.test(w)));
  assert.ok(bindings.warnings.some((w) => /shift\+tab/.test(w) && /built-in pi shortcut/.test(w)));
});

test("all keys reserved falls back to the default shortcut with warnings", () => {
  const reservedKeys = new Set([keyIdentity("ctrl+p"), keyIdentity("shift+tab")]);
  const bindings = loadPermissionKeybindings({ sandbox: ["ctrl+p"], network: ["shift+tab"] }, { reservedKeys });
  assert.deepEqual(bindings.sandbox, ["alt+m"]);
  assert.deepEqual(bindings.network, ["alt+n"]);
  assert.ok(bindings.warnings.some((w) => /no valid keys/.test(w)));
});

test("reserved comparison ignores modifier order and letter case", () => {
  // pi's own default is `shift+ctrl+p`; `ctrl+shift+p` is the same key event.
  const reservedKeys = new Set([keyIdentity("shift+ctrl+p")]);
  const bindings = loadPermissionKeybindings({ sandbox: ["CTRL+SHIFT+P"] }, { reservedKeys });
  assert.deepEqual(bindings.sandbox, ["alt+m"]);
  assert.ok(bindings.warnings.some((w) => /built-in pi shortcut/.test(w)));
});

test("no reservedKeys (pi keybindings unavailable) skips the built-in check", () => {
  const bindings = loadPermissionKeybindings({ sandbox: ["shift+tab"], network: [] });
  assert.deepEqual(bindings.sandbox, ["shift+tab"]);
  assert.equal(bindings.warnings.length, 0);
});

test("a key bound to both sandbox and network warns and is dropped from network", () => {
  const bindings = loadPermissionKeybindings({ sandbox: ["alt+m", "ctrl+j"], network: ["ctrl+j", "alt+n"] });
  assert.deepEqual(bindings.sandbox, ["alt+m", "ctrl+j"]);
  assert.deepEqual(bindings.network, ["alt+n"]);
  assert.ok(
    bindings.warnings.some((w) => /ctrl\+j/.test(w) && /already bound to keyBindings\.sandbox/.test(w)),
  );
});

test("duplicate detection uses normalized key identity (case and modifier order)", () => {
  const bindings = loadPermissionKeybindings({ sandbox: ["shift+ctrl+j"], network: ["CTRL+SHIFT+J", "alt+n"] });
  assert.deepEqual(bindings.sandbox, ["shift+ctrl+j"]);
  assert.deepEqual(bindings.network, ["alt+n"]);
  assert.ok(bindings.warnings.some((w) => /already bound to keyBindings\.sandbox/.test(w)));
});

test("a duplicated default network key is dropped (network disabled), not silently re-added", () => {
  // sandbox keeps its default alt+m; network explicitly asks for alt+m too.
  const bindings = loadPermissionKeybindings({ network: ["alt+m"] });
  assert.deepEqual(bindings.sandbox, ["alt+m"]);
  assert.deepEqual(bindings.network, []);
  assert.ok(bindings.warnings.some((w) => /already bound to keyBindings\.sandbox/.test(w)));
});

test("loadReservedKeys: reads pi's effective built-in bindings", async () => {
  const agentDir = mkdtempSync(path.join(os.tmpdir(), "perm-keys-"));
  try {
    const keys = await loadReservedKeys(agentDir);
    assert.ok(keys, "pi's keybindings module should load in this repo");
    assert.ok(keys.has(keyIdentity("ctrl+p")), "ctrl+p (model cycle) is reserved");
    assert.ok(keys.has(keyIdentity("shift+tab")), "shift+tab (thinking cycle) is reserved");
    assert.ok(!keys.has(keyIdentity("alt+m")), "alt+m is not a pi built-in");
  } finally {
    rmSync(agentDir, { recursive: true, force: true });
  }
});

test("loadReservedKeys: returns undefined when pi's keybindings cannot be loaded", async () => {
  const keys = await loadReservedKeys(undefined, async () => {
    throw new Error("pi keybindings module unavailable");
  });
  assert.equal(keys, undefined);
  // With validation skipped (undefined), a key pi would reserve is accepted with no warning.
  const bindings = loadPermissionKeybindings({ sandbox: ["shift+tab"], network: [] }, { reservedKeys: keys });
  assert.deepEqual(bindings.sandbox, ["shift+tab"]);
  assert.equal(bindings.warnings.length, 0);
});
