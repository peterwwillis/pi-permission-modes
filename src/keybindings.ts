/**
 * Configurable extension shortcuts (`keyBindings.sandbox` / `keyBindings.network`).
 *
 * pi registers extension shortcuts by key string and gives the later
 * registration the key, so a key listed for both actions would silently
 * replace the first one. pi also keeps its own built-in shortcuts: a key they
 * use (even a non-reserved one, which pi would let an extension override
 * with a diagnostic) must not be advertised in a hint, because pi's own
 * action may still win. The loader therefore:
 *   - validates the `modifier+key` syntax and normalizes keys,
 *   - warns about keys a built-in pi shortcut uses and drops them
 *     (validation is skipped, no error, when pi's keybindings cannot be read),
 *   - warns about a key bound to both actions and drops it from `network`
 *     (the second registration).
 */

export interface PermissionKeybindings {
  sandbox: string[];
  network: string[];
  warnings: string[];
}

export interface KeybindingLoadOptions {
  /**
   * Key identities (`keyIdentity`) of every key pi's built-in shortcuts
   * currently use (defaults merged with the user's keybindings.json).
   * `undefined` skips the built-in check (pi's keybindings could not be read).
   */
  reservedKeys?: ReadonlySet<string>;
}

const DEFAULT_SANDBOX_KEYS = ["alt+m"];
const DEFAULT_NETWORK_KEYS = ["alt+n"];
const MODIFIER_ORDER = ["ctrl", "alt", "shift", "super"] as const;
const MODIFIERS = new Set<string>(MODIFIER_ORDER);
const SPECIAL_KEYS = new Map(
  [
    "escape",
    "esc",
    "enter",
    "return",
    "tab",
    "space",
    "backspace",
    "delete",
    "insert",
    "clear",
    "home",
    "end",
    "pageUp",
    "pageDown",
    "up",
    "down",
    "left",
    "right",
    ...Array.from({ length: 12 }, (_, i) => `f${i + 1}`),
  ].map((key) => [key.toLowerCase(), key]),
);
const SYMBOL_KEYS = new Set(["`", "-", "=", "[", "]", "\\", ";", "'", ",", ".", "/", "!", "@", "#", "$", "%", "^", "&", "*", "(", ")", "_", "+", "|", "~", "{", "}", ":", "<", ">", "?"]);

/** Split a key into its normalized modifiers and base key (undefined when malformed). */
function splitKey(value: string): { modifiers: string[]; base: string } | undefined {
  const input = value.trim();
  if (!input) return undefined;

  let base: string;
  let modifiers: string[];
  if (input === "+") {
    base = "+";
    modifiers = [];
  } else if (input.endsWith("++")) {
    base = "+";
    modifiers = input.slice(0, -2).split("+");
  } else {
    const parts = input.split("+");
    base = parts.pop() ?? "";
    modifiers = parts;
  }

  const normalizedModifiers = modifiers.map((modifier) => modifier.toLowerCase());
  if (
    normalizedModifiers.some((modifier) => !MODIFIERS.has(modifier)) ||
    new Set(normalizedModifiers).size !== normalizedModifiers.length
  ) {
    return undefined;
  }

  const lowerBase = base.toLowerCase();
  const normalizedBase =
    /^[a-z0-9]$/.test(lowerBase) || SYMBOL_KEYS.has(base) ? lowerBase : SPECIAL_KEYS.get(lowerBase);
  if (!normalizedBase) return undefined;
  return { modifiers: normalizedModifiers, base: normalizedBase };
}

/** Validate and normalize the documented pi `modifier+key` syntax. */
function normalizeKey(value: string): string | undefined {
  const parsed = splitKey(value);
  if (!parsed) return undefined;
  if (parsed.modifiers.length === 0) return parsed.base;
  return parsed.base === "+"
    ? `${parsed.modifiers.join("+")}++`
    : `${parsed.modifiers.join("+")}+${parsed.base}`;
}

/**
 * Canonical identity of a key for conflict comparison: modifier order is
 * irrelevant to the terminal (and to pi), so `ctrl+shift+p` and `shift+ctrl+p`
 * are the same key even though pi's maps compare the raw strings.
 */
export function keyIdentity(key: string): string {
  const parsed = splitKey(key);
  if (!parsed) return key.trim().toLowerCase();
  const ordered = MODIFIER_ORDER.filter((modifier) => parsed.modifiers.includes(modifier));
  if (ordered.length === 0) return parsed.base;
  return parsed.base === "+"
    ? `${ordered.join("+")}++`
    : `${ordered.join("+")}+${parsed.base}`;
}

/** The `KeybindingsManager` surface this module reads from pi's core module. */
export interface PiKeybindingsModule {
  KeybindingsManager: {
    create(agentDir?: string): {
      getEffectiveConfig(): Record<string, string | string[] | undefined>;
    };
  };
}

/**
 * Import pi's keybindings module. Its package `exports` map does not expose
 * `dist/core/keybindings.js`, so resolve it relative to the package entry
 * first and also try the documented deep specifier (for a pi that exports it).
 */
async function importPiKeybindingsModule(): Promise<PiKeybindingsModule> {
  const specifiers: string[] = [];
  try {
    specifiers.push(new URL("./core/keybindings.js", import.meta.resolve("@earendil-works/pi-coding-agent")).href);
  } catch {
    // import.meta.resolve unavailable or package missing: try the literal specifier below
  }
  specifiers.push("@earendil-works/pi-coding-agent/dist/core/keybindings.js");
  let lastError: unknown;
  for (const specifier of specifiers) {
    try {
      return (await import(specifier)) as PiKeybindingsModule;
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError instanceof Error ? lastError : new Error("pi keybindings module is not available");
}

/**
 * Keys pi's built-in shortcuts use right now: the stock defaults merged with
 * the user's `keybindings.json` in `agentDir`. Returns `undefined` when pi's
 * keybindings module cannot be loaded (the extension then registers the
 * configured keys without the built-in check).
 */
export async function loadReservedKeys(
  agentDir: string | undefined,
  loadModule: () => Promise<PiKeybindingsModule> = importPiKeybindingsModule,
): Promise<Set<string> | undefined> {
  try {
    const mod = await loadModule();
    const effective = mod.KeybindingsManager.create(agentDir).getEffectiveConfig() ?? {};
    const keys = new Set<string>();
    for (const value of Object.values(effective)) {
      for (const key of Array.isArray(value) ? value : value ? [value] : []) {
        if (typeof key !== "string" || !key) continue;
        keys.add(keyIdentity(normalizeKey(key) ?? key));
      }
    }
    return keys;
  } catch {
    return undefined;
  }
}

function parseKeys(
  value: unknown,
  fallback: string[],
  name: string,
  warnings: string[],
  reserved: ReadonlySet<string> | undefined,
): string[] {
  if (value === undefined) return fallbackKeys(fallback, name, warnings, reserved);
  if (Array.isArray(value) && value.length === 0) return []; // explicit disable

  const candidates = typeof value === "string" ? [value] : Array.isArray(value) ? value : undefined;
  if (!candidates) {
    warnings.push(`permission-mode: keyBindings.${name} must be a string or string array; using ${fallback.join("/")}`);
    return fallbackKeys(fallback, name, warnings, reserved);
  }

  const keys: string[] = [];
  let invalid = 0;
  for (const candidate of candidates) {
    const key = typeof candidate === "string" ? normalizeKey(candidate) : undefined;
    if (!key) {
      invalid++;
      continue;
    }
    if (reserved?.has(keyIdentity(key))) {
      warnings.push(
        `permission-mode: ignoring keyBindings.${name} key "${key}": a built-in pi shortcut already uses it`,
      );
      continue;
    }
    if (!keys.some((existing) => keyIdentity(existing) === keyIdentity(key))) keys.push(key);
  }
  if (invalid > 0) warnings.push(`permission-mode: ignored ${invalid} invalid keyBindings.${name} value(s)`);
  if (keys.length > 0) return keys;

  warnings.push(`permission-mode: keyBindings.${name} has no valid keys; using ${fallback.join("/")}`);
  return fallbackKeys(fallback, name, warnings, reserved);
}

/** The defaults, minus any key a built-in pi shortcut took over (then disabled). */
function fallbackKeys(
  fallback: string[],
  name: string,
  warnings: string[],
  reserved: ReadonlySet<string> | undefined,
): string[] {
  const usable = fallback.filter((key) => {
    if (!reserved?.has(keyIdentity(key))) return true;
    warnings.push(`permission-mode: default keyBindings.${name} key "${key}" is reserved by a built-in pi shortcut; shortcut disabled`);
    return false;
  });
  return usable;
}

/** Resolve extension shortcuts from permission-mode.json's top-level `keyBindings` object. */
export function loadPermissionKeybindings(
  value: unknown,
  options: KeybindingLoadOptions = {},
): PermissionKeybindings {
  const warnings: string[] = [];
  const reserved = options.reservedKeys;
  let raw: Record<string, unknown> = {};
  if (value !== undefined) {
    if (value && typeof value === "object" && !Array.isArray(value)) raw = value as Record<string, unknown>;
    else warnings.push("permission-mode: keyBindings must be a JSON object; using default shortcuts");
  }
  const sandbox = parseKeys(raw.sandbox, DEFAULT_SANDBOX_KEYS, "sandbox", warnings, reserved);
  let network = parseKeys(raw.network, DEFAULT_NETWORK_KEYS, "network", warnings, reserved);

  // pi registers an extension's shortcut by key string: a key shared by both
  // actions would make the later registration silently replace the earlier one.
  const sandboxKeys = new Set(sandbox.map(keyIdentity));
  const duplicates = network.filter((key) => sandboxKeys.has(keyIdentity(key)));
  if (duplicates.length > 0) {
    network = network.filter((key) => !sandboxKeys.has(keyIdentity(key)));
    warnings.push(
      `permission-mode: key(s) ${duplicates.join(", ")} in keyBindings.network are already bound to keyBindings.sandbox; dropping them from network (pi would let the later registration replace the mode shortcut)`,
    );
  }
  return { sandbox, network, warnings };
}

/** Match pi's key-hint convention for actions with multiple bindings. */
export function shortcutText(keys: string[]): string {
  return keys.join("/");
}
