import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BROKER_ARGV0,
  brokerArchDir,
  bundledBrokerPath,
  findOnPath,
  kernelBrokerProblem,
  linuxBrokerEnv,
  resolveLinuxBroker,
} from "./sock-broker.ts";

test("brokerArchDir maps only x64 and arm64", () => {
  assert.equal(brokerArchDir("x64"), "linux-x64");
  assert.equal(brokerArchDir("arm64"), "linux-arm64");
  assert.equal(brokerArchDir("ia32"), undefined);
  assert.equal(brokerArchDir("riscv64"), undefined);
});

test("bundledBrokerPath resolves the package bin directory and checks executability", () => {
  const seen: string[] = [];
  const p = bundledBrokerPath("x64", import.meta.url, (f) => {
    seen.push(f);
    return true;
  });
  assert.ok(p && p.endsWith(`bin${path.sep}linux-x64${path.sep}pi-sock-broker`));
  assert.equal(seen.length, 1);
  assert.equal(bundledBrokerPath("ia32", import.meta.url, () => true), undefined);
  assert.equal(bundledBrokerPath("x64", import.meta.url, () => false), undefined);
  assert.ok(existsSync(path.join(path.dirname(new URL(import.meta.url).pathname), "..", "bin", "linux-x64", "pi-sock-broker")));
});

test("kernelBrokerProblem enforces kernel 5.9 and yama ptrace_scope <= 1", () => {
  assert.equal(kernelBrokerProblem("6.8.0-45-generic", "1"), undefined);
  assert.equal(kernelBrokerProblem("5.9.0", "0"), undefined);
  assert.equal(kernelBrokerProblem("5.9.0", null), undefined);
  assert.match(kernelBrokerProblem("5.8.18", "1") ?? "", /5\.9/);
  assert.match(kernelBrokerProblem("5.4.0", "1") ?? "", /5\.9/);
  assert.match(kernelBrokerProblem("6.8.0", "2") ?? "", /ptrace_scope/);
  assert.match(kernelBrokerProblem("not-a-release", "1") ?? "", /parse/);
});

test("findOnPath scans PATH entries and skips non-executables", () => {
  const found = findOnPath("bwrap", `/no/such${path.delimiter}/also-no${path.delimiter}/bin`, (p) => p === "/bin/bwrap");
  assert.equal(found, "/bin/bwrap");
  assert.equal(findOnPath("bwrap", "", () => true), undefined);
});

test("resolveLinuxBroker: platform, override, kernel, bwrap, bundled checks", () => {
  const ok = {
    platform: "linux" as const,
    arch: "x64",
    release: "6.8.0",
    ptraceScope: "1",
    bwrapPath: "/usr/bin/bwrap",
    moduleUrl: import.meta.url,
    isExecutable: () => true,
  };
  assert.equal(resolveLinuxBroker({ ...ok, platform: "darwin" }).ok, false);
  const relative = resolveLinuxBroker({ ...ok, override: "rel/broker" });
  assert.equal(relative.ok, false);
  assert.match(!relative.ok ? relative.reason : "", /absolute/);
  const custom = resolveLinuxBroker({ ...ok, override: "/opt/broker" });
  assert.ok(custom.ok && custom.broker.path === "/opt/broker");
  const badCustom = resolveLinuxBroker({ ...ok, override: "/opt/broker", isExecutable: () => false });
  assert.equal(badCustom.ok, false);
  const oldKernel = resolveLinuxBroker({ ...ok, release: "5.4.0" });
  assert.equal(oldKernel.ok, false);
  const noBwrap = resolveLinuxBroker({
    ...ok,
    bwrapPath: undefined,
    pathEnv: "/nope",
    isExecutable: (p) => p === "/usr/bin/bwrap" || p === "/opt/broker",
  });
  assert.equal(noBwrap.ok, false);
  const unknownArch = resolveLinuxBroker({ ...ok, arch: "ia32", override: undefined });
  assert.equal(unknownArch.ok, false);
});

test("linuxBrokerEnv: net policy, allowlist indexing, writable-root drops", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "perm-broker-"));
  try {
    const writable = path.join(dir, "writable");
    const keptDir = path.join(dir, "kept");
    mkdirSync(writable);
    mkdirSync(keptDir);
    const good = path.join(keptDir, "agent.sock");
    const bad = path.join(writable, "agent.sock");
    writeFileSync(good, "");
    writeFileSync(bad, "");
    const broker = { path: "/opt/pi-sock-broker", realBwrap: "/usr/bin/bwrap" };
    const profile = { allowUnixSockets: [good, bad], allowWrite: [writable] };
    const { env, dropped } = linuxBrokerEnv({
      profile,
      broker,
      cwd: dir,
      networkFiltered: true,
      env: { ...process.env, HOME: dir },
    });
    assert.equal(env.PI_SOCK_REAL_BWRAP, "/usr/bin/bwrap");
    assert.equal(env.PI_SOCK_NET, "filtered");
    assert.equal(env.PI_SOCK_ALLOW_0, good);
    assert.equal(env.PI_SOCK_ALLOW_1, undefined);
    assert.deepEqual(dropped, [bad]);
    const open = linuxBrokerEnv({ profile, broker, cwd: dir, networkFiltered: false, env: { ...process.env, HOME: dir } });
    assert.equal(open.env.PI_SOCK_NET, "open");
    assert.equal(BROKER_ARGV0, "pi-sock-loader");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
