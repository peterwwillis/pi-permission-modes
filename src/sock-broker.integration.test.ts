/**
 * Integration checks for the Linux Unix socket broker and its packaged musl
 * binaries. Skipped unless PI_PERMISSION_BROKER_INTEGRATION=1: it needs built
 * binaries, bubblewrap, socat, python3, and working user namespaces.
 *
 * Build first:
 *   bash native/pi-sock-broker/build.sh x86_64
 *   bash native/pi-sock-broker/build.sh aarch64
 * Then run:
 *   PI_PERMISSION_BROKER_INTEGRATION=1 node --test src/sock-broker.integration.test.ts
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { SandboxController } from "./sandbox.ts";
import type { SandboxProfile } from "./schema.ts";

const enabled = process.platform === "linux" && process.env.PI_PERMISSION_BROKER_INTEGRATION === "1";
const skip = !enabled;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function listenUnix(sockPath: string): Promise<net.Server> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer((c) => {
      c.on("data", (d) => c.write(Buffer.concat([Buffer.from("echo:"), d])));
    });
    srv.once("error", reject);
    srv.listen(sockPath, () => resolve(srv));
  });
}

function py(code: string): string {
  return `python3 -c ${JSON.stringify(code)}`;
}

async function run(ctrl: SandboxController, command: string): Promise<string> {
  const ops = ctrl.bashOps({});
  assert.ok(ops, "sandboxed bash ops are available");
  let out = "";
  await ops.exec(command, root, {
    onData: (chunk) => {
      out += String(chunk);
    },
    signal: undefined as never,
    timeout: 60,
    env: { ...process.env },
  });
  return out;
}

test("broker binaries are static and included in the npm package", { skip }, () => {
  execFileSync("bash", ["native/pi-sock-broker/verify.sh"], { cwd: root, stdio: "pipe" });
  const raw = execFileSync("npm", ["pack", "--dry-run", "--json"], {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  const [pack] = JSON.parse(raw) as Array<{ files: Array<{ path: string }> }>;
  const files = new Set(pack.files.map((f) => f.path));
  for (const f of ["bin/linux-x64/pi-sock-broker", "bin/linux-arm64/pi-sock-broker"]) {
    assert.ok(files.has(f), `npm package is missing ${f}`);
  }
});

test("sandbox broker allows listed sockets, denies others, and keeps stock mode when the list is empty", { skip }, async () => {
  // Keep the fixture outside /tmp/pi: that tree is sandbox-writable and the
  // extension intentionally drops allowlist entries under writable roots.
  const dir = mkdtempSync(path.join("/tmp", "perm-broker-int-"));
  const agentPath = path.join(dir, "agent.sock");
  const deniedPath = path.join(dir, "docker.sock");
  const agent = await listenUnix(agentPath);
  const denied = await listenUnix(deniedPath);
  const ctrl = new SandboxController();
  const stockCtrl = new SandboxController();
  const notes: string[] = [];
  try {
    const profile: SandboxProfile = {
      enabled: true,
      writable: true,
      allowWrite: [root, "/tmp/pi"],
      denyRead: [],
      allowUnixSockets: [agentPath],
      network: { allowedDomains: ["example.com"] },
    };
    await ctrl.init({
      cwd: root,
      noSandbox: false,
      hasUI: false,
      notify: (m) => notes.push(m),
      profile,
      keepWritable: [],
      platform: "linux",
    });
    assert.equal(ctrl.ready, true, notes.join("\n"));
    assert.ok(ctrl.linuxBrokerPath, `broker unavailable: ${ctrl.linuxBrokerUnavailableReason ?? "unknown"}`);

    const allowedOut = await run(
      ctrl,
      py(
        [
          "import socket",
          "s=socket.socket(socket.AF_UNIX)",
          `s.connect(${JSON.stringify(agentPath)})`,
          's.sendall(b"ping")',
          'print("REPLY:"+s.recv(16).decode())',
        ].join("\n"),
      ),
    );
    assert.match(allowedOut, /REPLY:echo:ping/);

    const deniedOut = await run(
      ctrl,
      py(
        [
          "import socket",
          "s=socket.socket(socket.AF_UNIX)",
          "try:",
          ` s.connect(${JSON.stringify(deniedPath)})`,
          ' print("CONNECTED")',
          "except OSError as e:",
          ' print("DENIED", e.errno)',
        ].join("\n"),
      ),
    );
    assert.match(deniedOut, /DENIED 13/);
    assert.doesNotMatch(deniedOut, /CONNECTED/);

    const dgramOut = await run(
      ctrl,
      py(
        [
          "import socket",
          "try:",
          " socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)",
          ' print("DGRAM-OK")',
          "except OSError as e:",
          ' print("DGRAM-ERR", e.errno)',
        ].join("\n"),
      ),
    );
    assert.match(dgramOut, /DGRAM-ERR 1/);

    const abstractOut = await run(
      ctrl,
      py(
        [
          "import socket",
          "s=socket.socket(socket.AF_UNIX)",
          "try:",
          ' s.connect(chr(0)+"broker-test")',
          ' print("ABSTRACT-CONNECTED")',
          "except OSError as e:",
          ' print("ABSTRACT-DENIED", e.errno)',
        ].join("\n"),
      ),
    );
    assert.match(abstractOut, /ABSTRACT-DENIED 13/);

    const inetOut = await run(
      ctrl,
      py(
        [
          "import socket",
          "s=socket.socket()",
          "s.settimeout(2)",
          "try:",
          ' s.connect(("1.1.1.1", 80))',
          ' print("INET-CONNECTED")',
          "except OSError as e:",
          ' print("INET-DENIED", e.errno)',
        ].join("\n"),
      ),
    );
    assert.match(inetOut, /INET-DENIED 13/);

    const proxyOut = await run(
      ctrl,
      py(
        [
          "import socket",
          "s=socket.socket()",
          "s.settimeout(2)",
          "try:",
          ' s.connect(("127.0.0.1", 3128))',
          ' print("PROXY-OK")',
          "except OSError as e:",
          ' print("PROXY-ERR", e.errno)',
        ].join("\n"),
      ),
    );
    assert.match(proxyOut, /PROXY-OK/);

    await stockCtrl.init({
      cwd: root,
      noSandbox: false,
      hasUI: false,
      notify: () => {},
      profile: { enabled: true, writable: true, allowWrite: [root, "/tmp/pi"], denyRead: [] },
      keepWritable: [],
      platform: "linux",
    });
    assert.equal(stockCtrl.ready, true, "stock sandbox initialized");
    const stockOut = await run(
      stockCtrl,
      py(
        [
          "import socket",
          "try:",
          " socket.socket(socket.AF_UNIX)",
          ' print("UNIX-OK")',
          "except OSError as e:",
          ' print("STOCK-ERR", e.errno)',
        ].join("\n"),
      ),
    );
    assert.match(stockOut, /STOCK-ERR 1/);
  } finally {
    await ctrl.reset().catch(() => {});
    await stockCtrl.reset().catch(() => {});
    await new Promise<void>((resolve) => agent.close(() => resolve()));
    await new Promise<void>((resolve) => denied.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  }
});
