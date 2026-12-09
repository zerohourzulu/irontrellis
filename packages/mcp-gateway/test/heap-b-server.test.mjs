// SPEC-HEAP-SELF-RAISE-05 T23, the long-running programs: the gateway server, a program that calls the gateway's library, and a
// managed-agents reconciler never restart and are never refused. The server, at a default limit one MiB under its predicted
// start need, writes exactly one warning line (4.7's text, the lease sentence included) on stderr, then answers initialize and
// tools/list with stdout byte for byte as at the need, where there is no warning. The library and the reconciler print nothing.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as heap from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const lines = (file) => existsSync(file) ? readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
async function caseFixture(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-server-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  mkdirSync(join(root, "no-cgroups"));
  return { ...f, root };
}
const seamEnv = (root, limit, trace) => ({ ...process.env, NODE_OPTIONS: "--conditions=irontrellis-test", IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB: String(limit),
  IRONTRELLIS_TEST_MEMORY_TOTAL_MIB: "262144", IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB: "0", IRONTRELLIS_TEST_CGROUP_ROOT: join(root, "no-cgroups"), IRONTRELLIS_TEST_HEAP_TRACE: trace });
/** One server session over stdio: initialize, tools/list, then stdin ends. Its raw stdout and stderr. */
function serve(configFile, env) {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, [CLI, "--config", configFile], { stdio: ["pipe", "pipe", "pipe"], env });
    let stdout = "", stderr = "", buffer = "", answered = 0;
    const timer = setTimeout(() => { child.kill("SIGKILL"); fail(new Error("the server did not answer: " + stderr)); }, 60_000);
    child.stderr.on("data", (c) => { stderr += c; });
    child.stdout.on("data", (c) => {
      stdout += c; buffer += c;
      for (let i = buffer.indexOf("\n"); i >= 0; i = buffer.indexOf("\n")) {
        const text = buffer.slice(0, i).trim(); buffer = buffer.slice(i + 1);
        if (!text) continue;
        answered += 1;
        if (answered === 1) { child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n"); child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n"); }
        else if (answered === 2) child.stdin.end();
      }
    });
    child.on("exit", (code, signal) => { clearTimeout(timer); done({ code, signal, stdout, stderr }); });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "heap-b", version: "1" } } }) + "\n");
  });
}

test("T23: the gateway server one MiB under its predicted need warns once on stderr, then serves exactly as at the need; no restart, no refusal", async (t) => {
  const f = await caseFixture(t);
  await f.owner.close();
  const history = readGatewayConfig(f.configFile).historyFile, need = heap.gatewayStartHeapNeedMiB(statSync(history).size);
  const under = join(f.root, "trace-under.jsonl"), at = join(f.root, "trace-at.jsonl");
  const warned = await serve(f.configFile, seamEnv(f.root, need - 1, under));
  const quiet = await serve(f.configFile, seamEnv(f.root, need, at));
  const warningLines = warned.stderr.split("\n").filter((l) => l.includes("warning:"));
  assert.equal(warningLines.length, 1, "exactly one warning line: " + warned.stderr);
  const w = warningLines[0];
  assert.ok(w.startsWith("irontrellis-mcp-gateway: warning: this history is " + Math.round(statSync(history).size / 2 ** 20) + " MiB; starting the gateway needs about " + need + " MiB of JavaScript heap"), w);
  assert.ok(w.includes(" and this process allows " + (need - 1) + " MiB. The gateway never raises the limit itself; it goes on starting and may run out of memory."), w);
  assert.ok(w.includes("its host lease stays behind, and the next start takes it over once that process has ended; that changes neither the history nor any authority."), "the lease sentence");
  assert.ok(w.endsWith("NODE_OPTIONS=--max-old-space-size=" + heap.suggestedOldSpaceMiB(need) + " in its environment (in a systemd unit: Environment=NODE_OPTIONS=--max-old-space-size=" + heap.suggestedOldSpaceMiB(need) + ")."), w);
  assert.equal(quiet.stderr.includes("warning:"), false, "no warning at the need");
  assert.ok(warned.stdout.length > 0 && warned.stdout.split("\n").filter(Boolean).length === 2, "it answered initialize and tools/list");
  assert.equal(warned.stdout, quiet.stdout, "stdout byte for byte as at the need");
  for (const trace of [lines(under), lines(at)]) assert.ok(!trace.some((x) => x.kind === "restart" || x.kind === "check"), "no restart, no refusal check");
});

test("T23: a program that calls the gateway's library, and a managed-agents reconciler, print nothing and never restart or refuse, at any limit", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-lib-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  mkdirSync(join(root, "no-cgroups"));
  const library = join(root, "library.mjs"), reconciler = join(root, "reconciler.mjs");
  // The case is set up first at the seams' plenty (its setup records the first storage recovery, whose check A guards, spec
  // 3.2 operations.ts row); then the live seam object takes the limit under test and the program opens the gateway.
  const SEAMS = pathToFileURL(fileURLToPath(new URL("../../core/test/support/seams-live.mjs", import.meta.url))).href;
  writeFileSync(library, [
    "const { setup } = await import(" + JSON.stringify(pathToFileURL(fileURLToPath(new URL("./fixtures.mjs", import.meta.url))).href) + ");",
    "const { createGateway } = await import(" + JSON.stringify(pathToFileURL(fileURLToPath(new URL("../dist/gateway.js", import.meta.url))).href) + ");",
    "const f = await setup(" + JSON.stringify(join(root, "case")) + ");",
    "const { HEAP_START } = await import(" + JSON.stringify(SEAMS) + ");",
    "HEAP_START.defaultHeapLimitMiB = Number(process.env.HEAPB_LIBRARY_LIMIT);",
    "const before = (await import('node:fs')).existsSync(process.env.IRONTRELLIS_TEST_HEAP_TRACE) ? (await import('node:fs')).readFileSync(process.env.IRONTRELLIS_TEST_HEAP_TRACE, 'utf8') : '';",
    "const g = await createGateway({ ...f.config, local: f.local });",
    "await g.close(); await f.owner.close();",
    "const all = (await import('node:fs')).existsSync(process.env.IRONTRELLIS_TEST_HEAP_TRACE) ? (await import('node:fs')).readFileSync(process.env.IRONTRELLIS_TEST_HEAP_TRACE, 'utf8') : '';",
    "(await import('node:fs')).writeFileSync(process.env.IRONTRELLIS_TEST_HEAP_TRACE + '.after', all.slice(before.length));",
  ].join("\n"));
  // The reconciler as managed-agents/test/helpers.mjs builds it (its owner, agents, runtimes and grant), without the test
  // helpers' own node:test import, which prints a summary at exit.
  const url = (specifier) => import.meta.resolve(specifier);
  writeFileSync(reconciler, [
    "const { join } = await import('node:path'); const { mkdirSync } = await import('node:fs');",
    "const core = await import(" + JSON.stringify(url("@ramex-labs/irontrellis")) + ");",
    "const local_ = await import(" + JSON.stringify(url("@ramex-labs/irontrellis/local")) + ");",
    "const ma = await import(" + JSON.stringify(pathToFileURL(fileURLToPath(new URL("../../managed-agents/dist/index.js", import.meta.url))).href) + ");",
    "const dir = process.env.HEAPB_DIR; mkdirSync(dir, { recursive: true, mode: 0o700 });",
    "const key = core.generateKeyPair('ed25519', 'key:a'), recKey = core.generateKeyPair('ed25519', 'key:rec');",
    "const local = { historyFile: join(dir, 'history.jsonl'), domain: local_.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => 100, session: 'session:a', signHash: core.signHashWith(key), witness: false, nextKey: false };",
    "const owner = await local_.createLocalAttemptOwner(local);",
    "for (const id of ['a', 'rec']) await owner.createAgent({ id });",
    "await owner.createRole({ id: 'payer' }); await owner.appoint({ agent: 'a', role: 'payer', tenure: 'shift', number: 1 });",
    "await owner.admitRuntime({ agent: 'a', session: 'session:a', epoch: 1, key: 'key:a', credential: key.credential, expiresAt: 1000 });",
    "await owner.admitRuntime({ agent: 'rec', session: 'session:rec', epoch: 1, key: 'key:rec', credential: recKey.credential, expiresAt: 1000 });",
    "await owner.grant({ id: 'grant', to: 'a', actions: ['write'], resources: ['notes'], expiresAt: 500 });",
    "const r = ma.createManagedReconciler({ local: { ...local, session: 'session:rec', signHash: core.signHashWith(recKey) }, route: { tenantId: 'tenant', host: 'claude-managed-agents', workflowId: 'workflow', sessionId: 'host-session' }, journalPath: join(dir, 'cursor.json'), initializeJournal: true, assertCurrent() {} });",
    "r.close(); if (typeof owner.close === 'function') await owner.close();",
  ].join("\n"));
  for (const [label, script] of [["library", library], ["reconciler", reconciler]]) {
    for (const limit of [1, 100000]) {
      const trace = join(root, label + "-" + limit + ".jsonl");
      rmSync(join(root, "case"), { recursive: true, force: true });
      const env = seamEnv(root, label === "library" ? 100000 : limit, trace);
      delete env.NODE_TEST_CONTEXT; // the test helpers import node:test; under the runner's context it reports on stdout
      if (label === "library") env.HEAPB_LIBRARY_LIMIT = String(limit);
      env.HEAPB_DIR = join(root, "rec-" + limit);
      const r = spawnSync(process.execPath, [script], { encoding: "utf8", env, timeout: 120_000 });
      assert.equal(r.status, 0, label + ": " + r.stdout + r.stderr);
      assert.deepEqual([r.stdout, r.stderr], ["", ""], label + " at a default limit of " + limit + " MiB prints nothing");
      const after = label === "library" ? lines(trace + ".after") : lines(trace);
      assert.ok(label !== "library" || existsSync(trace + ".after"), "the library run recorded what followed the limit switch");
      assert.ok(!after.some((x) => x.kind === "restart" || x.kind === "check"), label + ": no restart, no refusal check");
    }
  }
});
