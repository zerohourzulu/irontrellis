// B3-S1-PACKCLOSE-01 (Astra-Sec 131206Z), the two parts that need no spec choice:
// (4) the CLI gateway's close runs once: stdin's end and a SIGTERM during the close (an MCP client sends one 2 s after
//     closing stdin) share one gateway close, one pack at close and one lease release;
// (5) HOST_ALREADY_OWNED's operator surface (Astra-Sec 132044Z): fixed message and nextStep chosen by provenance, bounded holder
//     host and pid shown member by member, never the nonce, a path or record text; recovery stays the explicit command.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism, hostname, tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { acquireHostLease, packCase, recoverDeadHost, LOCK_FILE, HOST_OWNED_MESSAGE, HOST_OWNED_NEXT_STEP_OTHER_HOST, HOST_OWNED_MESSAGE_RECORD_INVALID, HOST_OWNED_NEXT_STEP_RECORD_INVALID, HOST_OWNED_MESSAGE_UNREADABLE, HOST_OWNED_NEXT_STEP_UNREADABLE } from "../dist/operations.js";
import { readGatewayConfig } from "../dist/config.js"; import { indexName, pendingIndexName, segmentName } from "../dist/pack-format.js";
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_SIGTERM = process.platform === "win32" && "sends the gateway SIGTERM; Windows has no SIGTERM, so the process ends outright (docs/PLATFORMS.md section 4)";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));

/** The real CLI gateway with a minimal newline-delimited JSON-RPC client over its stdio (no MCP client kill timers). */
const PRELOAD = fileURLToPath(new URL("./support/packclose-reentry-preload.cjs", import.meta.url));
function cli(configFile, env = {}) {
  const child = spawn(process.execPath, ["--require", PRELOAD, CLI, "--config", configFile], { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, ...env } });
  let buffer = "", stderr = "", id = 0;
  const waiting = new Map();
  child.stderr.on("data", (c) => { stderr += c; });
  child.stdout.on("data", (c) => {
    buffer += c;
    for (let i = buffer.indexOf("\n"); i >= 0; i = buffer.indexOf("\n")) {
      const text = buffer.slice(0, i).trim(); buffer = buffer.slice(i + 1);
      if (!text) continue;
      const msg = JSON.parse(text);
      if (msg.id !== undefined && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); }
    }
  });
  const exited = new Promise((resolve) => child.on("exit", (code, signal) => resolve({ code, signal })));
  const request = (method, params) => new Promise((resolve) => { id += 1; waiting.set(id, resolve); child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"); });
  return { child, exited, request, stderr: () => stderr, notify: (method) => child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method }) + "\n") };
}

/** One gateway session: one dispatched call, then `beforeEnd` (if any), then stdin ends (the preload adds a SIGTERM unless
 * told not to). */
async function session(t, env, beforeEnd) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packclose-"))), f = await setup(join(root, "case"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const config = readGatewayConfig(f.configFile), g = cli(f.configFile, env);
  await g.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "packclose-01", version: "1" } });
  g.notify("notifications/initialized");
  const first = await g.request("tools/call", { name: "create_incident_ticket", arguments: { title: "Investigate incident 42" } });
  assert.equal(first.result.structuredContent.status, "RESPONSE_RETAINED", JSON.stringify(first));
  await beforeEnd?.(f, config);
  g.child.stdin.end();
  const exit = await g.exited, opens = Number(/HISTORY_OPENS_AT_CLOSE (\d+)/.exec(g.stderr())?.[1]);
  return { exit, opens, stderr: g.stderr(), storage: config.storage };
}

test("(4) a SIGTERM during the close (after stdin's end) joins the running close: as many history opens as one close, one pack, one lease release, exit 0", { skip: WIN_SKIP_SIGTERM }, async (t) => {
  const one = await session(t, { PACKCLOSE_NO_SIGTERM: "1" });
  assert.deepEqual(one.exit, { code: 0, signal: null }, one.stderr);
  assert.ok(one.opens > 0, `the baseline close opened the history: ${one.stderr}`);
  const both = await session(t, {});
  assert.deepEqual(both.exit, { code: 0, signal: null }, both.stderr);
  assert.equal(both.opens, one.opens, `one close ran, not two (baseline ${one.opens}): ${both.stderr}`);
  assert.equal(both.stderr.includes("PACK_AT_CLOSE_SKIPPED"), false, both.stderr);
  assert.equal(existsSync(join(both.storage, LOCK_FILE)), false, "the lease was released");
  assert.deepEqual(readdirSync(join(both.storage, "packed")).sort(), ["seg-00000001.index.json", "seg-00000001.jsonl"], "one committed pair");
});

test("(5) HOST_ALREADY_OWNED: fixed message and nextStep by provenance, bounded holder members, never the nonce, a path or record text (Astra-Sec 132044Z)", async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packclose-"))), f = await setup(join(root, "case"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const storage = readGatewayConfig(f.configFile).storage, lock = join(storage, LOCK_FILE), NONCE = "nonce-planted-0123456789";
  const plant = (record) => { rmSync(lock, { force: true }); writeFileSync(lock, typeof record === "string" ? record : JSON.stringify(record), { mode: 0o600 }); return readFileSync(lock); };
  const record = (over) => ({ version: "irontrellis-gateway-host/1", host: hostname(), pid: process.pid, nonce: NONCE, ...over });
  /** Start the real CLI gateway: it must refuse at once with exit 2 and one JSON line on stderr. */
  const start = () => {
    const r = spawnSync(process.execPath, [CLI, "--config", f.configFile], { input: "", encoding: "utf8", timeout: 60_000 });
    assert.equal(r.status, 2, r.stderr);
    const line = r.stderr.trim().split("\n").pop(), json = JSON.parse(line);
    for (const secret of [NONCE, storage, root, f.configFile, "a/b", "\u0000"]) assert.equal(line.includes(secret), false, `no ${JSON.stringify(secret)} in ${line}`);
    assert.deepEqual([json.status, json.reason, json.code], ["REFUSED", "GATEWAY_CONFIGURATION_UNAVAILABLE", "HOST_ALREADY_OWNED"]);
    assert.equal(json.detail, undefined, "fixed literals only, no detail text");
    return json;
  };

  // 1. Same host, live holder: wait; the record is untouched.
  let bytes = plant(record({}));
  let r = start();
  // MR-221 L1, MR-224 N1: a version-1 record does not say which process table its pid belongs to: its own next step, and
  // recover-dead-host refuses it as well (below), so the step says how to clear it once the holder is stopped.
  assert.deepEqual(r, { status: "REFUSED", reason: "GATEWAY_CONFIGURATION_UNAVAILABLE", code: "HOST_ALREADY_OWNED", message: HOST_OWNED_MESSAGE, nextStep: "Wait for the recorded holder to finish. Its lease was written in another container, boot or namespace, or by an older gateway, or this machine has no readable machine id, so neither this start nor irontrellis-mcp-ops recover-dead-host can judge it. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.", holder: { host: hostname(), pid: process.pid } });
  assert.deepEqual(readFileSync(lock), bytes, "the lease is unchanged");
  assert.throws(() => recoverDeadHost(storage), (e) => e.code === "HOST_RECOVERY_UNVERIFIED" && e.reason === "PLACE_UNPROVEN");
  assert.deepEqual(readFileSync(lock), bytes, "recovery refused a holder it cannot judge and changed nothing");

  // 2. Same host, holder gone, a version-1 record. MR-221 H1, MR-224 N1: a version-1 record does not say which process
  // table its pid belongs to, so neither the start nor recover-dead-host judges it; the step says how to clear it. A lease of
  // this place with an ended pid is removed by recover-dead-host (below) and taken over by a start
  // (host-lease-h1-m1-m2.test.mjs).
  const dead = spawnSync(process.execPath, ["-e", "0"]).pid;
  bytes = plant(record({ pid: dead }));
  r = start();
  assert.equal(r.nextStep, "Wait for the recorded holder to finish. Its lease was written in another container, boot or namespace, or by an older gateway, or this machine has no readable machine id, so neither this start nor irontrellis-mcp-ops recover-dead-host can judge it. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.");
  assert.deepEqual(r.holder, { host: hostname(), pid: dead });
  assert.throws(() => recoverDeadHost(storage), (e) => e.code === "HOST_RECOVERY_UNVERIFIED" && e.reason === "PLACE_UNPROVEN");
  assert.deepEqual(readFileSync(lock), bytes, "nothing removed");
  // This process's own lease record (its place), with the ended pid: recover-dead-host removes it.
  rmSync(lock, { force: true });
  const ownLease = acquireHostLease(storage), ownRecord = JSON.parse(readFileSync(lock, "utf8"));
  ownLease.release();
  plant({ ...ownRecord, pid: dead, nonce: NONCE });
  assert.deepEqual(recoverDeadHost(storage), { status: "DEAD_HOST_LEASE_REMOVED", historyChanged: false, authorityChanged: false });
  assert.equal(existsSync(lock), false);
  const lease = acquireHostLease(storage); lease.release();

  // 3. Another recorded host: no local-recovery promise; the record stays.
  bytes = plant(record({ host: "other-host-01" }));
  r = start();
  assert.equal(r.nextStep, HOST_OWNED_NEXT_STEP_OTHER_HOST);
  assert.deepEqual(r.holder, { host: "other-host-01", pid: process.pid });
  assert.doesNotMatch(r.nextStep, /recover-dead-host/);
  assert.throws(() => recoverDeadHost(storage), (e) => e.code === "HOST_RECOVERY_UNVERIFIED");
  assert.deepEqual(readFileSync(lock), bytes);

  // 4. Host tokens outside the public bound are omitted, never sanitized or echoed (the pid alone is shown).
  for (const host of ["a/b c", "ctl\u0000x", "h\u00e9te", "x".repeat(256)]) {
    plant(record({ host }));
    r = start();
    assert.deepEqual(r.holder, { pid: process.pid }, host);
    assert.equal(r.nextStep, HOST_OWNED_NEXT_STEP_OTHER_HOST, "not this host's name, so no local-recovery promise");
  }

  // 5. A bad pid, a wrong version, an unreadable record: fail-closed, no holder; nothing removed. Batch 15 (EMPTY-LEASE-DESIGN-03.md
  // section 4, T3; expectation change, named in its commit): valid JSON that is not a lease record is class B (W8) and bytes that
  // are not JSON are class D (W9), each with its own words, where rc.3 gave one generic "cannot be verified" (UNVERIFIABLE) refusal.
  for (const [bad, words] of [[record({ pid: -1 }), "B"], [record({ pid: 1.5 }), "B"], [record({ version: "other/1" }), "B"], ["{}", "B"], ["not json", "D"]]) {
    bytes = plant(bad);
    r = start();
    const expected = words === "B" ? { message: HOST_OWNED_MESSAGE_RECORD_INVALID, nextStep: HOST_OWNED_NEXT_STEP_RECORD_INVALID } : { message: HOST_OWNED_MESSAGE_UNREADABLE, nextStep: HOST_OWNED_NEXT_STEP_UNREADABLE };
    assert.deepEqual(r, { status: "REFUSED", reason: "GATEWAY_CONFIGURATION_UNAVAILABLE", code: "HOST_ALREADY_OWNED", ...expected }, JSON.stringify(bad));
    assert.deepEqual(readFileSync(lock), bytes);
  }
});

test("(6) ruling 1: pack at close reads the open store's state under its writer, and an append made through another handle before the close is in it (parity with a fresh replay)", async (t) => {
  const { createGateway } = await import("../dist/gateway.js");
  const { openHistoryStore } = await import("@ramex-labs/irontrellis");
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packclose-"))), f = await setup(join(root, "case"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const config = readGatewayConfig(f.configFile);
  const g = await createGateway({ ...f.config, local: f.local, storageId: config.storageId, storageSlot: config.storageSlot });
  assert.equal((await g.run("create_incident_ticket", { title: "Investigate incident 42" })).status, "RESPONSE_RETAINED");
  // Another handle appends after the gateway's last read: the writer-locked state at close must see it.
  await f.owner.createRole({ id: "packclose-parity-role" });
  const fresh = (() => { const s = openHistoryStore(f.local.historyFile, { inspect: true, witness: false }); try { const st = s.state(); return { hash: st.head.hash, position: st.head.position, admissions: st.intentAdmissions.size, roles: st.roles.has("packclose-parity-role") }; } finally { s.close(); } })();
  let seen, calls = 0;
  await g.close({ packAtClose: async (withPackState) => {
    calls += 1;
    assert.equal(typeof withPackState, "function", "an exactly-once gateway lends its own store");
    seen = await withPackState((st) => ({ hash: st.head.hash, position: st.head.position, admissions: st.intentAdmissions.size, roles: st.roles.has("packclose-parity-role") }));
  } });
  assert.equal(calls, 1, "the hook runs once, inside the close");
  assert.deepEqual(seen, fresh, "the same head, admissions and the other handle's append as a fresh replay");
  assert.equal(seen.roles, true);
});

const noticeLines = (stderr, name) => stderr.split("\n").filter((l) => l.startsWith("{")).map((l) => JSON.parse(l)).filter((o) => o.notice === name);
const packedNow = (storage) => existsSync(join(storage, "packed")) ? readdirSync(join(storage, "packed")).sort() : [];

test("(7) Astra-Sec 88E-SEC-03: a gateway.json that cannot be read at close gives exactly one PACK_AT_CLOSE_SKIPPED line (with or without the SIGTERM), one close, one lease release, nothing packed", async (t) => {
  // f21 round 3: the SIGTERM variant only where there is a SIGTERM (Windows ends the process outright).
  for (const env of [{ PACKCLOSE_NO_SIGTERM: "1" }, ...(WIN_SKIP_SIGTERM ? [] : [{}])]) {
    const s = await session(t, env, (f) => { writeFileSync(f.configFile, "{ not json", { mode: 0o600 }); });
    assert.deepEqual(s.exit, { code: 0, signal: null }, s.stderr);
    assert.equal(noticeLines(s.stderr, "PACK_AT_CLOSE_SKIPPED").length, 1, s.stderr);
    assert.equal(existsSync(join(s.storage, LOCK_FILE)), false, "the lease was released");
    assert.deepEqual(packedNow(s.storage), []);
  }
});

test("(8) PCQ-88E-04 through the CLI: gateway.json retargeted at a byte clone of the open history gives one PACK_AT_CLOSE_SKIPPED {code: PROFILE_MISMATCH}, nothing packed, the clone untouched, the lease released", async (t) => {
  let clone, cloneBytes;
  const s = await session(t, { PACKCLOSE_NO_SIGTERM: "1" }, (f, config) => {
    const a = config.historyFile, dir = f.directory, anchors = readdirSync(dir).filter((n) => n.startsWith(basename(a) + ".attempt-storage-") && n.endsWith(".json"));
    clone = join(dir, "history-clone.jsonl");
    for (const [from, to] of [[a, clone], [a + ".head", clone + ".head"], ...anchors.map((n) => [join(dir, n), clone + n.slice(basename(a).length)])]) { copyFileSync(from, to); chmodSync(to, 0o600); }
    cloneBytes = readFileSync(clone);
    const raw = JSON.parse(readFileSync(f.configFile, "utf8"));
    writeFileSync(f.configFile, JSON.stringify({ ...raw, historyFile: clone }, null, 2) + "\n", { mode: 0o600 });
  });
  assert.deepEqual(s.exit, { code: 0, signal: null }, s.stderr);
  assert.deepEqual(noticeLines(s.stderr, "PACK_AT_CLOSE_SKIPPED"), [{ notice: "PACK_AT_CLOSE_SKIPPED", code: "PROFILE_MISMATCH" }], s.stderr);
  assert.deepEqual(packedNow(s.storage), []);
  assert.deepEqual(readFileSync(clone), cloneBytes, "the clone is untouched");
  assert.equal(existsSync(join(s.storage, LOCK_FILE)), false, "the lease was released");
});

test("(9) PCQ-88E-03 / 88E-SEC-02: the deferral notice carries the budget that applied and claims no count it does not know", async (t) => {
  const s = await session(t, { PACKCLOSE_NO_SIGTERM: "1", PACKCLOSE_EXPIRE_IN_PACK: "1" });
  assert.deepEqual(s.exit, { code: 0, signal: null }, s.stderr);
  assert.deepEqual(noticeLines(s.stderr, "PACK_AT_CLOSE_DEFERRED"), [{ notice: "PACK_AT_CLOSE_DEFERRED", stage: "BEFORE_RECOVERY", budgetMs: 1200, committed: 0, itemsKnown: false }], s.stderr);
  assert.deepEqual(noticeLines(s.stderr, "PACK_AT_CLOSE_SKIPPED"), []);
  assert.deepEqual(packedNow(s.storage), [], "nothing packed: the next close or pack does it");
  assert.equal(existsSync(join(s.storage, LOCK_FILE)), false);
});

test("(10) Astra-Sec 88E-SEC-01: under full CPU load, close (stdin's end, then the client's SIGTERM) releases the lease and exits well inside the client's 4 s SIGKILL bound, with one close, one pack and one release", { skip: WIN_SKIP_SIGTERM, timeout: 60_000 }, async (t) => {
  // Load: one busy process per CPU, for the whole close.
  const spinners = Array.from({ length: availableParallelism() }, () => spawn(process.execPath, ["-e", "for(;;){}"], { stdio: "ignore" }));
  t.after(() => { for (const c of spinners) c.kill("SIGKILL"); });
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-packclose-"))), f = await setup(join(root, "case"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const config = readGatewayConfig(f.configFile), g = cli(f.configFile, {}); // the preload sends the SIGTERM as a client does
  await g.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "packclose-01", version: "1" } });
  g.notify("notifications/initialized");
  const first = await g.request("tools/call", { name: "create_incident_ticket", arguments: { title: "Investigate incident 42" } });
  assert.equal(first.result.structuredContent.status, "RESPONSE_RETAINED", JSON.stringify(first));
  const lock = join(config.storage, LOCK_FILE);
  assert.equal(existsSync(lock), true, "the lease is held before the close");
  const start = performance.now();
  let leaseReleasedMs;
  const watch = (async () => { while (existsSync(lock)) { if (performance.now() - start > 10_000) return; await new Promise((r) => setTimeout(r, 5)); } leaseReleasedMs = performance.now() - start; })();
  g.child.stdin.end();
  const exit = await g.exited, exitMs = performance.now() - start;
  await watch;
  const record = { closeStart: 0, budgetMs: 1200, deferred: noticeLines(g.stderr(), "PACK_AT_CLOSE_DEFERRED"), leaseReleasedMs: Math.round(leaseReleasedMs ?? -1), exitMs: Math.round(exitMs), load: spinners.length };
  t.diagnostic(`SEC-01 close under load: ${JSON.stringify(record)}`);
  assert.deepEqual(exit, { code: 0, signal: null }, g.stderr());
  assert.ok(leaseReleasedMs !== undefined && leaseReleasedMs < 4000, `lease released at ${record.leaseReleasedMs} ms (bound 4000): ${g.stderr()}`);
  assert.ok(exitMs < 4000, `exit at ${record.exitMs} ms (bound 4000)`);
  assert.equal(Number(/HISTORY_OPENS_AT_CLOSE (\d+)/.exec(g.stderr())?.[1]) > 0, true, "the close ran");
  assert.deepEqual(noticeLines(g.stderr(), "PACK_AT_CLOSE_SKIPPED"), [], g.stderr());
  // One pack: either the pair is committed, or (the budget ran out under load) one deferral says what was left.
  const packed = packedNow(config.storage);
  assert.ok(packed.length === 2 || record.deferred.length === 1, `one pack: ${JSON.stringify({ packed, deferred: record.deferred })}`);
});

test("(11) PCQ-200-01 whole path: when the close deadline has passed by the time pack's checks are done, the barrier index's root listing does not start; one deferral before recovery, nothing listed after the deadline", async (t) => {
  const s = await session(t, { PACKCLOSE_NO_SIGTERM: "1", PACKCLOSE_EXPIRE_IN_OPERATIONS: "1" });
  assert.deepEqual(s.exit, { code: 0, signal: null }, s.stderr);
  assert.deepEqual(noticeLines(s.stderr, "PACK_AT_CLOSE_DEFERRED"), [{ notice: "PACK_AT_CLOSE_DEFERRED", stage: "BEFORE_RECOVERY", budgetMs: 1200, committed: 0, itemsKnown: false }], s.stderr);
  assert.equal(/LISTINGS_AFTER_DEADLINE (\d+)/.exec(s.stderr)?.[1], "0", `no directory was listed after the deadline: ${s.stderr}`);
  assert.deepEqual(packedNow(s.storage), []);
  assert.equal(existsSync(join(s.storage, LOCK_FILE)), false);
});

// MR-351 row 65 (cli.ts): Windows has no SIGTERM (a stop there ends the process outright); Ctrl+Break is its console interrupt,
// which Node delivers as 'SIGBREAK', and the gateway stops on it as on a client's SIGTERM: one close, the lease released, exit 0.
// The preload raises the event in the gateway's own process when the test asks over IPC (support/sigbreak-ipc-preload.cjs says
// why a real Ctrl+Break cannot be sent from here), so what runs is the listener the gateway registered. Contrasts: with stdin
// left open the gateway keeps serving until the event; an outright end (TerminateProcess, Windows' answer to SIGTERM) leaves the
// lease behind for recover-dead-host.
const BREAK_PRELOAD = fileURLToPath(new URL("./support/sigbreak-ipc-preload.cjs", import.meta.url));
test("a close whose pack is held says so: one PACK_AT_CLOSE_HELD line with the files, the waiting calls and the step that pack itself gives; none once the record file is back", async (t) => {
  let f;
  const s = await session(t, { PACKCLOSE_NO_SIGTERM: "1" }, (made) => { f = made; });
  assert.deepEqual([s.exit, noticeLines(s.stderr, "PACK_AT_CLOSE_HELD")], [{ code: 0, signal: null }, []], s.stderr);
  const packed = join(s.storage, "packed"), files = [segmentName(1), pendingIndexName(1)], report = join(s.storage, readdirSync(s.storage).find((n) => n.endsWith(".report.json"))), bytes = readFileSync(report);
  // As after a pack that was killed before it named its index, with one record file of the call gone.
  renameSync(join(packed, indexName(1)), join(packed, pendingIndexName(1))); rmSync(report);
  const close = async () => {
    const g = cli(f.configFile, { PACKCLOSE_NO_SIGTERM: "1" });
    await g.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "packclose-01", version: "1" } });
    g.child.stdin.end();
    assert.deepEqual(await g.exited, { code: 0, signal: null }, g.stderr());
    assert.deepEqual([noticeLines(g.stderr(), "PACK_AT_CLOSE_SKIPPED"), noticeLines(g.stderr(), "PACK_AT_CLOSE_DEFERRED")], [[], []], g.stderr());
    return noticeLines(g.stderr(), "PACK_AT_CLOSE_HELD");
  };
  const { nextStep } = (await packCase(f.configFile)).held;
  assert.match(nextStep, /Put that call's record files back/);
  for (let i = 0; i < 2; i++) assert.deepEqual(await close(), [{ notice: "PACK_AT_CLOSE_HELD", files, waiting: 0, nextStep }]);
  assert.deepEqual(packedNow(s.storage), [...files].sort(), "nothing was changed");
  writeFileSync(report, bytes, { mode: 0o600 });
  assert.deepEqual(await close(), []);
  assert.deepEqual(packedNow(s.storage), [indexName(1), segmentName(1)].sort());
});

test("MR-351 row 65 (Windows): Ctrl+Break (SIGBREAK) stops the CLI gateway in order, the lease released and exit 0; an outright end leaves the lease", { skip: process.platform !== "win32" && "Windows only: the gateway listens for SIGBREAK only on win32 (cli.ts); runs in the Windows gateway suite", timeout: 120_000 }, async (t) => {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-sigbreak-"))), f = await setup(join(root, "case"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const lock = join(readGatewayConfig(f.configFile).storage, LOCK_FILE);
  const pause = (ms) => new Promise((done) => setTimeout(done, ms));
  async function serving() {
    const child = spawn(process.execPath, ["--require", BREAK_PRELOAD, CLI, "--config", f.configFile], { stdio: ["pipe", "pipe", "pipe", "ipc"] });
    t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill(); });
    let out = "", err = "";
    child.stdout.on("data", (c) => { out += c; }); child.stderr.on("data", (c) => { err += c; }); child.stdin.on("error", () => {});
    const exited = new Promise((done) => child.on("exit", (code, signal) => done({ code, signal })));
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "sigbreak", version: "1" } } }) + "\n");
    for (const until = Date.now() + 60_000; !/"id":1\b/.test(out); await pause(20)) {
      assert.ok(Date.now() < until && child.exitCode === null, "setup: the gateway answers initialize: " + err.slice(-600));
    }
    assert.equal(existsSync(lock), true, "setup: the serving gateway holds the lease");
    return { child, exited, err: () => err };
  }
  const within = (promise, ms) => Promise.race([promise, pause(ms).then(() => "STILL_RUNNING")]);
  const g = await serving();
  assert.equal(await within(g.exited, 1_500), "STILL_RUNNING", "contrast: with stdin open and no Ctrl+Break the gateway keeps serving");
  g.child.send("SIGBREAK");
  assert.deepEqual(await within(g.exited, 30_000), { code: 0, signal: null }, "Ctrl+Break stops the gateway, exit 0: " + g.err().slice(-600));
  assert.equal(existsSync(lock), false, "an orderly stop: the gateway closed and released its lease");
  // Contrast: an outright end runs no close, so the lease stays (recover-dead-host clears it).
  const h = await serving();
  h.child.kill();
  assert.notEqual(await within(h.exited, 30_000), "STILL_RUNNING", "the outright end ended the gateway");
  assert.equal(existsSync(lock), true, "contrast: an outright end leaves the lease");
});
