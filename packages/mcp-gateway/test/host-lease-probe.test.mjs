// MR-217(1) (Coordinator ruling on U2, f21 round 4): the gateway's host lease and the MCP SDK's version probe.
// (b) The SDK (2.3) negotiates a 2026-07-28 connection on a disposable process started like the session's, which sends only
// server/discover and is then stopped; on Windows the stop ends it outright, before its close runs. The probe must never take
// the host lease: a probe answered and then killed at once leaves no lease, and the next start serves. At 2c9f14e7 the probe
// process took the lease at start, so the kill left it behind and the next start was refused HOST_ALREADY_OWNED.
// (a) is below.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import { tracked } from "./support/tmp.mjs";
import * as operations from "../dist/operations.js";
// MR-221 L3: the module is imported as a namespace and the refusal texts are written out, so this file loads at a parent that
// lacks a newer export and fails there on behaviour. The texts are the product's fixed literals (operations.ts).
const HOST_OWNED_MESSAGE = "Another gateway or pack-at-close operation holds this storage directory.";
const HOST_OWNED_NEXT_STEP_RUNNING = "Wait for the recorded holder to finish: its process is running on this machine. Stop that gateway or command first if another one must use this storage directory.";
// Only Linux proves a process's identity (boot id + /proc/<pid>/stat start time, src/operations.ts); elsewhere a live pid in the same
// place is UNPROVEN_PRESENT by design (never taken over), with its own next step.
const HOST_OWNED_NEXT_STEP_UNPROVEN = "Wait for the recorded holder to finish. A process on this machine has its process id, and this start cannot prove it is another process (an older lease format, another account's process, or another container, boot or PID namespace), so irontrellis-mcp-ops recover-dead-host refuses it too. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.";
const HOST_OWNED_MESSAGE_LEFTOVER = "A temporary lease file from an earlier start or stop is in this storage directory, and the process recorded in it may still be running.";
const HOST_OWNED_NEXT_STEP_LEFTOVER = "Wait for that process to finish, then start again. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check.";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
// The frame the SDK's probe sends (captured from @modelcontextprotocol/client 2.3.0 with a pinned 2026-07-28 connect).
const PROBE = { jsonrpc: "2.0", id: "server-discover-probe-1", method: "server/discover", params: { _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "lease-probe", version: "1" }, "io.modelcontextprotocol/clientCapabilities": {} } } };
const INIT = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "lease-probe", version: "1" } } };
const LIST = { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} };
const frame = (value) => JSON.stringify(value) + "\n";

async function caseFixture(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-probe-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const config = readGatewayConfig(f.configFile);
  return { ...f, root, config, lock: join(config.storage, "gateway-host.lock.json") };
}
/** A gateway process: next() resolves its next stdout line (60 s at most); exit resolves {code, signal, stderr}. */
function gateway(t, configFile) {
  const child = spawn(process.execPath, [CLI, "--config", configFile], { stdio: ["pipe", "pipe", "pipe"] });
  let buffer = "", stderr = "";
  const lines = [], waiters = [];
  child.stderr.on("data", (c) => { stderr += c; });
  child.stdout.on("data", (c) => {
    buffer += c;
    for (let i = buffer.indexOf("\n"); i >= 0; i = buffer.indexOf("\n")) {
      const line = buffer.slice(0, i).trim(); buffer = buffer.slice(i + 1);
      if (line) { if (waiters.length) waiters.shift()(line); else lines.push(line); }
    }
  });
  child.stdin.on("error", () => {});
  let exited = false;
  const exit = new Promise((done) => child.on("exit", (code, signal) => { exited = true; for (const waiter of waiters.splice(0)) waiter("null"); done({ code, signal, stderr }); }));
  t.after(() => { if (!exited) child.kill("SIGKILL"); });
  const next = () => lines.length ? Promise.resolve(lines.shift()) : exited ? Promise.resolve("null") : new Promise((done, fail) => {
    const timer = setTimeout(() => fail(new Error("no answer in 60 s: " + stderr)), 60_000);
    waiters.push((line) => { clearTimeout(timer); done(line); });
  });
  return { child, next: async () => JSON.parse(await next()), exit, write: (text) => child.stdin.write(text), end: () => child.stdin.end(), stderr: () => stderr };
}
/** One ordinary session: initialize, tools/list, stdin ends; resolves the exit and the tool count. */
async function session(t, configFile, lock) {
  const g = gateway(t, configFile);
  g.write(frame(INIT));
  const init = await g.next().catch((error) => ({ error: String(error) }));
  if (init?.result === undefined) { g.end(); return { exit: await g.exit, init }; }
  const leased = existsSync(lock);
  g.write(frame(LIST));
  const list = await g.next();
  g.end();
  return { exit: await g.exit, init, leased, tools: list.result?.tools?.length };
}

test("MR-217(1)(b): a version probe answered and then killed at once took no lease; the next start serves", async (t) => {
  const f = await caseFixture(t);
  const probe = gateway(t, f.configFile);
  probe.write(frame(PROBE));
  const reply = await probe.next();
  assert.equal(reply.id, PROBE.id, JSON.stringify(reply));
  assert.ok(reply.result !== undefined && reply.error === undefined, "the probe is answered: " + JSON.stringify(reply));
  assert.equal(existsSync(f.lock), false, "the probe process holds no lease: " + probe.stderr());
  probe.child.kill("SIGKILL"); // on Windows: TerminateProcess, as the SDK's stop does there
  await probe.exit;
  assert.equal(existsSync(f.lock), false, "no lease behind the killed probe");
  const next = await session(t, f.configFile, f.lock);
  assert.equal(next.leased, true, "the session took the lease: " + JSON.stringify(next));
  assert.ok(next.tools > 0, "the next start serves: " + JSON.stringify(next));
  assert.deepEqual([next.exit.code, next.exit.signal], [0, null], next.exit.stderr);
  assert.equal(existsSync(f.lock), false, "released at its close");
});

test("MR-217(1)(b): probe frames ahead of a session are answered in order, then the session opens the case and serves", async (t) => {
  const f = await caseFixture(t);
  const g = gateway(t, f.configFile);
  g.write(frame(PROBE) + frame({ ...PROBE, id: "server-discover-probe-2" }) + frame(INIT)); // one chunk: the hand-over replays what was read
  assert.equal((await g.next()).id, "server-discover-probe-1");
  assert.equal((await g.next()).id, "server-discover-probe-2");
  const init = await g.next();
  assert.equal(init.id, 1); assert.ok(init.result !== undefined, JSON.stringify(init));
  assert.equal(existsSync(f.lock), true, "a session frame takes the lease");
  g.write(frame(LIST));
  assert.ok((await g.next()).result.tools.length > 0);
  g.end();
  const exit = await g.exit;
  assert.deepEqual([exit.code, exit.signal], [0, null], exit.stderr);
  assert.equal(existsSync(f.lock), false);
});

test("MR-217(1)(b): only probe frames, then stdin ends: exit 0, no lease; with no frame at all the start runs as before", async (t) => {
  const f = await caseFixture(t);
  const g = gateway(t, f.configFile);
  g.write(frame(PROBE));
  assert.equal((await g.next()).id, PROBE.id);
  g.end();
  const exit = await g.exit;
  assert.deepEqual([exit.code, exit.signal], [0, null], exit.stderr);
  assert.equal(existsSync(f.lock), false);
  const empty = gateway(t, f.configFile);
  empty.end();
  const done = await empty.exit;
  assert.deepEqual([done.code, done.signal], [0, null], done.stderr);
});

test("MR-217(1)(b): the answer given before the case opens is the gateway's own server/discover answer", async () => {
  const { discoveryReply, serveGateway } = await import("../dist/server.js");
  const early = await discoveryReply(Buffer.from(frame(PROBE)));
  const input = new PassThrough(), output = new PassThrough();
  const fake = { mode: "exactly-once", tools: () => [], status() { throw new Error("unused"); }, why() { throw new Error("unused"); }, run() { throw new Error("unused"); } };
  const handle = await serveGateway(fake, { input, output });
  const own = await new Promise((done) => { let text = ""; output.on("data", (c) => { text += c; const i = text.indexOf("\n"); if (i >= 0) done(text.slice(0, i + 1)); }); input.write(frame(PROBE)); });
  await handle.close();
  assert.deepEqual(JSON.parse(early), JSON.parse(own));
});

// (a) The CHECK of the ruling: a serving gateway killed hard (SIGKILL; on Windows TerminateProcess) left its lease behind and
// the next start was refused HOST_ALREADY_OWNED (at 2c9f14e7, and with (b) alone: mr217-logs). So a start takes over a lease
// whose holder on this host has provably ended, and refuses any other, naming the holder.
const readLease = (lock) => JSON.parse(readFileSync(lock, "utf8"));
function linuxIdentity(pid) {
  const boot = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim(), stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  return `linux:${boot}:${stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]}`;
}
/** MR-221 H1: this process's own place, from a lease taken and released (a version-3 record's `place`). */
function ownPlace(storage, lock) { const lease = operations.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record.place; }
const plant = (lock, record) => { rmSync(lock, { force: true }); writeFileSync(lock, JSON.stringify(record), { mode: 0o600 }); return readFileSync(lock); };

test("MR-217(1)(a): a serving gateway killed hard leaves its lease; the next start takes it over, the holder having ended", async (t) => {
  const f = await caseFixture(t);
  const g = gateway(t, f.configFile);
  g.write(frame(INIT));
  assert.ok((await g.next()).result !== undefined);
  const dead = readLease(f.lock);
  assert.deepEqual([dead.version, dead.pid, dead.host], ["irontrellis-gateway-host/2", g.child.pid, hostname()], JSON.stringify(dead));
  g.child.kill("SIGKILL");
  const exit = await g.exit;
  assert.ok(exit.signal === "SIGKILL" || (process.platform === "win32" && exit.code !== 0), JSON.stringify(exit));
  assert.equal(existsSync(f.lock), true, "the killed gateway's lease stays behind");
  const next = await session(t, f.configFile, f.lock);
  assert.ok(next.tools > 0, "the next start took the lease over and serves: " + JSON.stringify({ code: next.exit.code, stderr: next.exit.stderr }));
  assert.deepEqual([next.exit.code, next.exit.signal], [0, null], next.exit.stderr);
  assert.equal(existsSync(f.lock), false, "the new holder released it at its close");
});

test("MR-217(1)(a) contrast: a live holder is never taken over; the refusal names its pid, start time and account, and the next step", async (t) => {
  const f = await caseFixture(t);
  const holder = gateway(t, f.configFile);
  holder.write(frame(INIT));
  assert.ok((await holder.next()).result !== undefined);
  const bytes = readFileSync(f.lock), record = readLease(f.lock);
  // MR-219: a refused start ends at once, with its input still open (as before MR-217(1)(b) read the input first).
  const open = gateway(t, f.configFile);
  open.write(frame(INIT));
  const ended = await Promise.race([open.exit, new Promise((done) => setTimeout(() => done("still running after 20 s"), 20_000))]);
  assert.equal(ended?.code, 2, "the refused start exits with its input open: " + JSON.stringify(ended));
  const refused = await session(t, f.configFile, f.lock);
  assert.equal(refused.exit.code, 2, JSON.stringify(refused));
  const line = JSON.parse(refused.exit.stderr.trim().split("\n").pop());
  // MR-221 L1: a holder proven running on this machine gets its own next step (no recover-dead-host, which would refuse).
  assert.deepEqual([line.status, line.code, line.message, line.nextStep], ["REFUSED", "HOST_ALREADY_OWNED", HOST_OWNED_MESSAGE, process.platform === "darwin" ? HOST_OWNED_NEXT_STEP_UNPROVEN : HOST_OWNED_NEXT_STEP_RUNNING]);
  const holderFields = { host: hostname(), pid: holder.child.pid, started: record.started, ...(/^[A-Za-z0-9._@$-][A-Za-z0-9._@$ -]{0,63}$/.test(record.account) ? { account: record.account } : {}) };
  assert.deepEqual(line.holder, holderFields, "the holder's identity");
  assert.match(record.started, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.equal(line.holder.account, userInfo().username, "the account is the holder's");
  assert.equal(JSON.stringify(line).includes(record.nonce), false, "never the nonce");
  assert.deepEqual(readFileSync(f.lock), bytes, "the live holder's lease is untouched");
  holder.write(frame(LIST));
  assert.ok((await holder.next()).result.tools.length > 0, "the holder still serves");
  holder.end();
  const done = await holder.exit;
  assert.deepEqual([done.code, done.signal], [0, null], done.stderr);
  assert.equal(existsSync(f.lock), false, "released by its holder");
});

test("MR-217(1)(a): a reused pid (a live process that is not the holder) is taken over; the same pid with the holder's identity is not", async (t) => {
  const f = await caseFixture(t);
  // A live process of this account with a known pid: the test runner itself stands in for an unrelated process with the
  // recorded pid, so the pid alone proves nothing.
  const base = { version: "irontrellis-gateway-host/2", host: hostname(), pid: process.pid, nonce: "nonce-reused-pid-01", started: "2026-01-01T00:00:00.000Z", account: userInfo().username, place: ownPlace(f.config.storage, f.lock) };
  if (process.platform === "linux") {
    plant(f.lock, { ...base, identity: linuxIdentity(process.pid) });
    const kept = readFileSync(f.lock);
    const refused = await session(t, f.configFile, f.lock);
    assert.equal(refused.exit.code, 2, "the recorded identity is the live process's: refused " + JSON.stringify(refused));
    assert.match(refused.exit.stderr, /HOST_ALREADY_OWNED/);
    assert.deepEqual(readFileSync(f.lock), kept, "untouched");
    plant(f.lock, { ...base, identity: linuxIdentity(process.pid).replace(/:\d+$/, ":1") });
  } else if (process.platform === "win32") {
    // Windows: the holder's identity is its open lease; nothing holds this one open, so its pid is not the holder's process.
    plant(f.lock, base);
  } else {
    plant(f.lock, base);
    const refused = await session(t, f.configFile, f.lock);
    assert.equal(refused.exit.code, 2, "macOS gives no process identity without a program: a running pid is never taken over");
    return;
  }
  const next = await session(t, f.configFile, f.lock);
  assert.ok(next.tools > 0, "taken over and serves: " + JSON.stringify({ code: next.exit.code, stderr: next.exit.stderr }));
  assert.deepEqual([next.exit.code, next.exit.signal], [0, null], next.exit.stderr);
});

// MR-221 H1 flips the gone-pid case of a version-1 lease back to a refusal: a version-1 record does not say which process
// table its pid belongs to.
test("MR-217(1)(a), MR-221 H1: a version-1 lease (earlier gateways) is never taken over: a live pid, another host, a gone pid", async (t) => {
  const f = await caseFixture(t);
  const v1 = { version: "irontrellis-gateway-host/1", host: hostname(), pid: process.pid, nonce: "nonce-v1-01" };
  plant(f.lock, v1);
  let r = await session(t, f.configFile, f.lock);
  assert.equal(r.exit.code, 2, "live pid, no identity: refused"); assert.match(r.exit.stderr, /HOST_ALREADY_OWNED/);
  plant(f.lock, { ...v1, host: hostname() + "-other" });
  r = await session(t, f.configFile, f.lock);
  assert.equal(r.exit.code, 2, "another host: refused"); assert.match(r.exit.stderr, /HOST_ALREADY_OWNED/);
  const gone = spawnSync(process.execPath, ["-e", "0"]).pid;
  const bytes = plant(f.lock, { ...v1, pid: gone });
  r = await session(t, f.configFile, f.lock);
  assert.equal(r.exit.code, 2, "gone pid, no place: refused"); assert.match(r.exit.stderr, /HOST_ALREADY_OWNED/);
  assert.deepEqual(readFileSync(f.lock), bytes, "untouched");
});

// MR-219(3): a temporary lease file left by a start or a stop that did not finish gets the same proof rule as the lease: removed
// when the process of the record in it has provably ended; otherwise (or unreadable) the start refuses, naming the file.
test("MR-219(3): a leftover temporary lease file of an ended process is removed and the start serves; a live one, or an unreadable one, refuses naming the file", async (t) => {
  const f = await caseFixture(t);
  const leftover = (kind) => `gateway-host.lock.json.${kind}-${randomUUID()}`;
  const refusal = (r) => { assert.equal(r.exit.code, 2, JSON.stringify(r)); return JSON.parse(r.exit.stderr.trim().split("\n").pop()); };
  // 1. Ended: a set-aside lease and a takeover's new lease, each of a gone pid in this place: both removed.
  const gone = spawnSync(process.execPath, ["-e", "0"]).pid;
  const ended = [leftover("ended"), leftover("new")];
  const place = ownPlace(f.config.storage, f.lock); // MR-221 H1: only a version-3 record of this place proves its process ended
  writeFileSync(join(f.config.storage, ended[0]), JSON.stringify({ version: "irontrellis-gateway-host/2", host: hostname(), pid: gone, nonce: "nonce-left-01", started: "2026-01-01T00:00:00.000Z", account: userInfo().username, place }), { mode: 0o600 });
  writeFileSync(join(f.config.storage, ended[1]), JSON.stringify({ version: "irontrellis-gateway-host/2", host: hostname(), pid: gone, nonce: "nonce-left-02", started: "2026-01-01T00:00:00.000Z", account: userInfo().username, place }), { mode: 0o600 });
  let r = await session(t, f.configFile, f.lock);
  assert.ok(r.tools > 0, "the start removed them and serves: " + JSON.stringify({ code: r.exit.code, stderr: r.exit.stderr }));
  for (const name of ended) assert.equal(existsSync(join(f.config.storage, name)), false, name + " removed");
  // 2. Contrast, live: a released lease whose process runs (this test process, with its own identity on Linux).
  const live = leftover("released"), livePath = join(f.config.storage, live);
  writeFileSync(livePath, JSON.stringify({ version: "irontrellis-gateway-host/2", host: hostname(), pid: process.pid, nonce: "nonce-left-03", started: "2026-01-01T00:00:00.000Z", account: userInfo().username, ...(process.platform === "linux" ? { identity: linuxIdentity(process.pid) } : {}) }), { mode: 0o600 });
  const kept = readFileSync(livePath);
  let line = refusal(await session(t, f.configFile, f.lock));
  assert.deepEqual([line.code, line.message, line.nextStep, line.leftover], ["HOST_ALREADY_OWNED", HOST_OWNED_MESSAGE_LEFTOVER, HOST_OWNED_NEXT_STEP_LEFTOVER, live]);
  assert.equal(line.holder.pid, process.pid, "names the writer");
  assert.equal(JSON.stringify(line).includes("nonce-left-03"), false, "never the nonce");
  assert.equal(JSON.stringify(line).includes(f.config.storage), false, "never the path");
  assert.deepEqual(readFileSync(livePath), kept, "the live one is untouched");
  assert.equal(existsSync(f.lock), false, "and no lease was taken");
  rmSync(livePath);
  // 3. Unreadable (a start that ended before writing it): refused, named, no holder. Batch 15 (EMPTY-LEASE-DESIGN-03.md section 4,
  // W13; expectation change, named in its commit): its own words, "it cannot be read", never "the process recorded in it may
  // still be running" (no record could be read).
  const empty = leftover("new"), emptyPath = join(f.config.storage, empty);
  writeFileSync(emptyPath, "", { mode: 0o600 });
  line = refusal(await session(t, f.configFile, f.lock));
  assert.deepEqual([line.message, line.nextStep, line.leftover, line.holder], ["A temporary lease file from an earlier start or stop is in this storage directory, and it cannot be read.", "Nothing was removed. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check.", empty, undefined]);
  // The next step: delete the named file; then the start serves.
  rmSync(emptyPath);
  r = await session(t, f.configFile, f.lock);
  assert.ok(r.tools > 0, JSON.stringify({ code: r.exit.code, stderr: r.exit.stderr }));
});
