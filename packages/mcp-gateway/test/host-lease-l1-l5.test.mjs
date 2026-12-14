// MR-221 (FABLE-REVIEW-U2-01 L1, L2, L4, L5; L3 is the form of these files): the host lease's refusals and the early reader.
// L1: a holder that a process here still has the pid of, and that this start cannot prove is another process, gets its own
//     next step: recover-dead-host refuses it too, so the step says how to clear it once the holder has stopped.
// L2: an operator command that takes the lease (snapshot here) refuses with the same projection as the gateway's start:
//     the next step, the holder and the leftover file; and the leftover message speaks of "the process recorded in it".
// L4: the early reader's unfinished-frame timer never fires while a server/discover frame is answered: the frame is
//     answered once, and a probe-only input still takes no lease.
// L5: gateway.json is read after the lease: a change made while the gateway waits for its first frame is what it serves.
// Namespace imports and literal texts: the file loads at the parent and fails there on behaviour.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
const EARLY = pathToFileURL(fileURLToPath(new URL("./support/early-reader-preload.mjs", import.meta.url))).href;
const UNPROVEN = "Wait for the recorded holder to finish. A process on this machine has its process id, and this start cannot prove it is another process (an older lease format, another account's process, or another container, boot or PID namespace), so irontrellis-mcp-ops recover-dead-host refuses it too. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.";
const LEFTOVER_MESSAGE = "A temporary lease file from an earlier start or stop is in this storage directory, and the process recorded in it may still be running.";
const LEFTOVER_STEP = "Wait for that process to finish, then start again. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check.";
const PROBE = { jsonrpc: "2.0", id: "server-discover-probe-1", method: "server/discover", params: { _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "l1-l5", version: "1" }, "io.modelcontextprotocol/clientCapabilities": {} } } };
const INIT = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "l1-l5", version: "1" } } };
const LIST = { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} };
const frame = (v) => JSON.stringify(v) + "\n";
const lastJson = (text) => JSON.parse(text.trim().split("\n").pop());

async function caseFixture(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-l1l5-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const config = readGatewayConfig(f.configFile);
  return { ...f, root, config, lock: join(config.storage, "gateway-host.lock.json") };
}
function ownPlace(storage, lock) { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record.place; }
function child(t, args, nodeArgs = []) {
  const p = spawn(process.execPath, [...nodeArgs, ...args], { stdio: ["pipe", "pipe", "pipe"] });
  t.after(() => { if (p.exitCode === null && p.signalCode === null) p.kill("SIGKILL"); });
  let out = "", err = "";
  p.stdout.on("data", (c) => { out += c; }); p.stderr.on("data", (c) => { err += c; }); p.stdin.on("error", () => {});
  const exit = new Promise((done) => p.on("exit", (code, signal) => done({ code, signal })));
  return { p, exit, out: () => out, err: () => err };
}
const waitFor = async (fn, ms = 30_000) => { const until = Date.now() + ms; while (!fn()) { if (Date.now() > until) throw new Error("timed out"); await new Promise((r) => setTimeout(r, 20)); } };

test("L1: a live pid this start cannot prove is another process gets its own next step; recover-dead-host refuses it too", { skip: process.platform === "win32" && "on Windows a lease nobody holds open is a reused pid, proven by the open-file rule (host-lease-h1-m1-m2 M2)" }, async (t) => {
  const f = await caseFixture(t);
  // MR-224 N1: this place and a live pid with no exact identity recorded (a version-1 record is now of no place: its own step).
  const place = ownPlace(f.config.storage, f.lock);
  writeFileSync(f.lock, JSON.stringify({ version: "irontrellis-gateway-host/2", host: hostname(), pid: process.pid, nonce: "nonce-l1", started: "2026-01-01T00:00:00.000Z", account: userInfo().username, place }), { mode: 0o600 });
  const r = spawnSync(process.execPath, [CLI, "--config", f.configFile], { input: "", encoding: "utf8", timeout: 60_000 });
  assert.equal(r.status, 2, r.stderr);
  const line = lastJson(r.stderr);
  assert.deepEqual([line.code, line.nextStep], ["HOST_ALREADY_OWNED", UNPROVEN]);
  assert.throws(() => ops.recoverDeadHost(f.config.storage), (e) => e.code === "HOST_STILL_RUNNING", "as the step says");
});

test("L2: snapshot, which takes the lease, refuses a live leftover with its file, holder and next step", async (t) => {
  const f = await caseFixture(t);
  const place = ownPlace(f.config.storage, f.lock), name = `gateway-host.lock.json.ended-${randomUUID()}`;
  writeFileSync(join(f.config.storage, name), JSON.stringify({ version: "irontrellis-gateway-host/2", host: hostname(), pid: process.pid, nonce: "nonce-l2", started: "2026-01-01T00:00:00.000Z", account: userInfo().username, place }), { mode: 0o600 });
  const r = spawnSync(process.execPath, [OPS, "snapshot", "--config", f.configFile, "--directory", join(f.root, "snapshot-l2")], { encoding: "utf8", timeout: 120_000 });
  assert.equal(r.status, 2, r.stdout + r.stderr);
  const line = lastJson(r.stderr);
  assert.equal(line.reason, "HOST_ALREADY_OWNED", r.stderr);
  assert.equal(line.leftover, name, "the file is named");
  assert.equal(line.holder?.pid, process.pid, "and the process recorded in it");
  assert.equal(line.nextStep, LEFTOVER_STEP);
  assert.ok(line.detail.startsWith(LEFTOVER_MESSAGE), "the process recorded in it, not 'the process that wrote it': " + line.detail);
  assert.equal(JSON.stringify(line).includes("nonce-l2") || JSON.stringify(line).includes(f.config.storage), false, "no nonce, no path");
  assert.equal(existsSync(join(f.config.storage, name)), true, "untouched");
});

test("L4: an unfinished-frame wait that ends while a discover frame is answered does not answer it twice or take the lease", async (t) => {
  const f = await caseFixture(t);
  const g = child(t, [CLI, "--config", f.configFile], ["--conditions=irontrellis-test", "--import", EARLY]);
  const text = frame(PROBE), half = Math.floor(text.length / 2);
  // Sweep row (SWEEP-WALL-CLOCK.md, high): this used to sleep 2 s and assume the gateway had started and was reading stdin by
  // then (else both halves arrive as one chunk). Now a real signal: one whole server/discover frame first, and its answer on
  // stdout proves the early reader is up and reading. A probe-only input still takes no lease, so the test's meaning stays.
  // waitFor's bound (30 s) is a duration of the machine, not a product promise.
  const READY = { ...PROBE, id: "server-discover-ready-0" };
  g.p.stdin.write(frame(READY));
  await waitFor(() => g.out().includes("\n"));
  g.p.stdin.write(text.slice(0, half));        // the unfinished-frame wait (100 ms here) starts
  await new Promise((r) => setTimeout(r, 30));
  g.p.stdin.write(text.slice(half));           // the frame completes; its answer waits 400 ms (the preload), past the 100 ms
  await waitFor(() => g.out().split("\n").length > 2);
  // For 4 s with the input still open: had the wait handed the probe frame over, the gateway would open the case, take the
  // lease and answer the frame a second time.
  let leased = false;
  for (const until = Date.now() + 4000; Date.now() < until;) { leased ||= existsSync(f.lock); await new Promise((r) => setTimeout(r, 20)); }
  g.p.stdin.end();
  const exit = await g.exit;
  const answers = g.out().trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(leased, false, "a probe-only input never took the lease: " + g.err());
  assert.deepEqual(answers.map((a) => a.id), [READY.id, PROBE.id], "each probe answered once: " + g.out() + g.err());
  assert.deepEqual([exit.code, exit.signal], [0, null], g.err());
});

test("L5: gateway.json changed while the gateway waits for its first frame is what it serves", async (t) => {
  const f = await caseFixture(t);
  const g = child(t, [CLI, "--config", f.configFile]);
  await new Promise((r) => setTimeout(r, 1500));  // started, waiting for its first frame
  const config = JSON.parse(readFileSync(f.configFile, "utf8"));
  config.operations = config.operations.filter((o) => o.name !== "create_incident_ticket");
  writeFileSync(f.configFile, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  g.p.stdin.write(frame(INIT));
  await waitFor(() => g.out().includes("\n"));
  g.p.stdin.write(frame(LIST));
  await waitFor(() => g.out().trim().split("\n").length >= 2);
  g.p.stdin.end();
  await g.exit;
  const tools = JSON.parse(g.out().trim().split("\n")[1]).result.tools.map((x) => x.name);
  assert.equal(tools.includes("create_incident_ticket"), false, "the operation removed before the first frame is not served: " + tools.join(", "));
  assert.equal(tools.includes("read_incident"), true);
});
