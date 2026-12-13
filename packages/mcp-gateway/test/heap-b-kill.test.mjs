// SPEC-HEAP-SELF-RAISE-05 T28 (SEC-HEAP-B-01): a gateway server killed at start, a bounded control with no large history. The
// server is killed with SIGKILL, standing in for the system's memory kill, at three points: (a) after it has taken its host lease
// and before it serves; (b) during the snapshot rebuild of its first open, before the lease, at the test-only cut
// before-base-publication (the rebuilt base written, not yet published), starting from a cache the reader rejects; (c) batch 15:
// inside the lease's create, after the exclusive create and before the first byte is written, which leaves an EMPTY lease.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import { HOST_OWNED_MESSAGE_EMPTY, HOST_OWNED_NEXT_STEP_EMPTY } from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
// Batch 15 (EMPTY-LEASE-DESIGN.md section 4): T28 (a) kills at the lease's seam point "created". Its old stand-in, the first look
// at the lease's name once the file exists, now falls inside Core's openNewFileAtName, before the write: that is T28 (c).
const LEASE_KILL = fileURLToPath(new URL("./support/heap-b-lease-created-kill-preload.mjs", import.meta.url));
const LEASE_LOOK_KILL = fileURLToPath(new URL("./support/heap-b-lease-kill-preload.mjs", import.meta.url));
const STORE_CUT = fileURLToPath(new URL("./support/heap-b-store-cut-preload.mjs", import.meta.url));
const COUNTERS = fileURLToPath(new URL("./support/heap-b-store-counters-preload.mjs", import.meta.url));
const SEAMS = pathToFileURL(fileURLToPath(new URL("../../core/test/support/seams-live.mjs", import.meta.url))).href;
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const env = { ...process.env, NODE_OPTIONS: "--conditions=irontrellis-test" };
async function caseFixture(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "heap-b-kill-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  return { ...f, root, config: readGatewayConfig(f.configFile) };
}
/** One server session: initialize, tools/list, stdin ends. Resolves with its exit and output; rejects on no answer in 60 s. */
function serve(configFile, nodeArgs = [], extra = {}) {
  return new Promise((done) => {
    const child = spawn(process.execPath, [...nodeArgs, CLI, "--config", configFile], { stdio: ["pipe", "pipe", "pipe"], env: { ...env, ...extra } });
    let stdout = "", stderr = "", buffer = "", answered = 0;
    const timer = setTimeout(() => child.kill("SIGKILL"), 60_000);
    child.stderr.on("data", (c) => { stderr += c; });
    child.stdout.on("data", (c) => {
      stdout += c; buffer += c;
      for (let i = buffer.indexOf("\n"); i >= 0; i = buffer.indexOf("\n")) {
        const text = buffer.slice(0, i).trim(); buffer = buffer.slice(i + 1);
        if (!text) continue;
        answered += 1;
        if (answered === 1) child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
        else if (answered === 2) child.stdin.end();
      }
    });
    child.on("exit", (code, signal) => { clearTimeout(timer); done({ code, signal, stdout, stderr, answered }); });
    child.stdin.on("error", () => {});
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "heap-b-t28", version: "1" } } }) + "\n");
  });
}
const ops = (...args) => spawnSync(process.execPath, [OPS, ...args], { encoding: "utf8", env, timeout: 60_000 });

// MR-217(1)(a) (Coordinator ruling on U2, f21 round 4): the next start takes over a lease whose holder on this host has provably
// ended; at 2c9f14e7 it was refused HOST_ALREADY_OWNED until recover-dead-host ran. recover-dead-host is checked as before.
test("T28 (a): killed after its lease and before it serves: the history unchanged; recover-dead-host keeps a live or another host's lease and removes exactly the dead one; the next start takes a dead lease over and serves", async (t) => {
  const f = await caseFixture(t);
  const history = f.config.historyFile, lock = join(f.config.storage, "gateway-host.lock.json"), log = join(f.root, "kill.log");
  const before = sha(history);
  const killed = await serve(f.configFile, ["--import", pathToFileURL(LEASE_KILL).href], { HEAPB_KILL_LOG: log });
  killedBySignal(killed, killed.stderr);
  assert.match(readFileSync(log, "utf8"), /^LEASE-KILL created /, "killed at the lease's seam point \"created\"");
  assert.equal(killed.answered, 0, "it never served");
  assert.ok(existsSync(lock), "the dead process's lease stays behind");
  assert.equal(sha(history), before, "the history's bytes are unchanged");
  // A lease whose process is alive, and one of another host, are not removed.
  const dead = readFileSync(lock, "utf8");
  for (const [label, record, reason] of [["alive", { ...JSON.parse(dead), pid: process.pid }, /HOST_STILL_RUNNING/], ["another host", { ...JSON.parse(dead), host: hostname() + "-other" }, /HOST_RECOVERY_UNVERIFIED/]]) {
    writeFileSync(lock, JSON.stringify(record));
    const kept = readFileSync(lock);
    const r = ops("recover-dead-host", "--storage", f.config.storage);
    assert.notEqual(r.status, 0, label + ": " + r.stdout + r.stderr);
    assert.match(r.stdout + r.stderr, reason, label);
    assert.deepEqual(readFileSync(lock), kept, label + ": the lease is not removed");
  }
  writeFileSync(lock, dead);
  const recovered = ops("recover-dead-host", "--storage", f.config.storage);
  assert.equal(recovered.status, 0, recovered.stdout + recovered.stderr);
  assert.deepEqual((({ status, historyChanged, authorityChanged }) => ({ status, historyChanged, authorityChanged }))(JSON.parse(recovered.stdout)), { status: "DEAD_HOST_LEASE_REMOVED", historyChanged: false, authorityChanged: false });
  assert.equal(existsSync(lock), false, "exactly that dead lease removed");
  assert.equal(sha(history), before);
  writeFileSync(lock, dead, { mode: 0o600 });
  const started = await serve(f.configFile);
  assert.equal(started.answered, 2, "the next start takes the dead lease over and serves: " + started.stderr);
  assert.equal(existsSync(lock), false, "released at its close");
  assert.equal(sha(history), before);
});

test("T28 (b): killed in its first open's snapshot rebuild at before-base-publication: no lease; the rejected base in place byte for byte; the next start replays in full, rebuilds and serves", async (t) => {
  const f = await caseFixture(t);
  const history = f.config.historyFile, base = history + ".state", lock = join(f.config.storage, "gateway-host.lock.json"), log = join(f.root, "cut.log");
  const first = await serve(f.configFile);
  assert.equal(first.answered, 2, "a first start leaves a snapshot cache: " + first.stderr);
  assert.ok(existsSync(base), "the cache exists");
  // A cache the reader rejects for resume: one value of a state record of the base (a principal's) is changed, so the root
  // recomputed from the records no longer matches the signed one (a changed stateRoot field alone is not enough: the reader
  // recomputes the root, and resumes; a changed field name is refused earlier, by the record's shape).
  const value = JSON.parse(readFileSync(base, "utf8"));
  const at = value.records.findIndex((r) => r.kind === "principal");
  assert.ok(at >= 0, "the base holds a principal record");
  const record = JSON.stringify(value.records[at].record);
  value.records[at] = { ...value.records[at], record: JSON.parse(record.replace(/:"([a-z])/, (m, c) => ':"' + (c === "a" ? "b" : "a"))) };
  assert.notEqual(JSON.stringify(value.records[at].record), record);
  writeFileSync(base, JSON.stringify(value) + "\n", { mode: 0o600 });
  const rejected = sha(base), historyBefore = sha(history);
  const killed = await serve(f.configFile, ["--import", pathToFileURL(STORE_CUT).href], { HEAPB_SEAMS_URL: SEAMS, HEAPB_CUT: "before-base-publication", HEAPB_KILL_LOG: log });
  killedBySignal(killed, killed.stderr);
  assert.match(readFileSync(log, "utf8"), /^CUT before-base-publication /, "killed at the named cut, not at base-replaced");
  assert.equal(killed.answered, 0);
  assert.equal(existsSync(lock), false, "no lease is left: the cut is before the lease");
  assert.equal(sha(base), rejected, "the rejected base is still in place byte for byte");
  assert.equal(sha(history), historyBefore, "the history's bytes are unchanged");
  const counters = join(f.root, "next-start-counters.json");
  const next = await serve(f.configFile, ["--import", pathToFileURL(COUNTERS).href], { HEAPB_SEAMS_URL: SEAMS, HEAPB_COUNTERS_FILE: counters });
  assert.equal(next.answered, 2, "the next start serves without any snapshot repair: " + next.stderr);
  // Every start counts one full replay of its own: the gateway's shared core opens the history with FULL_REPLAY by design. Its
  // first open (gateway.json's, checkpoint resume) resumes from a good cache; after the kill it must reject the cache, replay
  // in full once in place of that resume, and rebuild. A clean start after it is the baseline.
  const seen = JSON.parse(readFileSync(counters, "utf8"));
  assert.deepEqual(seen, { fullReplays: 2, resumes: 0, snapshotRebuilds: 1 }, "the first open replayed in full once instead of resuming, then rebuilt");
  const cleanCounters = join(f.root, "clean-start-counters.json");
  const clean = await serve(f.configFile, ["--import", pathToFileURL(COUNTERS).href], { HEAPB_SEAMS_URL: SEAMS, HEAPB_COUNTERS_FILE: cleanCounters });
  assert.equal(clean.answered, 2);
  assert.deepEqual(JSON.parse(readFileSync(cleanCounters, "utf8")), { fullReplays: 1, resumes: 1, snapshotRebuilds: 0 }, "a clean start resumes from the rebuilt cache");
  assert.notEqual(sha(base), rejected, "the reader rejected the cache and rebuilt it");
  assert.notDeepEqual(JSON.parse(readFileSync(base, "utf8")).records[0], value.records[0], "the rebuilt base no longer holds the changed record");
  assert.equal(sha(history), historyBefore, "the history's bytes are unchanged after the rebuild");
  assert.equal(existsSync(lock), false, "the clean start released its lease");
  assert.ok(readdirSync(f.config.storage).every((n) => n !== "gateway-host.lock.json"));
});
// Batch 15: T28 (a)'s kill point before batch 15 (the first look at the lease's name once the file exists). With batch 15 that
// look is Core's openNewFileAtName's identity check, right after the create and before the first byte, so the dead process leaves
// an EMPTY lease. EMPTY-LEASE-DESIGN-03.md section 5 ("(c) kills before the write (an EMPTY lease) and asserts T1, T4 and T5's
// outcomes"): the next start refuses with W1, recover-dead-host without --confirm-all-stopped refuses LEASE_UNFINISHED (W1r), with
// it the lease is removed (UNFINISHED_LEASE_REMOVED), and the next start serves. Expectation change, named in its commit: at
// 2114a78a this case pinned rc.3's refusal (the UNVERIFIABLE words, then INVALID_JSON from recover-dead-host, the lease kept).
test("T28 (c): killed inside the lease's create, before its first byte: an EMPTY lease is left, the history unchanged; the next start refuses with W1; recover-dead-host refuses LEASE_UNFINISHED without the flag and removes it with --confirm-all-stopped; the next start serves", async (t) => {
  const f = await caseFixture(t);
  const history = f.config.historyFile, lock = join(f.config.storage, "gateway-host.lock.json"), log = join(f.root, "kill.log");
  const before = sha(history);
  const killed = await serve(f.configFile, ["--import", pathToFileURL(LEASE_LOOK_KILL).href], { HEAPB_KILL_LOG: log });
  killedBySignal(killed, killed.stderr);
  assert.match(readFileSync(log, "utf8"), /^LEASE-KILL /, "killed at the first look at the lease's name");
  assert.equal(killed.answered, 0, "it never served");
  assert.ok(existsSync(lock), "the dead process's lease stays behind");
  assert.equal(readFileSync(lock).length, 0, "the lease is EMPTY: the kill came before the first byte");
  assert.equal(sha(history), before, "the history's bytes are unchanged");
  const started = await serve(f.configFile);
  assert.equal(started.answered, 0, "the next start does not serve: " + started.stderr);
  const refusal = JSON.parse(started.stderr.trim().split("\n").pop());
  assert.deepEqual((({ code, message, nextStep }) => ({ code, message, nextStep }))(refusal), { code: "HOST_ALREADY_OWNED", message: HOST_OWNED_MESSAGE_EMPTY, nextStep: HOST_OWNED_NEXT_STEP_EMPTY }, "W1");
  assert.equal(readFileSync(lock).length, 0, "the start left the empty lease as it was");
  const unconfirmed = ops("recover-dead-host", "--storage", f.config.storage);
  assert.notEqual(unconfirmed.status, 0, unconfirmed.stdout + unconfirmed.stderr);
  const line = JSON.parse((unconfirmed.stdout + unconfirmed.stderr).trim().split("\n").pop());
  assert.deepEqual([line.reason, line.errorReason], ["HOST_RECOVERY_UNVERIFIED", "LEASE_UNFINISHED"], "without the flag: LEASE_UNFINISHED");
  assert.ok(existsSync(lock) && readFileSync(lock).length === 0, "the empty lease is kept");
  const confirmed = ops("recover-dead-host", "--storage", f.config.storage, "--confirm-all-stopped");
  assert.equal(confirmed.status, 0, confirmed.stdout + confirmed.stderr);
  assert.deepEqual(JSON.parse(confirmed.stdout), { status: "UNFINISHED_LEASE_REMOVED", historyChanged: false, authorityChanged: false });
  assert.equal(existsSync(lock), false, "removed");
  const next = await serve(f.configFile);
  assert.equal(next.answered, 2, "the next start serves: " + next.stderr);
  assert.equal(sha(history), before);
});
