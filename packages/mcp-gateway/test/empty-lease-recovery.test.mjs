// Batch 15, the empty-lease recovery: design-03's tests T1 to T22 (EMPTY-LEASE-DESIGN-03.md section 5, sha256 7252f5a2…ccd7;
// Astra round 3, 20261211T222945Z, PASS with conditions). This file REPLACES the design-02-era red tests E1 to E12 (they expected an
// automatic takeover, which design-02 and design-03 withdrew). RED until the recovery code lands.
// Platforms: L = Linux, M = macOS, W = real Windows. A cell that does not apply is a named skip (never a pass). The rows that live
// elsewhere: T14 (the guard) in batch15-guard-not-the-new-file.test.mjs and below (S4); T15, T16, T17 in batch15-link-back.test.mjs;
// T20 in packages/core/test/batch15-name-state*.test.mjs; T21 in batch15-lease-not-the-new-file.test.mjs and the guard file; T28 in
// heap-b-kill.test.mjs; T3c are the rc.3 verdict tests (packclose-01, host-lease-*, heap-b-kill T28 (a)), unchanged controls.
// Every refusal asserts the code and the reason, that the lease's bytes and exact identity are unchanged, and that the history and
// its authority files are unchanged (sha256 of the history, <history>.head, .anchors and .witness.json when present).
// Words: design-03 section 6 (W1 to W13), pinned here exactly; W3, W7 and the rollback-incomplete words are new in this change and
// read from the build's constants (Astra round 3: W3 must not advise deleting a lease whose contents were not established).
// Seams (test-only, inert in builds; HOST_LEASE in test/support/seams-live.mjs): at(point) with "recovering", "recover-aside",
// "recover-verified", "recover-removed" (POSIX) and "recover-claimed", "recover-claim-closed" (Windows); volume = { driveType,
// driveFormat, sameDev, folderProof } (Windows qualification, T9); beforeSync (runs before the folder sync after the unlink; a throw fails it, T22).
import test from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync, appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const WIN = process.platform === "win32";
const POSIX_ONLY = "POSIX only: Windows recovers through its exclusive claim (the W rows)";
const WINDOWS_ONLY = "Windows only: the exclusive claim and its volume rules";
const HOST_LEASE = seams.HOST_LEASE ?? {};
const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
const WORKER = fileURLToPath(new URL("./support/empty-lease-race-worker.mjs", import.meta.url));
const RC3_WRITE_PAUSE = fileURLToPath(new URL("./support/rc3-first-write-pause-preload.mjs", import.meta.url));
const LEASE = "gateway-host.lock.json", GUARD = "gateway-host.lock.json.guard";
const env = { ...process.env, NODE_OPTIONS: "--conditions=irontrellis-test" };
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const SHARING = new Set(["EBUSY", "EPERM", "EACCES"]);

// Design-03 section 6, exactly.
const W = {
 "W1": {
  "message": "This storage directory's lease file, gateway-host.lock.json, is empty. A gateway that is starting leaves it empty for a moment; this start cannot tell whether one is.",
  "nextStep": "Nothing was removed. Wait a few seconds and start again. If it is still refused, stop every gateway and operator command for this storage directory, run `irontrellis-mcp-ops recover-dead-host --storage <configured-storage-directory> --confirm-all-stopped`, then start again."
 },
 "W1r": "Nothing was removed. gateway-host.lock.json is empty, and a gateway that is starting leaves it empty for a moment, so it is removed only when you confirm that nothing is running. Stop every gateway and operator command for this storage directory, then run recover-dead-host again with --confirm-all-stopped.",
 "W4": "Nothing was removed. Exclusive access to gateway-host.lock.json could not be established: another program may have it open, or access was refused. Close any program that may use this storage directory (a gateway, an operator command, a backup or virus scanner), then run the command again.",
 "W5": "The empty lease file was removed, but the removal could not be confirmed on disk. Run the command again: if gateway-host.lock.json is no longer there, start the gateway.",
 "W8": {
  "message": "This storage directory's lease file, gateway-host.lock.json, holds JSON that is not a lease record this gateway can read (it may be from another version of the gateway).",
  "nextStep": "Nothing was removed. If a newer gateway uses this storage directory, use that version. Otherwise stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again."
 },
 "W9": {
  "message": "This storage directory's lease file, gateway-host.lock.json, is not empty and cannot be read as a lease.",
  "nextStep": "Nothing was removed. Stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again."
 },
 "W11": {
  "message": "This storage directory's lease file, gateway-host.lock.json, could not be examined.",
  "nextStep": "Nothing was removed. Check that this account can read the storage directory and that no other program holds the file, then try again."
 },
 "W12": {
  "message": "This storage directory's lease file, gateway-host.lock.json, changed while it was being checked.",
  "nextStep": "Nothing was removed. Something is still using this storage directory: wait for it to finish or stop it, then try again."
 },
 "W13": {
  "message": "A temporary lease file from an earlier start or stop is in this storage directory, and it cannot be read.",
  "nextStep": "Nothing was removed. If no gateway or operator command for this storage directory is running, delete the file named in leftover from the storage directory, then start again. --confirm-all-stopped does not override this leftover check."
 }
};

async function caseOf(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "empty-lease-")))), f = await setup(join(root, "case"));
  t.after(async () => { for (const key of Object.keys(HOST_LEASE)) delete HOST_LEASE[key]; try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const config = readGatewayConfig(f.configFile);
  return { root, configFile: f.configFile, storage: config.storage, history: config.historyFile, lock: join(config.storage, LEASE) };
}
/** sha256 of the history and its authority files, for "unchanged". */
const authority = (history) => Object.fromEntries(["", ".head", ".anchors", ".witness.json"].map((s) => [s || "history", existsSync(history + s) ? sha(history + s) : null]));
const identityOf = (path) => { const s = lstatSync(path, { bigint: true }); return { dev: s.dev, ino: s.ino, size: s.size }; };
/** The file at the lease's name, kept: same bytes and exact identity. */
function kept(lock) { const bytes = readFileSync(lock), id = identityOf(lock); return () => { assert.deepEqual(readFileSync(lock), bytes, "the lease's bytes are unchanged"); assert.deepEqual(identityOf(lock), id, "the lease's exact identity is unchanged"); }; }
function ownLeaseBytes(storage, lock) { const lease = ops.acquireHostLease(storage), bytes = readFileSync(lock); lease.release(); return bytes; }
const plant = (path, bytes) => { rmSync(path, { force: true }); writeFileSync(path, bytes, { mode: 0o600 }); };
/** A start in this process: OWNS (released at once), or the refusal's code and projection. */
function start(storage) {
  try { ops.acquireHostLease(storage).release(); return { outcome: "OWNS" }; }
  catch (error) { return { outcome: error?.code ?? String(error), ...(error?.hostOwned ?? {}), ...(error?.inspectionCause === undefined ? {} : { inspectionCause: error.inspectionCause }) }; }
}
/** recover-dead-host in this process: its result, or the refusal's code, reason and detail. */
function recover(storage, confirmAllStopped = false) {
  try { return ops.recoverDeadHost(storage, confirmAllStopped ? { confirmAllStopped: true } : {}); }
  catch (error) { return { refused: error?.code ?? String(error), reason: error?.reason, detail: error?.detail, ...(error?.hostOwned === undefined ? {} : { hostOwned: error.hostOwned }), ...(error?.inspectionCause === undefined ? {} : { inspectionCause: error.inspectionCause }) }; }
}
/** The ops command, as an operator runs it: its exit code and its last JSON line (stdout on success, stderr on refusal). */
function opsCli(...args) {
  const r = spawnSync(process.execPath, [OPS, ...args], { encoding: "utf8", env, timeout: 120_000 });
  const text = (r.status === 0 ? r.stdout : r.stderr).trim();
  let line; try { line = JSON.parse(r.status === 0 ? text : text.split("\n").pop()); } catch { line = { raw: r.stdout + r.stderr }; }
  return { status: r.status, line, out: r.stdout + r.stderr };
}
/** One gateway session over stdio (initialize, tools/list): its answers and its stderr. */
function serve(configFile, nodeArgs = [], extra = {}) {
  return new Promise((done) => {
    const child = spawn(process.execPath, [...nodeArgs, CLI, "--config", configFile], { stdio: ["pipe", "pipe", "pipe"], env: { ...env, ...extra } });
    let stderr = "", buffer = "", answered = 0;
    const timer = setTimeout(() => child.kill("SIGKILL"), 90_000);
    child.stderr.on("data", (c) => { stderr += c; });
    child.stdout.on("data", (c) => {
      buffer += c;
      for (let i = buffer.indexOf("\n"); i >= 0; i = buffer.indexOf("\n")) {
        const text = buffer.slice(0, i).trim(); buffer = buffer.slice(i + 1);
        if (!text) continue;
        answered += 1;
        if (answered === 1) child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
        else if (answered === 2) child.stdin.end();
      }
    });
    child.on("exit", (code, signal) => { clearTimeout(timer); done({ code, signal, stderr, answered }); });
    child.stdin.on("error", () => {});
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "empty-lease", version: "1" } } }) + "\n");
  });
}
const lastLine = (text) => { try { return JSON.parse(text.trim().split("\n").pop()); } catch { return { raw: text }; } };
/** Marker files shared with the race worker (support/empty-lease-race-worker.mjs). */
function markers(root, name) {
  const dir = join(root, "markers-" + name); mkdirSync(dir);
  const has = (m) => existsSync(join(dir, m));
  const mark = (m) => writeFileSync(join(dir, m), "");
  const wait = async (...names) => { const until = Date.now() + 60_000; while (!names.some(has)) { if (Date.now() > until) throw new Error("timed out waiting for " + names.join(" or ")); await new Promise((r) => setTimeout(r, 10)); } };
  return { dir, has, mark, wait };
}
/** A worker role in its own process (live seams); resolves its report once it ends. */
function worker(t, role, storage, dir, variant) {
  const child = spawn(process.execPath, ["--conditions=irontrellis-test", WORKER, role, storage, dir, variant], { stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); });
  let out = "", err = "";
  child.stdout.on("data", (c) => { out += c; }); child.stderr.on("data", (c) => { err += c; });
  return new Promise((done) => child.on("exit", (code) => { try { done(JSON.parse(out)); } catch { done({ failed: code, stderr: err.slice(-1500) }); } }));
}
const asides = (storage) => readdirSync(storage).filter((n) => n.startsWith(LEASE + "."));

// UNFINISHED(U-0033): Recover an empty host lease without the operator (docs/records/UNFINISHED.md).
test("T1 (L, M, W): an EMPTY lease, nothing running: the start refuses HOST_ALREADY_OWNED with W1; the file and the history are unchanged", async (t) => {
  const c = await caseOf(t);
  const before = authority(c.history);
  plant(c.lock, "");
  const same = kept(c.lock);
  assert.deepEqual(start(c.storage), { outcome: "HOST_ALREADY_OWNED", ...W.W1 }, "W1 (today: the UNVERIFIABLE words)");
  same();
  assert.deepEqual(authority(c.history), before);
});

test("T2 (L, M, W): class D bytes (cut short, garbage, zero-filled, a BOM before a record, invalid UTF-8, a duplicate key, past the parser's depth): start W9; recover-dead-host LEASE_UNREADABLE (with and without the flag); preserved", async (t) => {
  const c = await caseOf(t);
  const own = ownLeaseBytes(c.storage, c.lock), before = authority(c.history);
  const deep = "[".repeat(40) + "]".repeat(40);
  for (const [label, bytes] of [["cut short", own.subarray(0, Math.floor(own.length / 2))], ["garbage", Buffer.from("garbage\n")], ["zero-filled", Buffer.alloc(64)],
    ["BOM + record", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), own])], ["invalid UTF-8", Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])], ["duplicate key", Buffer.from('{"a":1,"a":2}')], ["past the depth limit", Buffer.from(deep)]]) {
    plant(c.lock, bytes);
    const same = kept(c.lock);
    assert.deepEqual(start(c.storage), { outcome: "HOST_ALREADY_OWNED", ...W.W9 }, label + ": start W9");
    for (const flag of [false, true]) {
      const r = recover(c.storage, flag);
      assert.deepEqual([r.refused, r.reason, r.detail], ["HOST_RECOVERY_UNVERIFIED", "LEASE_UNREADABLE", W.W9.message], label + (flag ? ", with the flag" : "") + ": LEASE_UNREADABLE");
    }
    same();
  }
  assert.deepEqual(authority(c.history), before);
});

test("T3 (L, M, W): class B, valid JSON that is not a lease record (\"{}\", another version, pid -1, an extra field): W8 at the start and at recover-dead-host (one constant), LEASE_RECORD_INVALID; preserved", async (t) => {
  const c = await caseOf(t);
  const own = JSON.parse(ownLeaseBytes(c.storage, c.lock).toString("utf8")), before = authority(c.history);
  for (const [label, record] of [["{}", {}], ["version 3", { ...own, version: "irontrellis-gateway-host/3" }], ["pid -1", { ...own, pid: -1 }], ["an extra field", { ...own, extra: 1 }]]) {
    plant(c.lock, JSON.stringify(record));
    const same = kept(c.lock);
    assert.deepEqual(start(c.storage), { outcome: "HOST_ALREADY_OWNED", ...W.W8 }, label + ": start W8");
    const r = recover(c.storage, true);
    assert.deepEqual([r.refused, r.reason, r.detail], ["HOST_RECOVERY_UNVERIFIED", "LEASE_RECORD_INVALID", W.W8.message], label + ": LEASE_RECORD_INVALID, the same words");
    const line = opsCli("recover-dead-host", "--storage", c.storage).line;
    assert.deepEqual([line.reason, line.errorReason, line.nextStep], ["HOST_RECOVERY_UNVERIFIED", "LEASE_RECORD_INVALID", W.W8.nextStep], label + ": the command's next step is W8's");
    same();
  }
  assert.deepEqual(authority(c.history), before);
});

test("T4 (L, M, W): an EMPTY lease, recover-dead-host WITHOUT the flag: LEASE_UNFINISHED with W1r; preserved", async (t) => {
  const c = await caseOf(t);
  plant(c.lock, "");
  const same = kept(c.lock), before = authority(c.history);
  const r = recover(c.storage);
  assert.deepEqual([r.refused, r.reason], ["HOST_RECOVERY_UNVERIFIED", "LEASE_UNFINISHED"], "today: INVALID_JSON");
  const line = opsCli("recover-dead-host", "--storage", c.storage).line;
  assert.deepEqual([line.reason, line.errorReason, line.nextStep], ["HOST_RECOVERY_UNVERIFIED", "LEASE_UNFINISHED", W.W1r]);
  same();
  assert.deepEqual(authority(c.history), before);
});

test("T5 (L, M, W on a local fixed NTFS volume; integration: the built ops and gateway commands): an EMPTY lease, recover-dead-host --confirm-all-stopped, nothing running: UNFINISHED_LEASE_REMOVED only after the removal is proven; no aside left; the next start serves", async (t) => {
  const c = await caseOf(t);
  plant(c.lock, "");
  const before = authority(c.history);
  const r = opsCli("recover-dead-host", "--storage", c.storage, "--confirm-all-stopped");
  assert.equal(r.status, 0, r.out);
  assert.deepEqual(r.line, { status: "UNFINISHED_LEASE_REMOVED", historyChanged: false, authorityChanged: false });
  assert.equal(existsSync(c.lock), false, "the lease is gone");
  assert.deepEqual(asides(c.storage), [], "nothing set aside or guarded is left");
  assert.deepEqual(authority(c.history), before);
  const started = await serve(c.configFile);
  assert.equal(started.answered, 2, "the next start serves: " + started.stderr);
  assert.equal(existsSync(c.lock), false, "released at its close");
});

// T6: a live b15 writer A paused between its create and its write; a recovery with the flag (a FALSE statement: A is running).
for (const [label, variant, pause, expected] of [
  ["(i) A resumes before recovery classifies", "at-look", "recovering", { A: "OWNS", AatEnd: "OWNS", R: "HOST_STILL_RUNNING" }],
  ["(ii) A resumes after the set-aside, before the check", "at-look", "recover-aside", { A: "HOST_ALREADY_OWNED", AatEnd: "NO_LEASE", R: "UNFINISHED_LEASE_REMOVED" }],
  ["(iii) A resumes after the check, before the unlink", "at-look", "recover-verified", { A: "HOST_ALREADY_OWNED", AatEnd: "NO_LEASE", R: "UNFINISHED_LEASE_REMOVED" }],
  ["(iv) A resumes after the unlink", "at-look", "recover-removed", { A: "HOST_ALREADY_OWNED", AatEnd: "NO_LEASE", R: "UNFINISHED_LEASE_REMOVED" }],
  ["(v) A already past its look writes after the set-aside: the check sees bytes, the lease is linked back, A keeps it", "after-look+created", "recover-aside", { A: "OWNS", AatEnd: "OWNS", R: "LEASE_CHANGED" }],
]) {
  test("T6 " + label + " (L, M): at most one owner; a removal is reported only when A never published", async (t) => {
    if (WIN) return t.skip(POSIX_ONLY);
    const c = await caseOf(t);
    const m = markers(c.root, "t6-" + pause + "-" + variant);
    const a = worker(t, "A", c.storage, m.dir, variant);
    await m.wait("A-paused");
    const r = worker(t, "R", c.storage, m.dir, pause);
    await m.wait("R-at", "R-done");
    m.mark("A-go");
    if (variant.includes("created")) await m.wait("A-written", "A-done"); else await m.wait("A-done");
    m.mark("R-go");
    await m.wait("R-done");
    // Read while A still runs: A releases its lease once it has reported (run 04 read it after, and found nothing).
    const atName = existsSync(c.lock) ? (() => { try { return JSON.parse(readFileSync(c.lock, "utf8")).nonce; } catch { return "(unreadable)"; } })() : "(absent)";
    m.mark("end");
    const [ra, rr] = await Promise.all([a, r]);
    assert.ok(rr.reached?.includes(pause), "recovery reached " + pause + " (today it refuses the empty lease before): " + JSON.stringify(rr));
    assert.equal(rr.status ?? rr.reason ?? rr.refused, expected.R, "recovery: " + JSON.stringify(rr));
    assert.deepEqual([ra.outcome, ra.atEnd], [expected.A, expected.AatEnd], "A: " + JSON.stringify(ra));
    if (expected.AatEnd === "OWNS") assert.equal(atName, ra.nonce, "the lease at the name is A's (same nonce), read while A held it");
  });
}

test("T7 (W): A holds its EMPTY lease open; B's start refuses W1 and never serves; recovery with the flag: EXCLUSIVE_ACCESS_NOT_ESTABLISHED (W4); preserved; A resumes and serves", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  const m = markers(c.root, "t7");
  const a = worker(t, "A", c.storage, m.dir, "at-look");
  await m.wait("A-paused");
  assert.deepEqual(start(c.storage), { outcome: "HOST_ALREADY_OWNED", ...W.W1 }, "B: W1");
  const r = opsCli("recover-dead-host", "--storage", c.storage, "--confirm-all-stopped");
  assert.deepEqual([r.status, r.line.reason, r.line.errorReason, r.line.nextStep], [2, "HOST_RECOVERY_UNVERIFIED", "EXCLUSIVE_ACCESS_NOT_ESTABLISHED", W.W4], r.out);
  assert.equal(existsSync(c.lock), true, "preserved");
  m.mark("A-go"); await m.wait("A-done"); m.mark("end");
  const ra = await a;
  assert.deepEqual([ra.outcome, ra.atEnd], ["OWNS", "OWNS"], "A resumes and serves: " + JSON.stringify(ra));
});

test("T8 (W): recovery paused while it holds its claim: a start, a second recovery, a rename onto the lease and a delete of it are each refused (the OS sharing results told apart from the gateway's and the guard's refusals); nothing changes; then the recovery completes", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  const m = markers(c.root, "t8");
  const r = worker(t, "R", c.storage, m.dir, "recover-claimed");
  await m.wait("R-at");
  // The gateway's own refusals (the start's sweep meets the recovery's live guard first) are told apart from the OS's sharing
  // results (the rename and the delete below) by their codes: HOST_ALREADY_OWNED naming the guard, against EBUSY/EPERM/EACCES.
  const startOutcome = start(c.storage);
  assert.deepEqual([startOutcome.outcome, startOutcome.leftover], ["HOST_ALREADY_OWNED", GUARD], "the gateway's start refuses at the guard: " + JSON.stringify(startOutcome));
  const second = opsCli("recover-dead-host", "--storage", c.storage, "--confirm-all-stopped");
  assert.deepEqual([second.status, second.line.reason, second.line.leftover], [2, "HOST_ALREADY_OWNED", GUARD], "the second recovery refuses at the guard: " + second.out);
  const other = join(c.storage, "b15-other"); writeFileSync(other, "x");
  for (const [label, act] of [["rename onto the lease", () => renameSync(other, c.lock)], ["delete the lease", () => unlinkSync(c.lock)]]) {
    let code; try { act(); code = "DONE"; } catch (error) { code = error?.code; }
    assert.ok(SHARING.has(code), label + ": the OS refuses (sharing): " + code);
  }
  assert.equal(readFileSync(c.lock).length, 0, "nothing changed");
  m.mark("R-go"); await m.wait("R-done"); m.mark("end");
  const rr = await r;
  assert.equal(rr.status, "UNFINISHED_LEASE_REMOVED", JSON.stringify(rr));
});

test("T9 (W): a storage directory whose volume does not qualify (forced through the seam: a Network drive, ReFS, a folder mounted from another volume, a failed per-folder check): EXCLUSION_UNPROVEN with W3; preserved", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  for (const [label, volume] of [["Network", { driveType: "Network" }], ["ReFS", { driveFormat: "ReFS" }], ["mounted folder", { sameDev: false }], ["per-folder check", { folderProof: false }]]) {
    plant(c.lock, "");
    const same = kept(c.lock);
    HOST_LEASE.volume = volume;
    const r = recover(c.storage, true);
    delete HOST_LEASE.volume;
    assert.deepEqual([r.refused, r.reason, r.detail], ["HOST_RECOVERY_UNVERIFIED", "EXCLUSION_UNPROVEN", ops.EXCLUSION_UNPROVEN_MESSAGE], label);
    assert.doesNotMatch(ops.EXCLUSION_UNPROVEN_NEXT_STEP, /delete/i, "W3 never advises deleting a lease whose contents were not established (Astra round 3)");
    same();
  }
});

test("T10 (L, M, W): an outside hand empties a live holder's complete lease; B starts: B refuses W1 and never serves; the holder's next check refuses HOST_NOT_OWNED", async (t) => {
  const c = await caseOf(t);
  const a = ops.acquireHostLease(c.storage);
  t.after(() => { try { a.release(); } catch { /* not owned */ } });
  try { writeFileSync(c.lock, ""); } catch (error) { assert.fail("precondition not met: this file system refused to empty a lease its holder has open (" + error?.code + ")"); }
  assert.deepEqual(start(c.storage), { outcome: "HOST_ALREADY_OWNED", ...W.W1 }, "B: W1 (today: the UNVERIFIABLE words)");
  assert.throws(() => a.assertOwned(), (error) => error?.code === "HOST_NOT_OWNED");
});

test("T11 (L, M: the POSIX set-aside; W: the claim boundary): a start and a recovery with the flag at once: a successor's lease is never removed or replaced (identity and nonce kept)", async (t) => {
  const c = await caseOf(t);
  plant(c.lock, "");
  const m = markers(c.root, "t11");
  if (!WIN) {
    // The successor S passed its leftover sweep before the recovery's set-aside (a start after it would refuse at the aside, a
    // leftover), and creates its lease at the vacated name after it; then the recovery's check is made to fail (a byte appended
    // to the aside), so it must link back onto S's name.
    const s = worker(t, "S", c.storage, m.dir, "swept");
    await m.wait("S-swept");
    const r = worker(t, "R", c.storage, m.dir, "recover-aside");
    await m.wait("R-at");
    m.mark("S-go"); await m.wait("S-done");
    const id = identityOf(c.lock), nonce = JSON.parse(readFileSync(c.lock, "utf8")).nonce;
    const [aside] = readdirSync(c.storage).filter((n) => n.startsWith(LEASE + ".ended-"));
    appendFileSync(join(c.storage, aside), "x");
    m.mark("R-go"); await m.wait("R-done");
    // Read while S still runs: S releases its lease once it has reported (runs 04 and 05 read it after "end", and found nothing).
    const atName = existsSync(c.lock) ? identityOf(c.lock).ino : "(absent)";
    m.mark("end");
    const [rs, rr] = await Promise.all([s, r]);
    assert.deepEqual([rs.outcome, rs.atEnd, rs.nonce], ["OWNS", "OWNS", nonce], "the successor owns through the end: " + JSON.stringify(rs));
    assert.ok(rr.reason === "LEASE_CHANGED" || (rr.refused === "HOST_ALREADY_OWNED" && rr.hostOwned?.leftover === aside), "recovery refuses: changed, or the aside kept and named: " + JSON.stringify(rr));
    assert.equal(atName, id.ino, "the successor's lease was never replaced (read after the recovery, while S held it)");
  } else {
    const r = worker(t, "R", c.storage, m.dir, "recover-claimed");
    await m.wait("R-at");
    const s = start(c.storage);
    assert.equal(s.outcome, "HOST_ALREADY_OWNED", "no successor can be created while the claim holds the name: " + JSON.stringify(s));
    m.mark("R-go"); await m.wait("R-done"); m.mark("end");
    const rr = await r;
    assert.equal(rr.status, "UNFINISHED_LEASE_REMOVED", JSON.stringify(rr));
    assert.deepEqual(start(c.storage), { outcome: "OWNS" }, "afterwards a start takes the name");
  }
});

test("T12 (L, M as T6; W as T7): an OLDER creator, the rc.3 gateway, paused at its first write to the lease (rc.3 data.ts:286-291; Windows operations.ts:491-493), then a recovery with the flag", async (t) => {
  const rc3 = process.env.IRONTRELLIS_RC3_GATEWAY_CLI;
  if (rc3 === undefined || !existsSync(rc3)) return t.skip("needs IRONTRELLIS_RC3_GATEWAY_CLI (the rc.3 build's dist/cli.js; run-b15-on-vm-03.sh builds it)");
  const c = await caseOf(t);
  const m = markers(c.root, "t12");
  const a = new Promise((done) => {
    const child = spawn(process.execPath, ["--import", pathToFileURL(RC3_WRITE_PAUSE).href, rc3, "--config", c.configFile], { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, B15_MARKERS: m.dir } });
    t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); });
    let stderr = "", stdout = "";
    child.stderr.on("data", (x) => { stderr += x; }); child.stdout.on("data", (x) => { stdout += x; });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t12", version: "1" } } }) + "\n");
    const close = setInterval(() => { if (stdout.includes('"id":1')) { clearInterval(close); child.stdin.end(); } }, 20);
    child.on("exit", (code) => { clearInterval(close); done({ code, stderr, stdout }); });
  });
  await m.wait("A-paused");
  assert.equal(readFileSync(c.lock).length, 0, "the rc.3 writer's lease is empty at its first write");
  const r = opsCli("recover-dead-host", "--storage", c.storage, "--confirm-all-stopped");
  m.mark("A-go");
  const ra = await a;
  if (!WIN) {
    assert.deepEqual(r.line, { status: "UNFINISHED_LEASE_REMOVED", historyChanged: false, authorityChanged: false }, r.out);
    assert.equal(ra.stdout.includes('"id":1'), false, "the rc.3 writer never serves: its file is no longer at the name at its final check: " + ra.stderr);
    assert.match(ra.stderr, /HOST_ALREADY_OWNED|HOST_NOT_OWNED/, "it refuses");
  } else {
    assert.deepEqual([r.line.reason, r.line.errorReason], ["HOST_RECOVERY_UNVERIFIED", "EXCLUSIVE_ACCESS_NOT_ESTABLISHED"], r.out);
    assert.equal(ra.stdout.includes('"id":1'), true, "the rc.3 writer resumes and serves: " + ra.stderr);
  }
});

test("T13 (L, M, W): byte-prefix controls across the serializer and the parser: a real record (a non-ASCII account, an escaped host) cut at every byte is class D (W9); 0 bytes is class C (W1); the full record is class A; the full record plus NUL is class D", async (t) => {
  const c = await caseOf(t);
  const own = JSON.parse(ownLeaseBytes(c.storage, c.lock).toString("utf8"));
  const bytes = Buffer.from(JSON.stringify({ ...own, host: 'b15 "quoted" \\ host', account: "Zoë 𝄞 ü" }));
  for (let cut = 0; cut <= bytes.length; cut += 1) {
    plant(c.lock, bytes.subarray(0, cut));
    const s = start(c.storage);
    if (cut === 0) assert.deepEqual(s, { outcome: "HOST_ALREADY_OWNED", ...W.W1 }, "0 bytes: class C");
    else if (cut < bytes.length) assert.deepEqual([s.outcome, s.message, s.nextStep], ["HOST_ALREADY_OWNED", W.W9.message, W.W9.nextStep], "cut at " + cut + ": class D");
    else assert.deepEqual([s.outcome, s.message, s.nextStep], ["HOST_ALREADY_OWNED", ops.HOST_OWNED_MESSAGE, ops.HOST_OWNED_NEXT_STEP_OTHER_HOST], "the full record: class A, its verdict");
  }
  plant(c.lock, Buffer.concat([bytes, Buffer.from([0])]));
  assert.deepEqual([start(c.storage).message], [W.W9.message], "the full record plus NUL: class D");
});

test("T14, S4 (L, M, W): a takeover guard replaced right after its create (before this command's own nonce check) is not adopted: the command refuses naming the guard and its holder, and never removes it", async (t) => {
  const c = await caseOf(t);
  const own = JSON.parse(ownLeaseBytes(c.storage, c.lock).toString("utf8"));
  plant(c.lock, "");
  const guard = join(c.storage, GUARD), other = join(c.storage, "b15-other-guard");
  const otherBytes = JSON.stringify({ ...own, host: "b15-other-host", nonce: "nonce-b15-s4" });
  writeFileSync(other, otherBytes, { mode: 0o600 });
  // The guard's identity look (the first look at the guard's name once it holds bytes) runs after a rename put another guard there.
  const real = fs.lstatSync;
  let fired = false;
  fs.lstatSync = function (target, ...rest) {
    if (!fired && basename(String(target)) === GUARD) { let s; try { s = real.call(fs, target); } catch { s = undefined; } if (s?.isFile() && s.size > 0) { fired = true; renameSync(other, target); } }
    return real.call(fs, target, ...rest);
  };
  syncBuiltinESMExports();
  t.after(() => { fs.lstatSync = real; syncBuiltinESMExports(); });
  const r = recover(c.storage, true);
  fs.lstatSync = real; syncBuiltinESMExports();
  assert.equal(fired, true, "setup: the guard was replaced");
  assert.deepEqual([r.refused, r.hostOwned?.leftover, r.hostOwned?.holder?.host], ["HOST_ALREADY_OWNED", GUARD, "b15-other-host"], "refused, naming the guard and its holder: " + JSON.stringify(r));
  assert.equal(readFileSync(guard, "utf8"), otherBytes, "the other command's guard is kept");
  assert.equal(readFileSync(c.lock).length, 0, "the lease is untouched");
});

test("T18 (W): the lease swapped for another empty file between the claim's close and the unlink: LEASE_CHANGED (W12); the swapped-in file, whose identity is captured in the seam before the recovery continues, is preserved", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  const original = identityOf(c.lock);
  let swappedIn;
  HOST_LEASE.at = (point) => { if (point === "recover-claim-closed") { unlinkSync(c.lock); writeFileSync(c.lock, "", { mode: 0o600 }); swappedIn = identityOf(c.lock); } };
  const r = recover(c.storage, true);
  delete HOST_LEASE.at;
  t.diagnostic("observed file ids (Astra: report them): original dev " + original.dev + " ino " + original.ino + "; swapped-in dev " + swappedIn?.dev + " ino " + swappedIn?.ino + (swappedIn !== undefined && swappedIn.ino > 2n ** 53n ? " (above 2^53)" : ""));
  assert.ok(swappedIn !== undefined, "setup: the swap ran");
  assert.deepEqual([r.refused, r.reason, r.detail], ["HOST_RECOVERY_UNVERIFIED", "LEASE_CHANGED", W.W12.message], JSON.stringify(r));
  assert.deepEqual(identityOf(c.lock), swappedIn, "the swapped-in file, as captured before the recovery went on, is still at the name");
});

test("T19 (L, M, W; integration: the built gateway): a write failure at the lease's create keeps the named file and throws the ORIGINAL error; the next start refuses from what is preserved", async (t) => {
  const c = await caseOf(t);
  // In process: the original error object itself.
  const real = fs.writeFileSync, failed = Object.assign(new Error("EIO: i/o error, write"), { code: "EIO", syscall: "write" });
  let leaseFd;
  const realOpen = fs.openSync;
  fs.openSync = function (p, ...rest) { const fd = realOpen.call(fs, p, ...rest); if (basename(String(p)) === LEASE) leaseFd = fd; return fd; };
  fs.writeFileSync = function (target, ...rest) { if (typeof target === "number" && target === leaseFd) throw failed; return real.call(fs, target, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.writeFileSync = real; fs.openSync = realOpen; syncBuiltinESMExports(); });
  let thrown; try { ops.acquireHostLease(c.storage).release(); } catch (error) { thrown = error; }
  fs.writeFileSync = real; fs.openSync = realOpen; syncBuiltinESMExports();
  assert.equal(thrown, failed, "the original error, unchanged");
  assert.equal(existsSync(c.lock), true, "the lease's name is kept (never unlinked by name after a failed write)");
  const preserved = readFileSync(c.lock);
  const next = start(c.storage);
  if (preserved.length === 0) assert.deepEqual(next, { outcome: "HOST_ALREADY_OWNED", ...W.W1 }, "the next start: W1");
  else assert.equal(next.outcome, "HOST_ALREADY_OWNED", "the next start refuses from what is preserved");
  // The built gateway command: a preload fails the write the same way; the file stays; the next start gives W1.
  rmSync(c.lock, { force: true });
  const preload = join(c.root, "fail-first-lease-write.mjs");
  writeFileSync(preload, [
    'import fs from "node:fs"; import { basename } from "node:path"; import { syncBuiltinESMExports } from "node:module";',
    "const open = fs.openSync, write = fs.writeFileSync; let leaseFd, done = false;",
    'fs.openSync = function (p, ...rest) { const fd = open.call(fs, p, ...rest); if (basename(String(p)) === "gateway-host.lock.json") leaseFd = fd; return fd; };',
    'fs.writeFileSync = function (t, ...rest) { if (!done && typeof t === "number" && t === leaseFd) { done = true; throw Object.assign(new Error("EIO: i/o error, write"), { code: "EIO", syscall: "write" }); } return write.call(fs, t, ...rest); };',
    "syncBuiltinESMExports();",
  ].join("\n"));
  const failedStart = await serve(c.configFile, ["--import", pathToFileURL(preload).href]);
  assert.equal(failedStart.answered, 0, "it does not serve");
  assert.equal(existsSync(c.lock), true, "the file is kept");
  const after = await serve(c.configFile);
  assert.equal(after.answered, 0);
  const line = lastLine(after.stderr);
  if (readFileSync(c.lock).length === 0) assert.deepEqual([line.code, line.message, line.nextStep], ["HOST_ALREADY_OWNED", W.W1.message, W.W1.nextStep], after.stderr);
  else assert.equal(line.code, "HOST_ALREADY_OWNED", after.stderr);
});

test("T19 (W): a write failure at writeHeldLease's temporary (a takeover) keeps the .new- file and throws the original error; the next start names it", async (t) => {
  if (!WIN) return t.skip("Windows only: writeHeldLease is the Windows takeover's");
  const c = await caseOf(t);
  const own = JSON.parse(ownLeaseBytes(c.storage, c.lock).toString("utf8"));
  plant(c.lock, JSON.stringify({ ...own, pid: spawnSync(process.execPath, ["-e", "0"]).pid, nonce: "nonce-t19-ended" }));
  HOST_LEASE.replaceRefused = true;
  const real = fs.writeFileSync, realOpen = fs.openSync, failed = Object.assign(new Error("EIO: i/o error, write"), { code: "EIO", syscall: "write" });
  let tempFd;
  fs.openSync = function (p, ...rest) { const fd = realOpen.call(fs, p, ...rest); if (/^gateway-host\.lock\.json\.new-/.test(basename(String(p)))) tempFd = fd; return fd; };
  fs.writeFileSync = function (target, ...rest) { if (typeof target === "number" && target === tempFd) throw failed; return real.call(fs, target, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.writeFileSync = real; fs.openSync = realOpen; syncBuiltinESMExports(); });
  let thrown; try { ops.acquireHostLease(c.storage).release(); } catch (error) { thrown = error; }
  fs.writeFileSync = real; fs.openSync = realOpen; syncBuiltinESMExports();
  assert.equal(thrown, failed, "the original error");
  const temps = readdirSync(c.storage).filter((n) => /^gateway-host\.lock\.json\.new-/.test(n));
  assert.equal(temps.length, 1, "the .new- file is kept: " + readdirSync(c.storage).join(", "));
  const next = start(c.storage);
  assert.deepEqual([next.outcome, next.leftover], ["HOST_ALREADY_OWNED", temps[0]], "the next start names it: " + JSON.stringify(next));
});

test("T22 (L, M): an I/O failure after the unlink (the folder sync fails, forced): HOST_RECOVERY_INCOMPLETE with W5, its effect possible; never 'Nothing was removed'", async (t) => {
  if (WIN) return t.skip("n/a on Windows: no folder sync there");
  const c = await caseOf(t);
  plant(c.lock, "");
  HOST_LEASE.beforeSync = () => { throw Object.assign(new Error("EIO: forced, folder sync"), { code: "EIO" }); };
  const r = recover(c.storage, true);
  delete HOST_LEASE.beforeSync;
  assert.deepEqual([r.refused, r.detail], ["HOST_RECOVERY_INCOMPLETE", W.W5], JSON.stringify(r));
  assert.equal(existsSync(c.lock), false, "the lease was removed");
  assert.doesNotMatch(String(r.detail), /Nothing was removed/);
});
