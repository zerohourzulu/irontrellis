// MR-221 (FABLE-REVIEW-U2-01 H1, M1, M2): the host lease is taken over only from a holder that provably ended in the starter's
// own process table, and never at the cost of a live holder.
// H1: a lease records the holder's platform, machine id, boot id, PID namespace and time namespace (`place`); a start takes
//     it over only when all are its own. Each foreign case is refused, and so are a version-1 record and one without a place.
// M1: three starts at once: when B's link-back of a live lease it set aside meets C's new lease, the set-aside one goes back
//     over it (the older live holder wins), and C's final ownership check refuses C.
// M2: Windows first proves that replacing an open file is refused; without that proof only an absent pid ends a holder.
// The module is imported as a namespace and expectations are literal, so the file loads, and fails on behaviour, at the parent.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const HOST_LEASE = seams.HOST_LEASE ?? {};
const WORKER = fileURLToPath(new URL("./support/lease-race-worker.mjs", import.meta.url));
async function storageOf(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-h1-")))), f = await setup(join(root, "case"));
  t.after(async () => { try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const storage = readGatewayConfig(f.configFile).storage;
  return { root, storage, lock: join(storage, "gateway-host.lock.json") };
}
/** This process's own lease record (its place), from a lease taken and released. */
function ownRecord(storage, lock) {
  const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8"));
  lease.release();
  return record;
}
const gonePid = () => spawnSync(process.execPath, ["-e", "0"]).pid;
const plant = (lock, record) => { rmSync(lock, { force: true }); writeFileSync(lock, JSON.stringify(record), { mode: 0o600 }); return readFileSync(lock); };
const outcome = (storage) => { try { ops.acquireHostLease(storage).release(); return "TAKEN_OVER"; } catch (error) { return error?.code ?? String(error); } };
// MR-224 N6: a refusal is asserted by its reason, the next step its projection names, so a case cannot pass for another reason
// (at the parent a record with a `place` was simply unreadable). The text is the product's fixed literal.
const OTHER_PLACE = "Wait for the recorded holder to finish. Its lease was written in another container, boot or namespace, or by an older gateway, or this machine has no readable machine id, so neither this start nor irontrellis-mcp-ops recover-dead-host can judge it. Once you have confirmed that the recorded holder has stopped, stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, then start again.";
/** The same machine after a restart (or a copy of it): refused as any other place, in words that say what is known. */
const OTHER_BOOT = "This machine has been started again since that lease was written (the same machine id, another boot), so the recorded holder ended with the earlier boot, unless this machine is a copy of another one or was made from the same image. This start cannot tell the two apart, nor whether another machine uses this storage directory. If this machine is a copy of another, or was made from the same image as one that uses this storage directory, stop. Otherwise run `irontrellis-mcp-ops recover-dead-host --storage <configured-storage-directory>`: it shows what the lease records and what you have to confirm.";
const refusalStep = (storage) => { try { ops.acquireHostLease(storage).release(); return "TAKEN_OVER"; } catch (error) { return error?.hostOwned?.nextStep ?? error?.code ?? String(error); } };

test("H1: a lease of an ended pid is taken over only when platform, machine, boot, PID namespace and time namespace are the starter's own", async (t) => {
  const { storage, lock } = await storageOf(t);
  const own = ownRecord(storage, lock);
  const ended = { ...own, pid: gonePid(), nonce: "nonce-h1-ended" };
  // A version-1 record, and a version-2 record without a place (written before MR-221), are refused even with an ended pid
  // (at the parent both were taken over).
  for (const [label, record] of [["version 1", { version: "irontrellis-gateway-host/1", host: hostname(), pid: ended.pid, nonce: "nonce-h1-v1" }],
    ["version 2 without a place", { version: "irontrellis-gateway-host/2", host: hostname(), pid: ended.pid, nonce: "nonce-h1-v2", started: own.started, account: own.account, ...(own.identity === undefined ? {} : { identity: own.identity }) }]]) {
    const bytes = plant(lock, record);
    assert.equal(refusalStep(storage), OTHER_PLACE, label + ": refused, for its place");
    assert.deepEqual(readFileSync(lock), bytes, label + ": the lease is untouched");
  }
  assert.equal(own.version, "irontrellis-gateway-host/2", "a version-2 lease: " + JSON.stringify(own));
  assert.deepEqual(Object.keys(own.place).sort(), ["boot", "machine", "pidNamespace", "platform", "timeNamespace"]);
  assert.equal(own.place.platform, process.platform);
  if (process.platform === "linux") for (const k of ["machine", "boot", "pidNamespace"]) assert.notEqual(own.place[k], "none", k + " is read on Linux");
  if (process.platform === "win32") assert.match(own.place.machine, /^volume:\d+$/);
  // Contrast: the starter's own place and an ended pid: taken over.
  plant(lock, ended);
  assert.equal(outcome(storage), "TAKEN_OVER", "own place, ended pid");
  const foreign = {
    "another machine": { machine: process.platform === "linux" ? "0".repeat(32) : "volume:1" },
    "another boot": { boot: "00000000-0000-4000-8000-000000000000" },
    "another PID namespace": { pidNamespace: "pid:[1]" },
    "another time namespace": { timeNamespace: "time:[1]" },
    "another boot and another machine": { boot: "00000000-0000-4000-8000-000000000000", machine: process.platform === "linux" ? "0".repeat(32) : "volume:1" },
    "another boot and another PID namespace": { boot: "00000000-0000-4000-8000-000000000000", pidNamespace: "pid:[1]" },
    "a boot that could not be read": { boot: "unreadable" },
    "another platform": { platform: process.platform === "win32" ? "linux" : "win32" },
  };
  for (const [label, change] of Object.entries(foreign)) {
    const bytes = plant(lock, { ...ended, place: { ...own.place, ...change } });
    assert.equal(refusalStep(storage), label === "another boot" && process.platform === "linux" ? OTHER_BOOT : OTHER_PLACE, label + ": refused, for its place");
    assert.deepEqual(readFileSync(lock), bytes, label + ": the lease is untouched");
  }
});

// MR-229 (N2): with the takeover guard, the interleaving of M1 cannot happen: B holds the guard from before its judgement, so
// A and C are refused at their leftover sweep, naming the guard, and B alone takes the ended lease over. (At the parent A took
// the lease over while B was stalled, and B's put-back kept A's.) The put-back itself is tested in host-lease-n2-guard.test.mjs.
test("M1, N2: three starts at once: the one holding the takeover guard takes the ended lease over; the other two refuse, naming the guard", { skip: process.platform === "win32" && "the POSIX takeover (guard, rename aside); on Windows a lease is replaced only while no process holds it open" }, async (t) => {
  const { root, storage, lock } = await storageOf(t);
  const own = ownRecord(storage, lock);
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-m1-ended" });
  const markers = join(root, "markers"); mkdirSync(markers);
  const run = (role) => {
    const child = spawn(process.execPath, ["--conditions=irontrellis-test", WORKER, role, storage, markers], { stdio: ["ignore", "pipe", "pipe"] });
    t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); });
    let out = "", err = "";
    child.stdout.on("data", (c) => { out += c; }); child.stderr.on("data", (c) => { err += c; });
    return new Promise((done) => child.on("exit", (code) => done({ code, out, err })));
  };
  const b = run("B"), a = run("A"), c = run("C");
  const [rb, rc] = await Promise.all([b, c]);
  writeFileSync(join(markers, "end"), "");
  const ra = await a;
  const parsed = [ra, rb, rc].map((r) => { try { return JSON.parse(r.out); } catch { return { raw: r.out, err: r.err.slice(-400), code: r.code }; } });
  assert.deepEqual(parsed, [{ role: "A", outcome: "HOST_ALREADY_OWNED", leftover: "gateway-host.lock.json.guard", atEnd: "NO_LEASE" }, { role: "B", outcome: "OWNS" }, { role: "C", outcome: "HOST_ALREADY_OWNED", leftover: "gateway-host.lock.json.guard" }], "B (the guard's holder) takes over; A and C refuse, naming the guard");
  assert.equal(existsSync(lock), false, "B released its lease at the end");
  assert.equal(existsSync(join(storage, "gateway-host.lock.json.guard")), false, "no guard is left");
});

test("M2 (Windows): with replacing an open file proven refused, a lease nobody holds open is taken over; without the proof, none is (MR-224 N4)", { skip: process.platform !== "win32" && "Windows only (the open-lease proof); docs/TESTING.md says when it last ran" }, async (t) => {
  const { storage, lock } = await storageOf(t);
  const own = ownRecord(storage, lock);
  const live = { ...own, pid: process.pid, nonce: "nonce-m2-live" }, gone = { ...own, pid: gonePid(), nonce: "nonce-m2-gone" };
  t.after(() => { delete HOST_LEASE.replaceRefused; });
  // Unforced: this machine proves it, so a live pid whose lease nobody holds open (a reused pid) is taken over.
  plant(lock, live);
  assert.equal(outcome(storage), "TAKEN_OVER", "the proof holds here");
  // Forced: no proof. MR-224 N4: no lease is taken over at all, a live pid's or an absent one's, and the lease is untouched.
  HOST_LEASE.replaceRefused = false;
  for (const [label, record] of [["a live pid", live], ["an absent pid", gone]]) {
    const bytes = plant(lock, record);
    assert.equal(outcome(storage), "HOST_ALREADY_OWNED", "without the proof, " + label + " is never taken over");
    assert.deepEqual(readFileSync(lock), bytes);
  }
  // Forced proven: the same live, unheld lease is taken over.
  HOST_LEASE.replaceRefused = true;
  plant(lock, live);
  assert.equal(outcome(storage), "TAKEN_OVER");
});

// MR-351 row 64 (MR-221 L1, operations.ts holderVerdict): on Windows a holder of this machine whose pid runs and is this
// account's is RUNNING without the start-identity probe: Windows gives no process start identity (processIdentity is Linux's
// /proc), so a recorded identity, matching or not, is never read there; the lease's open handle is the proof of life (M2).
// Without that line the same holder would be UNPROVEN_PRESENT (the POSIX probe finds no identity). The verdict reaches the
// operator as the refusal's next step (it is the only thing on Windows that tells RUNNING from UNPROVEN_PRESENT: both keep the
// lease). The start is refused by the forced missing replace proof (MR-224 N4), so every case is a refusal that names the
// holder's verdict. Off Windows the start runs with process.platform reporting "win32" and a Windows place forced (the file
// system stays POSIX); on Windows it runs natively with this machine's own place.
test("MR-351 row 64: on Windows a live pid of this machine is RUNNING without the start-identity probe, whatever identity is recorded; an ended pid is not", async (t) => {
  const { storage, lock } = await storageOf(t);
  const native = process.platform === "win32";
  const place = native ? ownRecord(storage, lock).place : { platform: "win32", machine: "volume:1", boot: "none", pidNamespace: "none", timeNamespace: "none" };
  const RUNNING = "Wait for the recorded holder to finish: its process is running on this machine. Stop that gateway or command first if another one must use this storage directory.";
  const SAME_HOST = "Wait for the recorded holder to finish. If it is on this host and that process is no longer running, run `irontrellis-mcp-ops recover-dead-host --storage <configured-storage-directory>`, then start the gateway again.";
  const base = { version: "irontrellis-gateway-host/2", host: hostname(), started: "2026-01-01T00:00:00.000Z", account: userInfo().username, place };
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  t.after(() => { delete HOST_LEASE.replaceRefused; delete HOST_LEASE.place; Object.defineProperty(process, "platform", descriptor); });
  HOST_LEASE.replaceRefused = false;
  if (!native) HOST_LEASE.place = place;
  const step = (record) => {
    const bytes = plant(lock, record);
    if (!native) Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
    try { return refusalStep(storage); } finally { Object.defineProperty(process, "platform", descriptor); assert.deepEqual(readFileSync(lock), bytes, record.nonce + ": the lease is untouched"); }
  };
  const foreignIdentity = "linux:00000000-0000-4000-8000-000000000000:1";
  assert.equal(step({ ...base, pid: process.pid, nonce: "nonce-r64-foreign-identity", identity: foreignIdentity }), RUNNING, "a live pid with a recorded identity that is not its own: RUNNING (never probed)");
  assert.equal(step({ ...base, pid: process.pid, nonce: "nonce-r64-no-identity" }), RUNNING, "a live pid with no identity recorded: RUNNING");
  assert.equal(step({ ...base, pid: gonePid(), nonce: "nonce-r64-ended", identity: foreignIdentity }), SAME_HOST, "contrast: an absent pid is ENDED, whatever identity is recorded");
});
