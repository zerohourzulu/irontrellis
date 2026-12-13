// Batch 15, Astra's implementation review (q-astra 20261211T233115Z-astra-batch15-implementation.md, sha256 23a06820…8b7; AMEND
// on tree 404c6ba7 = 874e3640): RED first for each of her points. Every case asserts the code and the reason or words; a refusal
// keeps the file. Platform cells: POSIX-only and Windows-only cases are named skips elsewhere.
//   1  POSIX: the EMPTY decision bound to the file removed (owner and private mode rechecked on the held descriptor; a failed
//      inspection keeps its cause as LEASE_NOT_EXAMINED, never LEASE_CHANGED); Windows: the same for the claim and the final look.
//   2  Windows: the per-folder control uses an ordinary handle held by ANOTHER process (seam point "proof-held"); a failed close of
//      an exclusive open that succeeded is not a refusal.
//   3  Leftovers: neutral words never say "Nothing was changed"; a failed look (at the leftover or at the canonical name) gives
//      words that keep it for inspection, never W13's deletion advice; an aside with no established identity is not W6.
//   4  The primary failure kept when a close fails after it; UNEXAMINED always carries inspectionCause from a fixed vocabulary.
//   5  The help line says the flag additionally permits removing a verified empty lease; the rollback words name the temporary
//      and the original name; adjacent ids above 2^53 stay distinct in the identity comparison.
import test from "node:test";
import assert from "node:assert/strict";
import fs, { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync, statSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import childProcess, { spawn, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const WIN = process.platform === "win32";
const HOST_LEASE = seams.HOST_LEASE ?? {};
const OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url));
const LEASE = "gateway-host.lock.json", GUARD = "gateway-host.lock.json.guard";
const POSIX_ONLY = "POSIX only: the Windows removal claims the file instead (its own cases below)";
const WINDOWS_ONLY = "Windows only: the exclusive claim and its per-folder control";
async function caseOf(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "b15-amend-")))), f = await setup(join(root, "case"));
  t.after(async () => { for (const key of Object.keys(HOST_LEASE)) delete HOST_LEASE[key]; try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const storage = readGatewayConfig(f.configFile).storage;
  return { root, storage, lock: join(storage, LEASE), guard: join(storage, GUARD) };
}
const plant = (path, bytes) => { rmSync(path, { force: true }); writeFileSync(path, bytes, { mode: 0o600 }); };
const ownRecord = (storage, lock) => { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; };
const gonePid = () => spawnSync(process.execPath, ["-e", "0"]).pid;
const identityOf = (path) => { const s = fs.lstatSync(path, { bigint: true }); return { dev: s.dev, ino: s.ino }; };
function recover(storage, confirmAllStopped = true) {
  try { return ops.recoverDeadHost(storage, confirmAllStopped ? { confirmAllStopped: true } : {}); }
  catch (error) { return { refused: error?.code ?? String(error), reason: error?.reason, detail: error?.detail, inspectionCause: error?.inspectionCause, hostOwned: error?.hostOwned }; }
}
function start(storage) {
  try { ops.acquireHostLease(storage).release(); return { outcome: "OWNS" }; }
  catch (error) { return { outcome: error?.code ?? String(error), hostOwned: error?.hostOwned, inspectionCause: error?.inspectionCause, error }; }
}
/** Replaces fs[method] until restore() or the test's end; `wrap(real)` returns the replacement (Core and the gateway see it). */
function hook(t, method, wrap) {
  const real = fs[method];
  fs[method] = wrap(real);
  syncBuiltinESMExports();
  const restore = () => { if (fs[method] !== real) { fs[method] = real; syncBuiltinESMExports(); } };
  t.after(restore);
  return restore;
}
const failure = (code) => Object.assign(new Error(code + ": forced by the test"), { code });
/** Neutral words: they keep what is there for inspection, and give no deletion advice. */
const neutral = (words) => typeof words?.nextStep === "string" && /inspection/.test(words.nextStep) && !/delete|remove/i.test(words.nextStep) && !/Nothing was changed/.test(words.nextStep);

// ---- 1. The EMPTY decision bound to the file removed ----

test("1 (POSIX): the lease's mode changes after the decision (at the set-aside, its mtime unchanged): LEASE_CHANGED, the file put back at its name, never removed", async (t) => {
  if (WIN) return t.skip(POSIX_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  const id = identityOf(c.lock);
  HOST_LEASE.at = (point) => { if (point === "recover-aside") { const [aside] = readdirSync(c.storage).filter((n) => n.startsWith(LEASE + ".ended-")); chmodSync(join(c.storage, aside), 0o644); } };
  const r = recover(c.storage);
  delete HOST_LEASE.at;
  assert.deepEqual([r.refused, r.reason], ["HOST_RECOVERY_UNVERIFIED", "LEASE_CHANGED"], "the mode is part of the EMPTY predicate on the held descriptor: " + JSON.stringify(r));
  assert.deepEqual(identityOf(c.lock), id, "the same file is back at its name");
  assert.equal(statSync(c.lock).mode & 0o777, 0o644, "as it was found, nothing repaired");
});

test("1 (POSIX): the held descriptor's look fails at the set-aside (fstat EIO, forced): LEASE_NOT_EXAMINED with inspectionCause EIO (not LEASE_CHANGED); the file put back", async (t) => {
  if (WIN) return t.skip(POSIX_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  const id = identityOf(c.lock);
  let armed = false;
  hook(t, "fstatSync", (real) => function (fd, ...rest) { if (armed) { armed = false; throw failure("EIO"); } return real.call(fs, fd, ...rest); });
  HOST_LEASE.at = (point) => { if (point === "recover-aside") armed = true; };
  const r = recover(c.storage);
  delete HOST_LEASE.at;
  assert.deepEqual([r.refused, r.reason, r.inspectionCause], ["HOST_RECOVERY_UNVERIFIED", "LEASE_NOT_EXAMINED", "EIO"], JSON.stringify(r));
  assert.deepEqual(identityOf(c.lock), id, "put back");
});

test("1 (W): the look at the claim fails (fstat EIO on the claim, forced): LEASE_NOT_EXAMINED with its cause, not LEASE_CHANGED; preserved", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  HOST_LEASE.volume = { driveType: "Fixed", driveFormat: "NTFS", sameDev: true, folderProof: true };
  let armed = false;
  hook(t, "fstatSync", (real) => function (fd, ...rest) { if (armed) { armed = false; throw failure("EIO"); } return real.call(fs, fd, ...rest); });
  HOST_LEASE.at = (point) => { if (point === "recover-claimed") armed = true; };
  const r = recover(c.storage);
  assert.deepEqual([r.refused, r.reason, r.inspectionCause], ["HOST_RECOVERY_UNVERIFIED", "LEASE_NOT_EXAMINED", "EIO"], JSON.stringify(r));
  assert.equal(existsSync(c.lock), true, "preserved");
});

test("1 (W): the final look after the claim's close fails (lstat EACCES, forced): LEASE_NOT_EXAMINED, not LEASE_CHANGED; preserved", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  HOST_LEASE.volume = { driveType: "Fixed", driveFormat: "NTFS", sameDev: true, folderProof: true };
  let armed = false;
  hook(t, "lstatSync", (real) => function (p, ...rest) { if (armed && basename(String(p)) === LEASE) { armed = false; throw failure("EACCES"); } return real.call(fs, p, ...rest); });
  HOST_LEASE.at = (point) => { if (point === "recover-claim-closed") armed = true; };
  const r = recover(c.storage);
  assert.deepEqual([r.refused, r.reason, r.inspectionCause], ["HOST_RECOVERY_UNVERIFIED", "LEASE_NOT_EXAMINED", "EACCES"], JSON.stringify(r));
  assert.equal(existsSync(c.lock), true, "preserved");
});

// ---- 2. Windows: the cross-process control ----

test("2 (W): the per-folder control holds the ordinary handle in ANOTHER process (seam point proof-held, with that process's pid)", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  const held = [];
  HOST_LEASE.at = (point, detail) => { if (point === "proof-held") held.push(detail); };
  const r = recover(c.storage);
  assert.equal(held.length, 1, "the control ran with another process holding the scratch file: " + JSON.stringify({ held, r }));
  assert.ok(Number.isSafeInteger(held[0]?.pid) && held[0].pid !== process.pid, "another process: " + JSON.stringify(held[0]));
  assert.equal(r.status, "UNFINISHED_LEASE_REMOVED", "on a qualified volume the removal goes on: " + JSON.stringify(r));
});

test("2 (W), control: an exclusive open that succeeded but whose close failed is not a refusal: the control fails (EXCLUSION_UNPROVEN); preserved", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  HOST_LEASE.volume = { driveType: "Fixed", driveFormat: "NTFS", sameDev: true };
  const exlock = 0x10000000, claims = new Set();
  let failed = false;
  hook(t, "openSync", (real) => function (p, flags, ...rest) { const fd = real.call(fs, p, flags, ...rest); if (typeof flags === "number" && (flags & exlock) !== 0 && /\.new-/.test(basename(String(p)))) claims.add(fd); return fd; });
  hook(t, "closeSync", (real) => function (fd, ...rest) { if (!failed && claims.has(fd)) { failed = true; real.call(fs, fd, ...rest); throw failure("EBUSY"); } return real.call(fs, fd, ...rest); });
  const r = recover(c.storage);
  assert.equal(failed, true, "setup: a claim's close failed");
  assert.deepEqual([r.refused, r.reason], ["HOST_RECOVERY_UNVERIFIED", "EXCLUSION_UNPROVEN"], JSON.stringify(r));
  assert.equal(existsSync(c.lock), true, "preserved");
});

// ---- 2b. The control's holder child (Astra's round-2 implementation review, 20261212T021750Z, sha256 c1ab5fd9…cc69) ----
// RED at 0c7b251a: the holder runs an unbounded interval and ends only when its parent kills it; its launch error event has no
// listener; its environment is the parent's minus NODE_OPTIONS in that one spelling. Every cell runs on Linux and Windows except
// those marked: (POSIX) a stopped parent (SIGSTOP); (W) the whole recover-dead-host path on a qualified volume.
const OPS_URL = new URL("../dist/operations.js", import.meta.url).href;
const PARENT = 'const ops = await import(process.argv[1]); const h = ops.startClaimHolder(process.argv[2], process.argv[3], process.argv[4] === "" ? {} : { lifetimeMs: Number(process.argv[4]) }); process.stdout.write(String(h?.pid ?? "none") + "\\n"); setInterval(() => {}, 1 << 30);';
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error?.code === "EPERM"; } };
/** Ended: gone, or a zombie (a process that has exited and holds nothing, whose stopped parent has not collected it yet). */
const ended = (pid) => {
  if (!alive(pid)) return true;
  if (process.platform === "linux") { try { return readFileSync("/proc/" + pid + "/stat", "utf8").replace(/^[\s\S]*\) /, "").startsWith("Z"); } catch { return true; } }
  const r = spawnSync("ps", ["-o", "stat=", "-p", String(pid)], { encoding: "utf8" });
  return r.status === 0 && /^Z/.test(r.stdout.trim());
};
async function waitFor(check, ms) { const until = Date.now() + ms; while (Date.now() < until) { if (check()) return true; await new Promise((r) => setTimeout(r, 25)); } return check(); }
async function holderRoot(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "b15-holder-"))));
  const file = join(root, "held-scratch"), ready = join(root, "held-ready");
  writeFileSync(file, "x", { mode: 0o600 });
  const pids = [];
  t.after(() => { for (const pid of pids) { try { process.kill(pid, "SIGKILL"); } catch { /* ended */ } } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  return { root, file, ready, pids };
}
/** A parent process that launches the holder through the product's own function, prints its pid and then waits forever. */
async function holderUnderParent(t, h, lifetime) {
  const parent = spawn(process.execPath, ["--input-type=module", "-e", PARENT, OPS_URL, h.file, h.ready, lifetime === undefined ? "" : String(lifetime)], { stdio: ["ignore", "pipe", "pipe"] });
  h.pids.push(parent.pid);
  let out = "", err = "";
  parent.stdout.on("data", (d) => { out += d; }); parent.stderr.on("data", (d) => { err += d; });
  const printed = await waitFor(() => out.includes("\n"), 20000);
  const holder = Number(out.trim());
  assert.ok(printed && Number.isSafeInteger(holder), "setup: the parent launched the holder: " + JSON.stringify({ out, err }));
  h.pids.push(holder);
  assert.ok(await waitFor(() => existsSync(h.ready), 20000), "setup: the holder opened the file and marked it");
  assert.equal(alive(holder), true, "setup: the holder is running");
  return { parent, holder };
}

test("2b: the holder's environment is minimal: only SystemRoot (found in any spelling); no Node option variable in any spelling, nor anything else", () => {
  assert.equal(typeof ops.claimHolderEnvironment, "function", "the holder's environment is built by its own function");
  assert.deepEqual(ops.claimHolderEnvironment({ NODE_OPTIONS: "--require /x.js", node_options: "--require /y.js", Node_Options: "--inspect", NODE_PATH: "/z", PATH: "/bin", HOME: "/home/u", systemroot: "C:\\Windows" }), { SystemRoot: "C:\\Windows" });
  assert.deepEqual(ops.claimHolderEnvironment({ NODE_OPTIONS: "--require /x.js", node_options: "--require /y.js", PATH: "/bin" }), {}, "nothing to keep: empty");
});

test("2b: a holder that cannot be launched (its program forced missing): the control fails at once, its asynchronous error event is handled (no uncaught process error), the scratch file is removed", async (t) => {
  assert.equal(typeof ops.exclusiveClaimDetectsHandles, "function", "the control is exported for its tests");
  const c = await caseOf(t);
  const own = ownRecord(c.storage, c.lock);
  const launches = [];
  const real = childProcess.spawn;
  childProcess.spawn = function (file, ...rest) { launches.push(file); return real.call(this, file, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { childProcess.spawn = real; syncBuiltinESMExports(); });
  const missing = join(c.root, "no-such-program");
  HOST_LEASE.holder = { program: missing };
  const uncaught = [];
  const onUncaught = (error) => { uncaught.push(error?.code ?? String(error)); };
  process.on("uncaughtException", onUncaught);
  t.after(() => { process.off("uncaughtException", onUncaught); });
  const began = Date.now();
  const proven = ops.exclusiveClaimDetectsHandles(c.storage, own);
  const took = Date.now() - began;
  await new Promise((r) => setTimeout(r, 500));
  childProcess.spawn = real; syncBuiltinESMExports();
  assert.deepEqual(launches, [missing], "setup: the control tried to launch its holder, with the forced program");
  assert.equal(proven, false, "a failed launch fails the control (EXCLUSION_UNPROVEN at the caller)");
  assert.ok(took < 5000, "at once, not after the 15 s wait for the holder: " + took + " ms");
  assert.deepEqual(uncaught, [], "no uncaught process error");
  assert.deepEqual(readdirSync(c.storage).filter((n) => n.startsWith(LEASE + ".new-")), [], "the scratch file is removed");
});

test("2b: the holder ends when its parent is killed (the pipe its parent holds closes), well before its own lifetime", async (t) => {
  const h = await holderRoot(t);
  const { parent, holder } = await holderUnderParent(t, h);
  parent.kill("SIGKILL");
  const began = Date.now();
  const gone = await waitFor(() => !alive(holder), 10000);
  assert.equal(gone, true, "the holder exited after its parent was killed");
  assert.ok(Date.now() - began < ops.CLAIM_HOLDER_LIFETIME_MS / 2, "by the parent-liveness signal, not its lifetime");
});

test("2b: the holder ends by its own lifetime while its parent is alive and keeps the pipe open; the default lifetime is short", async (t) => {
  assert.ok(Number.isSafeInteger(ops.CLAIM_HOLDER_LIFETIME_MS) && ops.CLAIM_HOLDER_LIFETIME_MS > 0 && ops.CLAIM_HOLDER_LIFETIME_MS <= 30000, "a short default lifetime: " + ops.CLAIM_HOLDER_LIFETIME_MS);
  const h = await holderRoot(t);
  const child = ops.startClaimHolder(h.file, h.ready, { lifetimeMs: 1000 });
  assert.ok(child !== undefined && Number.isSafeInteger(child.pid), "setup: launched");
  h.pids.push(child.pid);
  const exited = new Promise((done) => child.on("exit", (code, signal) => done({ code, signal })));
  assert.ok(await waitFor(() => existsSync(h.ready), 20000), "setup: the holder opened the file and marked it");
  const result = await Promise.race([exited, new Promise((done) => setTimeout(() => done("still running"), 8000))]);
  assert.deepEqual(result, { code: 0, signal: null }, "it ended by itself, with the pipe still open");
});

test("2b (POSIX): the holder ends by its own lifetime when its parent is stopped (SIGSTOP), so a stopped parent never leaves it holding the file", async (t) => {
  if (WIN) return t.skip("POSIX only: a stopped parent (SIGSTOP); the lifetime itself is the previous cell, on every platform");
  const h = await holderRoot(t);
  const { parent, holder } = await holderUnderParent(t, h, 1500);
  process.kill(parent.pid, "SIGSTOP");
  t.after(() => { try { process.kill(parent.pid, "SIGCONT"); } catch { /* ended */ } });
  // A stopped parent cannot collect its exited child, so the holder stays a zombie (it holds nothing): ended, not gone.
  assert.equal(await waitFor(() => ended(holder), 10000), true, "the holder exited while its parent was stopped");
  assert.equal(alive(parent.pid), true, "setup: the parent was stopped, not ended");
});

test("2b (W): recover-dead-host on a qualified volume whose control's holder cannot be launched: EXCLUSION_UNPROVEN, the lease preserved, no uncaught process error", async (t) => {
  if (!WIN) return t.skip(WINDOWS_ONLY);
  const c = await caseOf(t);
  plant(c.lock, "");
  const bytes = readFileSync(c.lock), id = identityOf(c.lock);
  HOST_LEASE.volume = { driveType: "Fixed", driveFormat: "NTFS", sameDev: true };
  HOST_LEASE.holder = { program: join(c.root, "no-such-program.exe") };
  const uncaught = [];
  const onUncaught = (error) => { uncaught.push(error?.code ?? String(error)); };
  process.on("uncaughtException", onUncaught);
  t.after(() => { process.off("uncaughtException", onUncaught); });
  const r = recover(c.storage);
  await new Promise((done) => setTimeout(done, 500));
  assert.deepEqual([r.refused, r.reason], ["HOST_RECOVERY_UNVERIFIED", "EXCLUSION_UNPROVEN"], JSON.stringify(r));
  assert.deepEqual(readFileSync(c.lock), bytes, "the lease is preserved");
  assert.deepEqual(identityOf(c.lock), id, "the same file");
  assert.deepEqual(uncaught, [], "no uncaught process error");
});

// ---- 3. Leftovers kept when what they are cannot be determined ----

test("3: the neutral pair words say the relationship could not be verified, keep both for inspection, and never say 'Nothing was changed'", () => {
  for (const words of [{ nextStep: ops.LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED }]) assert.ok(neutral(words), JSON.stringify(words));
  assert.match(ops.LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED, /could not be verified/);
  assert.ok(neutral({ nextStep: ops.LEFTOVER_NEXT_STEP_UNDETERMINED }), "the undetermined leftover's words: " + ops.LEFTOVER_NEXT_STEP_UNDETERMINED);
  assert.equal(typeof ops.LEFTOVER_MESSAGE_UNDETERMINED, "string");
});

test("3: an unreadable leftover whose canonical names cannot be looked at (lstat EACCES on the lease's name, forced): neutral words that keep it, never W13's deletion advice", async (t) => {
  const c = await caseOf(t);
  const leftover = LEASE + ".new-" + "11111111-2222-4333-8444-555555555555";
  plant(join(c.storage, leftover), "");
  hook(t, "lstatSync", (real) => function (p, ...rest) { if (basename(String(p)) === LEASE) throw failure("EACCES"); return real.call(fs, p, ...rest); });
  const s = start(c.storage);
  assert.equal(s.outcome, "HOST_ALREADY_OWNED");
  assert.equal(s.hostOwned?.leftover, leftover);
  assert.ok(neutral(s.hostOwned), "no deletion advice when its relation to the lease could not be looked at: " + JSON.stringify(s.hostOwned));
  assert.equal(existsSync(join(c.storage, leftover)), true, "kept");
});

test("3: a leftover whose own look fails (lstat EACCES, forced): neutral words that keep it, not W13", async (t) => {
  const c = await caseOf(t);
  const leftover = LEASE + ".new-" + "11111111-2222-4333-8444-666666666666";
  plant(join(c.storage, leftover), "");
  let once = true;
  hook(t, "lstatSync", (real) => function (p, ...rest) { if (once && basename(String(p)) === leftover) { once = false; throw failure("EACCES"); } return real.call(fs, p, ...rest); });
  const s = start(c.storage);
  assert.deepEqual([s.outcome, s.hostOwned?.leftover], ["HOST_ALREADY_OWNED", leftover]);
  assert.ok(neutral(s.hostOwned), JSON.stringify(s.hostOwned));
});

for (const caller of ["lease", "guard"]) {
  test("3 (" + caller + " caller): a set-aside whose identity could not be established (its look fails, forced) is not W6: neutral words, kept", async (t) => {
    if (caller === "lease" && WIN) return t.skip("POSIX only: the lease takeover sets aside on POSIX (the guard caller runs on Windows)");
    const c = await caseOf(t);
    const own = ownRecord(c.storage, c.lock);
    let armed = false, r;
    hook(t, "lstatSync", (real) => function (p, ...rest) { if (armed && basename(String(p)).startsWith(LEASE + ".ended-")) { armed = false; throw failure("EACCES"); } return real.call(fs, p, ...rest); });
    if (caller === "lease") {
      plant(c.lock, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-amend-ended" }));
      HOST_LEASE.at = (point) => { if (point === "judged") { plant(c.lock, JSON.stringify({ ...own, nonce: "nonce-amend-live" })); armed = true; } };
      r = start(c.storage);
    } else {
      plant(c.guard, JSON.stringify({ ...own, pid: gonePid(), nonce: "nonce-amend-guard-ended" }));
      HOST_LEASE.at = (point) => { if (point === "guard-judged") { plant(c.guard, JSON.stringify({ ...own, nonce: "nonce-amend-guard-live" })); armed = true; } };
      const out = recover(c.storage, false);
      r = { outcome: out.refused, hostOwned: out.hostOwned };
    }
    delete HOST_LEASE.at;
    const [aside] = readdirSync(c.storage).filter((n) => n.startsWith(LEASE + ".ended-"));
    assert.ok(aside !== undefined, "the aside is kept");
    assert.equal(r.hostOwned?.leftover, aside);
    assert.notEqual(r.hostOwned?.message, ops.LEFTOVER_MESSAGE_ASIDE_KEPT, "not W6");
    assert.ok(neutral(r.hostOwned), JSON.stringify(r.hostOwned));
  });
}

// ---- 4. The primary failure and the closed cause ----

test("4: a write failure at the lease's create, then a close that fails too: the ORIGINAL write error is thrown, the close error is secondary", async (t) => {
  const c = await caseOf(t);
  const primary = failure("EIO");
  let leaseFd;
  hook(t, "openSync", (real) => function (p, ...rest) { const fd = real.call(fs, p, ...rest); if (basename(String(p)) === LEASE) leaseFd = fd; return fd; });
  hook(t, "writeFileSync", (real) => function (target, ...rest) { if (typeof target === "number" && target === leaseFd) throw primary; return real.call(fs, target, ...rest); });
  hook(t, "closeSync", (real) => function (fd, ...rest) { if (fd === leaseFd) { leaseFd = undefined; real.call(fs, fd, ...rest); throw failure("EBADF"); } return real.call(fs, fd, ...rest); });
  const s = start(c.storage);
  assert.equal(s.error, primary, "the write's own error: " + String(s.error?.code));
  assert.equal(existsSync(c.lock), true, "the file is kept");
});

for (const [label, causeCode, expected] of [["no causeCode", undefined, "UNKNOWN"], ["a code outside the fixed vocabulary", "SOMETHING_ELSE", "UNKNOWN"], ["EACCES", "EACCES", "EACCES"]]) {
  test("4: a tagged UNEXAMINED refusal at the lease's create with " + label + ": inspectionCause " + expected, async (t) => {
    const c = await caseOf(t);
    let once = true;
    hook(t, "openSync", (real) => function (p, ...rest) { if (once && basename(String(p)) === LEASE) { once = false; throw Object.assign(new Error("ELOOP: not the new file"), { code: "ELOOP", nameState: "UNEXAMINED", ...(causeCode === undefined ? {} : { causeCode }) }); } return real.call(fs, p, ...rest); });
    const s = start(c.storage);
    assert.deepEqual([s.outcome, s.hostOwned?.message, s.inspectionCause], ["HOST_ALREADY_OWNED", ops.HOST_OWNED_MESSAGE_NOT_ESTABLISHED, expected]);
  });
}

// ---- 5. Words and the identity boundary ----

test("5: the help line says the flag additionally permits removing a verified empty lease (a readable dead holder's lease is removed with or without it)", () => {
  const r = spawnSync(process.execPath, [OPS, "--help"], { encoding: "utf8", timeout: 60_000 });
  const text = r.stdout + r.stderr;
  assert.match(text, /--confirm-all-stopped/);
  assert.match(text, /additionally permits/);
  assert.doesNotMatch(text, /Only an empty lease file is removed/);
});

test("5: the rollback-incomplete words name the temporary name removed and the original name not verified", () => {
  assert.match(ops.ROLLBACK_INCOMPLETE_DETAIL, /The temporary name was removed, but the original name could not be verified\./);
});

test("5 (evidence): adjacent file ids above 2^53 stay distinct in the lease's identity comparison (bigint, exact)", () => {
  // 2^53 + 1 rounds to 2^53 as a double (ties to even); 2^53 + 2 is exact, so the pair is 2^53 and 2^53 + 1 (run 05 had the
  // wrong pair and failed its own setup check).
  const base = 2n ** 53n;
  for (const [a, b] of [[base, base + 1n], [2n ** 63n - 2n, 2n ** 63n - 1n]]) {
    assert.equal(Number(a) === Number(b), true, "setup: as doubles they round to the same value");
    assert.equal(ops.sameExactIdentity({ dev: 7n, ino: a }, { dev: 7n, ino: b }), false, String(a) + " vs " + String(b));
    if (!WIN) assert.equal(ops.sameExactIdentity({ dev: 7n, ino: a }, { dev: 7n, ino: a }), true, "the same id is the same file (POSIX; on Windows it also needs the id judged exact)");
  }
});
