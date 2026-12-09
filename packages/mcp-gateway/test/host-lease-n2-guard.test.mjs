// MR-229 (FABLE-CHECK-MR221-01 N2): judge-and-rename under a takeover guard (gateway-host.lock.json.guard), with the lease's
// own rule for the guard: exclusive create; a guard whose process provably ended is set aside, checked and removed; any other
// refuses, naming it. Namespace imports and literal names, so each case loads, and fails on behaviour, at the parent (fa0284e5).
// The three-starter case is host-lease-h1-m1-m2.test.mjs "M1, N2" (separate processes).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setup } from "./fixtures.mjs";
import { readGatewayConfig } from "../dist/config.js";
import * as ops from "../dist/operations.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const HOST_LEASE = seams.HOST_LEASE ?? {};
const GUARD = "gateway-host.lock.json.guard";
const POSIX_ONLY = process.platform === "win32" && "the POSIX takeover (guard, rename aside); on Windows the takeover is one replace of a file no running holder has open";

async function caseOf(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-n2-")))), f = await setup(join(root, "case"));
  t.after(async () => { delete HOST_LEASE.at; try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const config = readGatewayConfig(f.configFile), storage = config.storage;
  return { f, config, storage, lock: join(storage, "gateway-host.lock.json"), guard: join(storage, GUARD) };
}
function ownRecord(storage, lock) { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; }
const gonePid = () => spawnSync(process.execPath, ["-e", "0"]).pid;
const plant = (path, record) => { rmSync(path, { force: true }); writeFileSync(path, typeof record === "string" ? record : JSON.stringify(record), { mode: 0o600 }); return readFileSync(path); };
const attempt = (storage) => { try { const lease = ops.acquireHostLease(storage); return { outcome: "OWNS", lease }; } catch (error) { return { outcome: error?.code ?? String(error), leftover: error?.hostOwned?.leftover }; } };

test("N2 stalled judge: while one start holds the guard and is stalled after its judgement, another start is refused, naming the guard; the first then takes the ended lease over", { skip: POSIX_ONLY }, async (t) => {
  const { storage, lock, guard } = await caseOf(t);
  const own = ownRecord(storage, lock);
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-n2-ended" });
  let second;
  HOST_LEASE.at = (point) => { if (point === "judged" && second === undefined) { second = { pending: true }; second = attempt(storage); } };
  const first = attempt(storage);
  delete HOST_LEASE.at;
  assert.deepEqual([second?.outcome, second?.leftover], ["HOST_ALREADY_OWNED", GUARD], "the second start is refused at the guard, not let in to take over");
  assert.equal(first.outcome, "OWNS", "the stalled start takes over: " + JSON.stringify(first));
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).nonce !== "nonce-n2-ended", true);
  assert.equal(existsSync(guard), false, "its guard is removed");
  first.lease.release();
});

test("N2 crashed guard: a guard whose process ended is removed and the start takes over; a live one, or an unreadable one, refuses naming it", { skip: POSIX_ONLY }, async (t) => {
  const { storage, lock, guard } = await caseOf(t);
  const own = ownRecord(storage, lock);
  // Contrast: a live guard (this process's own record and identity) and an unreadable one refuse, untouched.
  for (const [label, record] of [["live", { ...own, nonce: "nonce-guard-live" }], ["unreadable", ""]]) {
    plant(lock, { ...own, pid: gonePid(), nonce: "nonce-n2-lease" });
    const bytes = plant(guard, record);
    const r = attempt(storage);
    assert.deepEqual([r.outcome, r.leftover], ["HOST_ALREADY_OWNED", GUARD], label);
    assert.deepEqual(readFileSync(guard), bytes, label + ": the guard is untouched");
  }
  // A guard left by a start that crashed: its process ended.
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-n2-lease" });
  plant(guard, { ...own, pid: gonePid(), nonce: "nonce-guard-crashed" });
  const r = attempt(storage);
  assert.equal(r.outcome, "OWNS", "taken over: " + JSON.stringify(r));
  assert.equal(existsSync(guard), false, "the crashed guard is gone");
  assert.deepEqual(readdirSync(storage).filter((n) => n.startsWith("gateway-host.lock.json.")), [], "nothing set aside is left");
  r.lease.release();
});

test("N2 put-back: a lease that is not the one judged when it is set aside goes straight back, and the start refuses", { skip: POSIX_ONLY }, async (t) => {
  const { storage, lock } = await caseOf(t);
  const own = ownRecord(storage, lock);
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-n2-judged" });
  // Between the judgement and the rename the name gets another lease (standing in for a remover outside the guard, such as
  // recover-dead-host, and a start after it).
  const other = { ...own, nonce: "nonce-n2-other" };
  HOST_LEASE.at = (point) => { if (point === "judged") plant(lock, other); };
  const r = attempt(storage);
  delete HOST_LEASE.at;
  assert.equal(r.outcome, "HOST_ALREADY_OWNED");
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).nonce, "nonce-n2-other", "the other lease is back at its name");
  assert.deepEqual(readdirSync(storage).filter((n) => n.startsWith("gateway-host.lock.json.")), [], "nothing set aside or guarded is left");
});

test("N2: the storage checks accept the guard's name: inspect counts no record for it", async (t) => {
  const { f, storage, lock, guard } = await caseOf(t);
  const before = ops.inspectCase({ historyFile: f.config.historyFile, storage });
  plant(guard, { ...ownRecord(storage, lock), nonce: "nonce-guard-inspect" });
  const after = ops.inspectCase({ historyFile: f.config.historyFile, storage });
  assert.equal(after.recordFiles, before.recordFiles, "the guard is not a record");
  assert.equal(after.recordBytes, before.recordBytes);
});
