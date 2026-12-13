// MR-231 (FABLE-CHECK-N2-GUARD-01 G2, G3, G4): recover-dead-host takes the takeover guard; an ended guard is set aside, checked
// and put back as a lease is; and a put-back over a third start's lease keeps the older live one. Namespace imports and literal
// names, so each case loads at the parent (06b8fa00); the recovery and guard-aside cases fail there on behaviour, the put-back
// case pins behaviour the parent already had (its test was lost in MR-229).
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
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "lease-g-")))), f = await setup(join(root, "case"));
  t.after(async () => { delete HOST_LEASE.at; try { await f.owner?.close(); } catch { /* closed */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  await f.owner.close();
  const storage = readGatewayConfig(f.configFile).storage;
  return { storage, lock: join(storage, "gateway-host.lock.json"), guard: join(storage, GUARD) };
}
function ownRecord(storage, lock) { const lease = ops.acquireHostLease(storage), record = JSON.parse(readFileSync(lock, "utf8")); lease.release(); return record; }
const gonePid = () => spawnSync(process.execPath, ["-e", "0"]).pid;
const plant = (path, record) => { rmSync(path, { force: true }); writeFileSync(path, JSON.stringify(record), { mode: 0o600 }); return readFileSync(path); };
const attempt = (storage) => { try { return { outcome: "OWNS", lease: ops.acquireHostLease(storage) }; } catch (error) { return { outcome: error?.code ?? String(error), leftover: error?.hostOwned?.leftover }; } };
const recover = (storage) => { try { return { outcome: ops.recoverDeadHost(storage).status }; } catch (error) { return { outcome: error?.code ?? String(error), leftover: error?.hostOwned?.leftover }; } };
const leftovers = (storage) => readdirSync(storage).filter((n) => n.startsWith("gateway-host.lock.json."));

test("G2, G3: recover-dead-host racing a takeover: while a start holds the guard, recovery is refused naming it, and the start takes over", { skip: POSIX_ONLY }, async (t) => {
  const { storage, lock, guard } = await caseOf(t);
  const own = ownRecord(storage, lock);
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-g2-ended" });
  let recovery;
  HOST_LEASE.at = (point) => { if (point === "judged" && recovery === undefined) { recovery = recover(storage); recovery.lease = readFileSync(lock, "utf8"); } };
  const start = attempt(storage);
  delete HOST_LEASE.at;
  assert.deepEqual([recovery?.outcome, recovery?.leftover], ["HOST_ALREADY_OWNED", GUARD], "recovery is refused at the guard: " + JSON.stringify(recovery));
  assert.equal(JSON.parse(recovery.lease).nonce, "nonce-g2-ended", "and removed nothing");
  assert.equal(start.outcome, "OWNS", JSON.stringify(start));
  assert.equal(existsSync(guard), false);
  start.lease.release();
});

test("G2, G3: a start racing recover-dead-host: while recovery holds the guard, the start is refused naming it, and recovery removes the ended lease", { skip: POSIX_ONLY }, async (t) => {
  const { storage, lock, guard } = await caseOf(t);
  const own = ownRecord(storage, lock);
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-g3-ended" });
  let start;
  HOST_LEASE.at = (point) => { if (point === "recovering" && start === undefined) start = attempt(storage); };
  const recovery = recover(storage);
  delete HOST_LEASE.at;
  assert.deepEqual([start?.outcome, start?.leftover], ["HOST_ALREADY_OWNED", GUARD], "the start is refused at the guard: " + JSON.stringify(start));
  assert.equal(recovery.outcome, "DEAD_HOST_LEASE_REMOVED");
  assert.equal(existsSync(lock), false, "only the ended lease was removed");
  assert.equal(existsSync(guard), false, "recovery released its guard");
  assert.deepEqual(leftovers(storage), []);
});

test("G4: an ended guard is set aside and checked: a live guard put at its name meanwhile goes back, and the start refuses naming it", { skip: POSIX_ONLY }, async (t) => {
  const { storage, lock, guard } = await caseOf(t);
  const own = ownRecord(storage, lock);
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-g4-lease" });
  plant(guard, { ...own, pid: gonePid(), nonce: "nonce-g4-crashed" });
  const live = { ...own, nonce: "nonce-g4-live" }; // this process: a guard whose holder runs
  let liveBytes;
  HOST_LEASE.at = (point) => { if (point === "guard-judged" && liveBytes === undefined) liveBytes = plant(guard, live); };
  const r = attempt(storage);
  delete HOST_LEASE.at;
  assert.deepEqual([r.outcome, r.leftover], ["HOST_ALREADY_OWNED", GUARD], "refused, naming the guard: " + JSON.stringify(r));
  assert.deepEqual(readFileSync(guard), liveBytes, "the live guard is back at its name");
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).nonce, "nonce-g4-lease", "the lease was not touched");
  assert.deepEqual(leftovers(storage).filter((n) => n !== GUARD), [], "nothing set aside is left");
});

// Batch 15 (design-03 section 2, S3; Astra round 2 point 2): the put-back is a link that never replaces. Expectation change,
// named in its commit: at rc.3 the set-aside older lease was renamed over the third start's and won the name; now the third
// start's lease keeps the name, the older one stays set aside and is named in the refusal (W6), and its holder's next ownership
// check refuses (it cannot resume).
test("G4 (M1, batch 15): a put-back that meets a third start's lease never replaces it: the third start keeps the name; the set-aside older lease is kept and named (W6)", { skip: POSIX_ONLY }, async (t) => {
  const { storage, lock } = await caseOf(t);
  const own = ownRecord(storage, lock);
  plant(lock, { ...own, pid: gonePid(), nonce: "nonce-m1-judged" });
  // After the judgement the name holds another live lease (stand-in for a remover outside the guard and a start after it); after
  // that lease is set aside, a third start creates its own at the vacated name.
  HOST_LEASE.at = (point) => {
    if (point === "judged") plant(lock, { ...own, nonce: "nonce-m1-older" });
    if (point === "aside") plant(lock, { ...own, nonce: "nonce-m1-third" });
  };
  const r = attempt(storage);
  delete HOST_LEASE.at;
  assert.equal(r.outcome, "HOST_ALREADY_OWNED");
  assert.equal(JSON.parse(readFileSync(lock, "utf8")).nonce, "nonce-m1-third", "the third start's lease keeps the name");
  const kept = leftovers(storage);
  assert.equal(kept.length, 1, "exactly the set-aside lease is left: " + kept.join(", "));
  assert.match(kept[0], /^gateway-host\.lock\.json\.ended-/);
  assert.equal(r.leftover, kept[0], "the refusal names it");
  assert.equal(JSON.parse(readFileSync(join(storage, kept[0]), "utf8")).nonce, "nonce-m1-older", "it is the older live lease, kept as it was");
});
