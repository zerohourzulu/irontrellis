// The remaining cases of the witness side-file fix (WITNESS-STATE-FIX-RESULT-02 "Not done"; Astra 20261213T000307Z and 001608Z):
// F1-F2 the fingerprint of an authorized edit; FC a failed clear; RF a rotation's side-file failure; NO a refusal before the
// witness's origin is known; TP two processes, one clearing while the other has deferred; LA a late admission; EN the macOS
// ENOTSUP fallback; W3 a Windows lock whose file id cannot be proven exact.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { setup, start, until, show, ORIGIN } from "./support/witness-writers.mjs";

const core = await import("../src/index.ts");
core.setWitnessPolicyReader("operator"); // as ki22-authorize.test.mjs: the operator's own authorization flow
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
const createLocalOwner = (o) => ownerApi.createLocalOwner(fmt(o)), openLocalOwner = (o) => ownerApi.openLocalOwner(fmt(o));
const createLocalDomain = () => ownerApi.createLocalDomain(fmt({}));
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { boundWitnessesOf, resetWitnessViews } = await import("../src/witness-session.ts");
const { readWitnessState, updateWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const LOCK_CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
const OWNER_CHILD = fileURLToPath(new URL("./support/witness-owner-child.mjs", import.meta.url));
const GATES = new URL("./support/fs-gates.mjs", import.meta.url).href;
const POSIX = process.platform !== "win32";
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));

const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pair = (keyId, n) => keyPairFromPrivateKey("ed25519", keyId, seed(n));
const pub = (p) => ({ keyId: p.keyId, scheme: p.scheme, credential: p.credential });
const O1 = pair("owner:1", 0x7101), O2 = pair("owner:2", 0x7102), O3 = pair("owner:3", 0x7103);
const byO2 = async (prepared) => [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)];

/** A history whose owner policy needs two signatures (as ki22-authorize.test.mjs), bound to `witnesses` in sync mode. */
async function twoOwners(t, witnesses) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wcases-"))));
  const historyFile = join(dir, "history.jsonl");
  // Format 2 (the default), as ki22-authorize.test.mjs: co-owner keys and an owner policy need it.
  const common = { historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now, signer: signerFromKeyPair(O1) };
  const handle = await core.createLocalOwner({ ...common, coOwnerKeys: [pub(O2), pub(O3)], witness: { witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync" } });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const statePath = witnessStatePathFor(historyFile);
  return { dir, historyFile, handle, statePath, side: () => readWitnessState(statePath), bound: () => boundWitnessesOf(openHistoryStore(historyFile, { inspect: true, witness: false }).state()).map((b) => b.verifierKey) };
}
/** A plain owner (one key), optionally with a witness added in sync mode. */
async function plain(t, w) {
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wcases-"))));
  const historyFile = join(directory, "history.jsonl"), domain = createLocalDomain();
  const owner = await createLocalOwner({ historyFile, domain, owner: "owner", controller: "controller", now });
  await owner.createAgent({ id: "agent:1" });
  if (w !== undefined) await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  const statePath = witnessStatePathFor(historyFile);
  return { directory, dir: directory, historyFile, domain, owner, statePath, lockPath: statePath + ".lock" };
}
/** A writer process that holds the side file's lock (an unrelated real-field update) until `go` exists. */
function holder(h) {
  const go = join(h.directory, "go-" + Math.random().toString(16).slice(2));
  const id = "holder" + Math.random().toString(16).slice(2, 8);
  const spec = { id, dir: h.directory, module: MODULE, statePath: h.statePath, lockPath: h.lockPath, edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold: go };
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, lockPath: h.lockPath, statePath: h.statePath, rules: [] }) };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, LOCK_CHILD, JSON.stringify(spec)], { env, stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  return { ready: () => until(() => existsSync(join(h.directory, id + ".inside")), "the holder inside"), release: async () => { writeFileSync(go, ""); await ended; } };
}
const refusals = (doc) => Object.values(doc.witnesses).filter((e) => e.headRefused !== undefined);

test("F1 an authorized (co-signed) witness change whose staged fields changed in the side file while it was being authorized conflicts instead of merging", async (t) => {
  const w1 = await startFakeWitness({ name: "f1a", seed: 41 }), w2 = await startFakeWitness({ name: "f1b", seed: 42 });
  t.after(() => Promise.all([w1.close(), w2.close()]));
  const h = await twoOwners(t, [w1]);
  let added, failure;
  try {
    added = await h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, { maxUnwitnessedEvents: 500 }, { authorize: async (prepared) => {
      // Meanwhile another writer sets the same field in the side file.
      updateWitnessState(h.statePath, undefined, (doc) => ({ ...doc, policy: { ...doc.policy, maxUnwitnessedEvents: 700 } }));
      return byO2(prepared);
    } });
  } catch (error) { failure = error; }
  assert.equal(failure?.code, "WITNESS_STATE_CONFLICT", "not merged over the newer edit: " + (failure?.message ?? show(added?.status?.policy)));
  assert.equal(failure.detail?.reason, "POLICY_CHANGED");
  assert.equal(h.side().policy?.maxUnwitnessedEvents, 700, "the other writer's value stands");
  assert.equal(h.side().policy?.witnesses.some((w) => w.verifierKey === w2.verifierKey), false);
  assert.equal(h.bound().includes(w2.verifierKey), false, "nothing was bound");
});

test("F2 an authorized witness change merges a disjoint change made meanwhile (another witness added to the side file): a control", async (t) => {
  const w1 = await startFakeWitness({ name: "f2a", seed: 43 }), w2 = await startFakeWitness({ name: "f2b", seed: 44 }), w3 = await startFakeWitness({ name: "f2c", seed: 45 });
  t.after(() => Promise.all([w1.close(), w2.close(), w3.close()]));
  const h = await twoOwners(t, [w1]);
  const added = await h.handle.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, {}, { authorize: async (prepared) => {
    updateWitnessState(h.statePath, undefined, (doc) => ({ ...doc, policy: { ...doc.policy, witnesses: [...doc.policy.witnesses, { url: w3.url, verifierKey: w3.verifierKey }] } }));
    return byO2(prepared);
  } });
  assert.equal(added.bound, true);
  assert.deepEqual(h.side().policy.witnesses.map((w) => w.verifierKey).sort(), [w1.verifierKey, w2.verifierKey, w3.verifierKey].sort());
});

test("FC a verified clear that cannot be written: status says so (kind clear), the side file keeps the record (stricter), and a later round writes the clear", async (t) => {
  const w = await startFakeWitness({ name: "fc", seed: 46 });
  t.after(() => w.close());
  const h = await plain(t, w);
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  await assert.rejects(h.owner.createAgent({ id: "agent:2" }), (e) => e.code === "COMMITTED_WITH_FINDING");
  assert.equal(refusals(readWitnessState(h.statePath)).length, 1, "guard: the refusal is recorded in the side file");
  w.rejectHeads = undefined;
  const hold = holder(h);
  await hold.ready();
  try { await h.owner.flush(); } catch { /* the side file still holds the record: refused, which is the stricter answer */ }
  const entry = h.owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);
  await hold.release();
  assert.equal(entry?.sideFile?.kind, "clear", "status says the clear was not written: " + show(entry));
  assert.equal(refusals(readWitnessState(h.statePath)).length, 1, "the record stays in the side file (other processes stay held back)");
  await h.owner.flush();
  await h.owner.flush();
  assert.equal(refusals(readWitnessState(h.statePath)).length, 0, "a later verified round writes the clear");
  assert.equal(h.owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey)?.sideFile, undefined);
  h.owner.close();
});

test("RF an owner key rotation whose pending rotation cannot be written into the side file is a finding of the committed rotation", async (t) => {
  const w = await startFakeWitness({ name: "rf", seed: 47 });
  t.after(() => w.close());
  const h = await plain(t, w);
  const hold = holder(h);
  await hold.ready();
  let rotated, failure;
  try { rotated = await h.owner.rotateOwnerKey({ reason: "scheduled" }); } catch (error) { failure = error; }
  await hold.release();
  const types = openHistoryStore(h.historyFile, { inspect: true, witness: false }).state().events.map((e) => e.type);
  assert.ok(types.includes("OWNER_KEYS_ROTATED"), "guard: the rotation committed");
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", "not plain success when the side file lacks the pending rotation: " + (failure?.message ?? show(rotated?.eventId)));
  assert.match(failure.message, /queueing the rotation and its old-key statement in the witness side file/);
  h.owner.close();
});

test("NO a head refusal found before the witness's origin is known is kept in memory, said on the finding, and shown by status (NO_ORIGIN)", async (t) => {
  // Three witnesses, quorum 2 (the check before a write needs n - q + 1 = 2 answers): the two good ones carry the write; the third's
  // checkpoint no longer verifies, so its first answer is an invalid one (a head refusal) before this process has learned its origin.
  const good = await startFakeWitness({ name: "no-good", seed: 51 }), good2 = await startFakeWitness({ name: "no-good2", seed: 52 });
  const w = await startFakeWitness({ name: "no", seed: 48 });
  t.after(() => Promise.all([good.close(), good2.close(), w.close()]));
  const h = await plain(t);
  h.owner.close();
  w.wrongKey(); // its checkpoint no longer verifies: an invalid answer before any origin is learned
  resetWitnessViews();
  const other = await openLocalOwner({ historyFile: h.historyFile, domain: h.domain, owner: "owner", controller: "controller", now, witness: { witnesses: [good, good2, w].map((x) => ({ url: x.url, verifierKey: x.verifierKey })), quorum: 2, mode: "sync" } });
  let failure;
  try { await other.createAgent({ id: "agent:2" }); } catch (error) { failure = error; }
  const entry = other.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);
  other.close();
  assert.ok(failure !== undefined, "an invalid witness answer is reported");
  assert.equal(entry?.sideFile?.reason, "NO_ORIGIN", show(entry) + " " + String(failure.message));
  assert.match(failure.message, /NOT recorded in the side file \S+ \(NO_ORIGIN\)/, String(failure.message));
});

test("TP two processes: one has a refusal recorded and never verified since, the other verifies and clears it; the first one's later required update does not write it back", async (t) => {
  const w = await startFakeWitness({ name: "tp", seed: 49 }), w2 = await startFakeWitness({ name: "tp2", seed: 50 });
  t.after(() => Promise.all([w.close(), w2.close()]));
  const h = await plain(t, w);
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  await assert.rejects(h.owner.createAgent({ id: "agent:2" }), (e) => e.code === "COMMITTED_WITH_FINDING");
  assert.equal(refusals(readWitnessState(h.statePath)).length, 1, "guard: recorded");
  w.rejectHeads = undefined;
  const out = join(h.directory, "b.json");
  const b = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", OWNER_CHILD, JSON.stringify({ historyFile: h.historyFile, domain: h.domain, action: "flush", out })], { stdio: "ignore" });
  await new Promise((resolve) => b.on("exit", resolve));
  assert.equal(JSON.parse(readFileSync(out, "utf8")).ok, true, readFileSync(out, "utf8"));
  assert.equal(refusals(readWitnessState(h.statePath)).length, 0, "the other process cleared it");
  await h.owner.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, { mode: "sync" }); // the first process's unrelated required update
  assert.equal(refusals(readWitnessState(h.statePath)).length, 0, "no resurrection");
  h.owner.close();
});

test("LA a lock admitted after the budget (a slow create) is released at once and the update refused: nothing published, nothing stranded", async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "policy", origin: ORIGIN } }, [{ on: POSIX ? "before-link-lock" : "before-write-lock", action: "sleep", ms: 2600 }]);
  await a.ended;
  assert.equal(a.result().code, "STORE_BUSY", show(a.result()));
  assert.match(a.result().message, /admitted after the budget/);
  assert.equal(existsSync(ws.lockPath), false, "its own lock was released");
  assert.equal(existsSync(ws.statePath), false, "nothing was written");
});

test("EN (macOS) a volume that refuses O_EXLOCK (ENOTSUP) gives a lock with proof none: it excludes, but a dead holder's lock is never retired; any other open failure keeps its cause", { skip: process.platform === "darwin" ? false : "macOS only" }, async () => {
  const ws = setup(), go = join(ws.dir, "go");
  const a = start(ws, "a", { edit: { kind: "headRefused", origin: ORIGIN }, hold: join(ws.dir, "never") }, [{ on: "open-exlock-temp", action: "throw", code: "ENOTSUP", every: true }]);
  await until(() => existsSync(a.inside), "a inside");
  assert.equal(JSON.parse(readFileSync(ws.lockPath, "utf8")).proof, "none", "the lock says it has no proof");
  a.cp.kill("SIGKILL");
  await a.ended;
  const b = start(ws, "b", { edit: { kind: "policy", origin: ORIGIN } });
  await b.ended;
  assert.equal(b.result().code, "STORE_BUSY", show(b.result()));
  assert.equal(b.result().detail?.reason, "WITNESS_LOCK_NO_PROOF");
  const ws2 = setup();
  const c = start(ws2, "c", { edit: { kind: "policy", origin: ORIGIN } }, [{ on: "open-exlock-temp", action: "throw", code: "EACCES", every: true }]);
  await c.ended;
  assert.equal(c.result().code, "WITNESS_UNREADABLE", show(c.result()));
  assert.equal(c.result().detail?.cause, "EACCES", "the cause is kept (no fallback for it)");
  void go;
});

test("W3 (Windows) a new lock whose file id cannot be proven exact is refused before its first byte: closed (and so deleted), nothing written", { skip: POSIX ? "Windows only" : false }, async () => {
  const ws = setup();
  const a = start(ws, "a", { edit: { kind: "policy", origin: ORIGIN } }, [], undefined, { fakeInexactLockId: true });
  await a.ended;
  assert.equal(a.result().code, "WITNESS_UNREADABLE", show(a.result()));
  assert.match(a.result().message, /no exact file id/);
  assert.equal(existsSync(ws.lockPath), false, "the new lock is gone with its handle");
  assert.equal(existsSync(ws.statePath), false, "nothing was written");
});
