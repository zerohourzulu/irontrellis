// Branch 2 of the version-set-2.2 work (UPGRADE-BUILD-PLAN-01, RATE-LIMIT-COUNT-SCOPING-02, Astra's 204600Z input): HISTORY_VERSION_UPGRADED, the
// owner-signed one-way upgrade of a 2.0/2.1 history to 2.2. In place: the genesis and every earlier event stay as signed;
// the prefix replays as before; from the next position on the history may carry REFUSALS_RATE_LIMITED.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openLocalRuntime, openHistoryStore, replay, rateCountsOf, stateRootOf, historyUpgradePlan, acceptsRateCounts, historyVersionSetOf } = core;
const { generateKeyPair, keyPairFromPrivateKey, signHashWith } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const HOUR = 3_600_000;
const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const pub = (p) => ({ keyId: p.keyId, scheme: "ed25519", credential: p.credential });

async function history(t, versionSet, extra = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-upgrade-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, ...(versionSet === undefined ? {} : { versionSet }), ...extra });
  await owner.createAgent({ id: "bea" });
  const pair = generateKeyPair("ed25519", "key:bea");
  await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: pair.credential, expiresAt: Date.now() + HOUR });
  const state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const runtime = () => openLocalRuntime({ historyFile, domain: state().genesis.domain, owner: "operations", controller: "operator", now: () => Date.now(), session: "session:bea", signHash: signHashWith(pair), witness: false });
  return { dir, historyFile, owner, state, runtime };
}
const batch = (n) => ({ batchId: `ratelimit:${n.toString(16).padStart(32, "0")}`, count: n, firstAttemptAt: Date.now() - 10, lastAttemptAt: Date.now() - 5, merged: false, saturated: false });
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
/** The history's own owner key (created beside it by createLocalOwner) as a signer. */
const ownerSigner = (h) => core.loadOwnerKeyFile(core.ownerKeyPathFor(h.historyFile));
const lines = (file) => readFileSync(file, "utf8").split("\n").filter(Boolean);

for (const set of ["2.0", "2.1"]) {
  test(`${set} → 2.2 in place: one owner-signed event; the genesis and prefix unchanged; counts accepted only after it`, async (t) => {
    const h = await history(t, set);
    const before = h.state(), prefixLines = lines(h.historyFile), prefixHash = sha(prefixLines.join("\n"));
    assert.equal(historyVersionSetOf(before), set);
    assert.equal(acceptsRateCounts(before), false);
    // Before the upgrade a count is refused by the writer (nothing signed).
    await assert.rejects(h.runtime().recordRateCount({ actorId: "bea", batches: [batch(1)] }), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "VERSION_SET");
    const plan = historyUpgradePlan(before);
    assert.deepEqual([plan.current, plan.alreadyAt, plan.requiredSignatures, plan.blockedBy], [set, false, 1, null]);
    const written = await h.owner.upgradeHistoryVersion({ to: "2.2", reason: "refusal accounting (version set 2.2)" });
    const after = h.state(), p = after.events.findIndex((e) => e.type === "HISTORY_VERSION_UPGRADED");
    assert.equal(after.events[p].id, written.eventId);
    assert.deepEqual(after.events[p].data.from, set);
    assert.equal(after.events[p].data.to, "2.2");
    assert.ok(after.events[p].data.controlAuthorization, "owner-signed");
    // The bytes of every earlier record are unchanged (the genesis stays as signed), and so is the state at p−1.
    assert.equal(sha(lines(h.historyFile).slice(0, prefixLines.length).join("\n")), prefixHash);
    assert.deepEqual(after.genesis.versions, before.genesis.versions);
    const prefix = replay(after.events.slice(0, p));
    assert.deepEqual([prefix.state.head, stateRootOf(prefix.state)], [before.head, stateRootOf(before)]);
    // The level is state, and a count is accepted from here on.
    assert.deepEqual([historyVersionSetOf(after), acceptsRateCounts(after), after.historyVersion.position, after.historyVersion.from], ["2.2", true, p, set]);
    await h.runtime().recordRateCount({ actorId: "bea", batches: [batch(3)] });
    assert.equal(rateCountsOf(h.state())[0].total, 3);
    assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
    assert.equal(h.owner.verify().ok, true);
  });
}

test("one-way and idempotent: a second upgrade is refused before signing (ALREADY_AT_VERSION), as is upgrading a 2.2 genesis", async (t) => {
  const h = await history(t, "2.0");
  await h.owner.upgradeHistoryVersion({ to: "2.2", reason: "first" });
  const head = h.state().head;
  await assert.rejects(h.owner.upgradeHistoryVersion({ to: "2.2", reason: "again" }), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "ALREADY_AT_VERSION");
  assert.deepEqual(h.state().head, head, "nothing written");
  assert.equal(historyUpgradePlan(h.state(), "2.2").alreadyAt, true);
  // A native 2.2 genesis (named: the default is 2.3 since version set 2.3).
  const g = await history(t, "2.2");
  await assert.rejects(g.owner.upgradeHistoryVersion({ to: "2.2", reason: "native" }), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "ALREADY_AT_VERSION");
  // Only "2.2" or "2.3" can be named (a downgrade cannot be expressed).
  await assert.rejects(h.owner.upgradeHistoryVersion({ to: "2.1", reason: "down" }), (e) => e.code === "INVALID_INPUT");
});

test("replay refuses a signed upgrade with the wrong `from`, a second upgrade, and one on a 2.2 genesis (TRANSITION_INVALID); the schema refuses other values", async (t) => {
  // A properly signed event with a wrong `from` (prepared and submitted directly, past the writer's check).
  const h = await history(t, "2.0");
  const wrong = await h.owner.prepareControlEvent({ type: "HISTORY_VERSION_UPGRADED", data: { from: "2.1", to: "2.2", reason: "wrong" } });
  await assert.rejects(h.owner.submitControlEvent(wrong, [await core.authorizeControlEvent(ownerSigner(h), wrong)]),
    (e) => /TRANSITION|the upgrade names from 2.1, but the history is at 2.0/.test(`${e.code} ${e.message}`));
  await h.owner.upgradeHistoryVersion({ to: "2.2", reason: "first" });
  const again = await h.owner.prepareControlEvent({ type: "HISTORY_VERSION_UPGRADED", data: { from: "2.0", to: "2.2", reason: "again" } });
  await assert.rejects(h.owner.submitControlEvent(again, [await core.authorizeControlEvent(ownerSigner(h), again)]),
    (e) => /already upgraded to 2\.2/.test(e.message));
  const g = await history(t, "2.2");
  const native = await g.owner.prepareControlEvent({ type: "HISTORY_VERSION_UPGRADED", data: { from: "2.1", to: "2.2", reason: "native" } });
  await assert.rejects(g.owner.submitControlEvent(native, [await core.authorizeControlEvent(ownerSigner(g), native)]),
    (e) => /genesis is already version set 2\.2/.test(e.message));
  // The schema: `from` 2.0|2.1|2.2|2.3, `to` 2.2|2.3|2.4 and later than `from`, a reason; nothing else (2.3 since 2.3, 2.4 since 2.4).
  const events = h.owner.exportHistory(), p = events.findIndex((e) => e.type === "HISTORY_VERSION_UPGRADED");
  for (const mutate of [(d) => { d.to = "2.5"; }, (d) => { d.from = "2.2"; }, (d) => { d.from = "2.3"; d.to = "2.3"; }, (d) => { d.from = "2.3"; d.to = "2.2"; }, (d) => { d.from = "2.4"; d.to = "2.4"; }, (d) => { delete d.reason; }, (d) => { d.extra = 1; }]) {
    const copy = JSON.parse(JSON.stringify(events.slice(0, p + 1)));
    mutate(copy[p].data);
    const r = replay(copy);
    assert.deepEqual([r.status, r.code, r.position], ["REJECTED", "EVENT_DATA_INVALID", p]);
  }
});

test("a REFUSALS_RATE_LIMITED before the upgrade position is refused by replay (the count needs 2.2 at its position)", async (t) => {
  // Built on a 2.2 history, then replayed under a 2.0 genesis is not possible (signatures bind the genesis); so: an
  // upgraded history whose count is moved before the upgrade by removing the upgrade fails at the count.
  const h = await history(t, "2.1");
  await h.owner.upgradeHistoryVersion({ to: "2.2", reason: "up" });
  await h.runtime().recordRateCount({ actorId: "bea", batches: [batch(2)] });
  const events = h.owner.exportHistory(), p = events.findIndex((e) => e.type === "HISTORY_VERSION_UPGRADED");
  const without = [...events.slice(0, p), ...events.slice(p + 1)];
  const r = replay(without);
  assert.equal(r.status, "REJECTED");
  assert.equal(r.position, p, "refused at the count, which now sits where the upgrade was");
  assert.match(r.reason, /version set 2\.2/, "for the version set (checked first), not only for the moved head");
});

test("under a 2-of-2 owner policy the upgrade needs both signatures (CONTROL_AUTHORIZATION_INVALID alone; passes co-signed)", async (t) => {
  const O1 = keyPairFromPrivateKey("ed25519", "owner:1", seed(0x7001)), O2 = keyPairFromPrivateKey("ed25519", "owner:2", seed(0x7002));
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-upgrade-2of2-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const owner = await createLocalOwner({ historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), signer: signerFromKeyPair(O1), witness: false, versionSet: "2.0", coOwnerKeys: [pub(O2)] });
  await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  assert.equal(historyUpgradePlan(openHistoryStore(join(dir, "history.jsonl"), { inspect: true, witness: false }).state()).requiredSignatures, 2);
  await assert.rejects(owner.upgradeHistoryVersion({ to: "2.2", reason: "alone" }), (e) => e.code === "CONTROL_AUTHORIZATION_INVALID" && e.detail.required === 2 && e.detail.present === 1);
  const prepared = await owner.prepareControlEvent({ type: "HISTORY_VERSION_UPGRADED", data: { from: "2.0", to: "2.2", reason: "co-signed" } });
  assert.equal(prepared.required, 2);
  await owner.submitControlEvent(prepared, await Promise.all([O1, O2].map((p) => core.authorizeControlEvent(signerFromKeyPair(p), prepared))));
  assert.equal(owner.exportHistory().at(-1).type, "HISTORY_VERSION_UPGRADED");
  assert.equal(owner.verify().ok, true);
});

test("the upgrade is a control event and NOT exempt from SUCCESSION_IN_PROGRESS (the branch-2 ruling)", () => {
  assert.equal(core.SUCCESSION_EXEMPT_TYPES.has("HISTORY_VERSION_UPGRADED"), false);
  assert.equal(core.CONTROL_EVENT_TYPES.has("HISTORY_VERSION_UPGRADED"), true);
  assert.equal(core.EVENT_TYPE_CODES.get("HISTORY_VERSION_UPGRADED"), 44);
});

test("a resumed store (snapshot, checkpoint) keeps the upgrade level: the state record `historyVersion`", async (t) => {
  const h = await history(t, "2.0");
  await h.owner.upgradeHistoryVersion({ to: "2.2", reason: "up" });
  await h.owner.checkpoint();
  await h.runtime().recordRateCount({ actorId: "bea", batches: [batch(4)] });
  const all = h.owner.exportHistory();
  h.owner.close();
  const resumed = openHistoryStore(h.historyFile, { witness: false, trust: "CHECKPOINT_RESUME" }).state();
  assert.equal(historyVersionSetOf(resumed), "2.2");
  assert.ok(core.stateRecordsOf(resumed).some((e) => e.kind === "historyVersion"));
  assert.deepEqual(stateRootOf(resumed), stateRootOf(replay(all).state));
});

test("the branch-2 ruling: during a succession the upgrade is refused (SUCCESSION_IN_PROGRESS, also in the plan); after abandonSuccession it is written", async (t) => {
  const O1 = keyPairFromPrivateKey("ed25519", "owner:1", seed(0x7101)), O2 = keyPairFromPrivateKey("ed25519", "owner:2", seed(0x7102));
  const byO2 = async (prepared) => [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)];
  const coSigned = async (handle, type, data) => {
    const prepared = await handle.prepareControlEvent({ type, data });
    return handle.submitControlEvent(prepared, [await core.authorizeControlEvent(signerFromKeyPair(O1), prepared), ...(await byO2(prepared))]);
  };
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-upgrade-succession-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const handle = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), signer: signerFromKeyPair(O1), witness: false, versionSet: "2.0", coOwnerKeys: [pub(O2)] });
  await handle.createAgent({ id: "bea" });
  await handle.createAgent({ id: "cal" });
  await handle.createRole({ id: "reviewer" });
  await handle.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await handle.declareSuccession({ id: "rule:1", from: "bea", to: "cal", role: "reviewer" });
  await handle.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const SUCC = { id: "h:1", rule: "rule:1", fromAgent: "bea", fromTenure: "shift:1", toAgent: "cal", toTenure: "shift:2", role: "reviewer", number: 2 };
  // The retire step is written, the transfer never is: a succession is in progress.
  await assert.rejects(handle.succeed(SUCC, { authorize: async (p) => { if (p.event.id.endsWith(":transfer")) throw new Error("gone"); return byO2(p); } }), /gone/);
  const state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  assert.equal(historyUpgradePlan(state()).blockedBy?.handoverId, "h:1");
  const data = { from: "2.0", to: "2.2", reason: "mid-handover" };
  await assert.rejects(coSigned(handle, "HISTORY_VERSION_UPGRADED", data), (e) => e.code === "TRANSITION_REJECTED" && e.detail?.reason === "SUCCESSION_IN_PROGRESS" && e.detail?.handoverId === "h:1");
  assert.equal(historyVersionSetOf(state()), "2.0", "nothing written");
  await handle.abandonSuccession({ id: "h:1" }, { authorize: byO2 });
  assert.equal(historyUpgradePlan(state()).blockedBy, null);
  await coSigned(handle, "HISTORY_VERSION_UPGRADED", { ...data, reason: "after the abandonment" });
  assert.equal(historyVersionSetOf(state()), "2.2");
  assert.equal(handle.verify().ok, true);
});

test("the torn-line ruling: an upgrade reported WRITE_UNCONFIRMED that did commit; a re-read shows it, and a second upgrade is refused (ALREADY_AT_VERSION)", async (t) => {
  const h = await history(t, "2.0");
  const fs = createRequire(import.meta.url)("node:fs"), fsync = fs.fsyncSync;
  let armed = false, failed = 0;
  // The line is written whole; the fsync that confirms it fails once (the outcome is then unknown to the writer).
  fs.fsyncSync = (fd) => { if (armed) { armed = false; failed += 1; throw Object.assign(new Error("EIO: i/o error, fsync"), { code: "EIO" }); } return fsync(fd); };
  syncBuiltinESMExports();
  t.after(() => { fs.fsyncSync = fsync; syncBuiltinESMExports(); });
  armed = true;
  await assert.rejects(h.owner.upgradeHistoryVersion({ to: "2.2", reason: "unconfirmed" }), (e) => e.code === "WRITE_UNCONFIRMED");
  assert.equal(failed, 1);
  fs.fsyncSync = fsync; syncBuiltinESMExports();
  h.owner.close();
  const reread = h.state();
  assert.equal(historyVersionSetOf(reread), "2.2", "the re-read shows the upgrade committed");
  assert.equal(replay(reread.events).status, "ACCEPTED");
  const again = core.openLocalOwner({ historyFile: h.historyFile, domain: reread.genesis.domain, owner: "operations", controller: "operator", now: () => Date.now(), witness: false });
  await assert.rejects(again.upgradeHistoryVersion({ to: "2.2", reason: "retry" }), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "ALREADY_AT_VERSION");
  assert.equal(h.state().events.filter((e) => e.type === "HISTORY_VERSION_UPGRADED").length, 1);
  again.close();
});
