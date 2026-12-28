// An owner key rotation cut off after a witness took its head and before the append, on a history whose witnesses are checked
// before reads (requireOnOpen, the default of `irontrellis init --witness`) and with no fresh answer at hand. The check that
// must open the gate completes the prepared rotation itself (docs/reference/witness-operations.md §7.1); before, the gate
// refused that append too, so the check failed and every command was refused for good. These rows fix what the check may let
// through the closed gate: that one prepared event, counted by the policy, and nothing else.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
import { windowsTestApproval } from "./support/windows-test-approval.mjs";

windowsTestApproval();
const { createLocalOwner, openLocalOwner, createLocalDomain, verifyHistoryWithWitnesses, RotationFault } = await import("../src/owner.ts");
const { setRotationFaultForTests, setStoreCutHookForTests } = await import("#test-seams");
const { openHistoryStore } = await import("../src/store.ts");
const { loadOwnerKeyFile, ownerKeyPathFor, pendingOwnerKeyPathFor, pendingNextOwnerKeyPathFor } = await import("../src/signer.ts");
const { WITNESS_POLICY_ENV, witnessConfigFingerprint, witnessStatePathFor, updateWitnessState } = await import("../src/witness-state.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { rotationBlocked } = await import("../src/windows-rotation.ts");
const { pendingRotationPathFor } = await import("../src/rotation-pending.ts");
const { rotationCompletingCheck } = await import("../src/owner-state.ts");
const tp = await import("../src/transparency/index.ts");
// The operator's minimum policy of one row is this account's own file: this program declares itself the operator (witness-hardening.test.mjs).
(await import("../src/trusted-input.ts")).setWitnessPolicyReader("operator");
afterEach(() => { setRotationFaultForTests(undefined); setStoreCutHookForTests(undefined); });

let clock = 7_000_000;
const now = () => (clock += 1);
const isKeyEvents = (url, init) => init.method === "POST" && url.pathname.endsWith("/key-events");
const at = (w) => (url) => url.origin === new URL(w.url).origin;

/** A history whose rotation stopped with the head of the rotation at the witnesses in `holders` and nowhere else. */
async function interrupted(t, { names, seed, quorum = 1, holders = names, requireOnOpen = true, cacheMs = 0, bound = names, between }) {
  const witnesses = await Promise.all(names.map((name, i) => startFakeWitness({ name: `gate-${name}`, seed: seed + i })));
  t.after(() => Promise.all(witnesses.map((w) => w.close())));
  const by = Object.fromEntries(names.map((name, i) => [name, witnesses[i]]));
  const directory = tracked(mkdtempSync(join(tmpdir(), "closed-gate-"))), historyFile = join(directory, "history.jsonl"), domain = createLocalDomain();
  const net = { hook: undefined, keyEvents: undefined };
  const fetch = async (url, init) => {
    const verdict = await net.hook?.(new URL(url), init);
    if (verdict === "drop") throw new TypeError("fetch failed: connection refused (test)");
    const response = await globalThis.fetch(url, init);
    if (verdict === "lose") { await response.text(); throw new TypeError("fetch failed: connection reset (test)"); }
    return response;
  };
  const config = (name) => ({ url: by[name].url, verifierKey: by[name].verifierKey });
  const policy = { witnesses: names.map(config), quorum, mode: "sync", requireOnOpen, cacheMs, fetch };
  const who = { historyFile, domain, owner: "owner", controller: "controller", now, witness: policy };
  // The history binds the witnesses it is created with; the others stand only in the policy of the handle.
  let owner = await createLocalOwner({ ...who, witness: { ...policy, witnesses: bound.map(config), quorum: Math.min(quorum, bound.length) } });
  await owner.flush();
  if (bound !== names) { owner.close(); resetWitnessViews(); owner = openLocalOwner(who); await owner.checkWitnesses(); }
  const pair = () => [historyFile, `${historyFile}.head`].map((path) => [path, readFileSync(path)]), early = pair();
  await owner.createAgent({ id: "agent:1" });
  await owner.flush();
  await between?.({ owner, historyFile, policy, config });
  const disk = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const before = disk().head, id = disk().eventHistoryHashes[0];
  let delivering = false;
  net.hook = (url, init) => {
    if (isKeyEvents(url, init)) { delivering = true; net.keyEvents = { path: url.pathname, body: init.body }; return holders.some((name) => at(by[name])(url)) ? "lose" : "drop"; }
    return delivering ? "drop" : undefined;
  };
  await assert.rejects(owner.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "ROTATION_OUTCOME_UNKNOWN");
  owner.close?.();
  net.hook = undefined;
  assert.deepEqual(names.map((name) => by[name].latest(id).position), names.map((name) => before.position + (holders.includes(name) ? 1 : 0)), "guard: who holds the head of the rotation");
  assert.deepEqual(disk().head, before, "guard: the file does not hold it");
  resetWitnessViews();
  return {
    by, net, historyFile, before, id, disk, policy, early,
    record: pendingRotationPathFor(historyFile),
    owner: () => openLocalOwner(who),
    store: (more = {}) => openHistoryStore(historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)), witness: policy, ...more }),
    left: () => [pendingRotationPathFor(historyFile), pendingOwnerKeyPathFor(historyFile), pendingNextOwnerKeyPathFor(historyFile)].filter(existsSync).length,
  };
}
/** What the command line's owner commands ask with (openWriter, cli/src/history.ts); no other caller does. */
const COMPLETES = rotationCompletingCheck();
const refusal = (error) => [error.code, error.detail?.reason];
const closedGate = (store, label) => assert.throws(() => store.state(), (e) => { assert.deepEqual(refusal(e), ["WITNESS_UNAVAILABLE", "NOT_CHECKED"], label); return true; }, label);
/** Refused by the check, nothing appended, the prepared record kept, the gate still closed. */
async function refusedCheck(h, store, reason, options = COMPLETES) {
  let error;
  try { await store.checkWitnesses(options); } catch (caught) { error = caught; }
  assert.deepEqual(refusal(error ?? {}), reason);
  assert.deepEqual(h.disk().head, h.before, "nothing appended");
  assert.equal(existsSync(h.record), true);
  return error;
}
const completed = (h) => {
  const state = h.disk();
  assert.deepEqual([state.head.position >= h.before.position + 1, state.events[h.before.position + 1].type], [true, "OWNER_KEYS_ROTATED"]);
};

test("the check completes the rotation the witness holds; then the gate is open, the owner writes with the new key, and the history verifies", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1301 });
  const oldKey = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)).keyId;
  const store = h.store();
  closedGate(store, "guard: the gate is closed before the check");
  const view = await store.checkWitnesses(COMPLETES);
  assert.deepEqual([view.consulted, view.required], [1, 1]);
  completed(h);
  assert.equal(store.state().head.position, h.before.position + 1);
  store.close();
  resetWitnessViews();
  const owner = h.owner();
  await owner.checkWitnesses(); // a new process, its gate closed again
  await owner.createAgent({ id: "agent:after" });
  owner.close?.();
  assert.equal(h.left(), 0, "record and staged keys are gone");
  assert.notEqual(loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)).keyId, oldKey);
  assert.deepEqual(h.by.one.latest(h.id), h.disk().head);
  const report = await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy });
  assert.equal(report.ok, true, report.failures.join("\n"));
});

test("only a caller that asks for it completes the rotation: the owner's handle (hook, resident guard, library host) and a plain check are refused as before, and told what does it", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1311 });
  const told = (error) => {
    assert.equal(error.detail.reason, "ROTATION_PENDING");
    assert.match(error.message, /^a remote witness holds the head of a prepared owner key rotation that this history does not hold yet: 0 of the 1 witness answers the policy needs/);
    assert.match(error.detail.errors[0].message, /holds the head of the owner key rotation prepared at position \d+.*completed by an owner command \(irontrellis witness sync\)/);
    return true;
  };
  const owner = h.owner();
  // The last three: words a public caller might write. They are what any unknown option is: nothing.
  const words = [{ completeRotation: true }, { completesRotation: true }, { ...COMPLETES }];
  for (const options of [undefined, { force: true }, ...words]) {
    await assert.rejects(owner.checkWitnesses(options), (e) => { assert.equal(e.code, "WITNESS_UNAVAILABLE"); return told(e); });
    await assert.rejects(owner.createAgent({ id: "agent:after" }), (e) => { assert.equal(e.code, "WITNESS_UNAVAILABLE"); return true; });
  }
  owner.close?.();
  resetWitnessViews();
  const store = h.store();
  for (const options of [{}, { force: true }, ...words]) told(await refusedCheck(h, store, ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"], options));
  closedGate(store, "still closed");
  store.close();
  resetWitnessViews();
  const reader = h.store({ signer: undefined }); // the command line's first open holds no key; the completion signs nothing
  await reader.checkWitnesses(COMPLETES);
  completed(h);
  // The internal way is no public name of the package.
  assert.deepEqual(Object.keys(await import("../src/index.ts")).filter((name) => /complet(es|ing)Rotation|rotationComplet/i.test(name)), []);
});

test("the first write of an owner's handle that has not asked the witnesses completes nothing through the closed gate either", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1461 });
  await assert.rejects(h.owner().createAgent({ id: "agent:after" }), (e) => { assert.equal(e.code, "WITNESS_UNAVAILABLE"); return true; });
  assert.deepEqual(h.disk().head, h.before, "nothing appended");
});

test("cut off before the witness took it: the check opens the gate and appends nothing; the next owner write delivers the rotation again and completes it", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1321, holders: [] });
  const store = h.store();
  await store.checkWitnesses(COMPLETES);
  assert.deepEqual(store.state().head, h.before);
  store.close();
  resetWitnessViews();
  await h.owner().createAgent({ id: "agent:after" });
  assert.equal(h.left(), 0);
  assert.deepEqual(h.disk().events.slice(h.before.position + 1).map((event) => event.type), ["OWNER_KEYS_ROTATED", "AGENT_CREATED"]);
});

test("two of three needed: one witness that holds the head is not enough, nothing is appended and the gate stays closed; a second one that confirms this copy makes it enough", async (t) => {
  const h = await interrupted(t, { names: ["one", "two", "three"], seed: 1331, quorum: 2, holders: ["one"] });
  h.by.two.down = true; h.by.three.down = true;
  const store = h.store();
  const error = await refusedCheck(h, store, ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"]);
  assert.deepEqual([error.detail.consulted, error.detail.required, error.detail.errors.length], [0, 2, 3]);
  assert.ok(error.detail.errors.some((e) => e.message.includes("holds the head of the owner key rotation prepared at position")), JSON.stringify(error.detail.errors));
  closedGate(store, "the gate stays closed");
  h.by.two.down = false;
  await store.checkWitnesses(COMPLETES);
  completed(h);
  assert.equal(store.state().head.position, h.before.position + 1);
});

test("two of three needed and two hold the head: completed; the third stays down", async (t) => {
  const h = await interrupted(t, { names: ["one", "two", "three"], seed: 1341, quorum: 2, holders: ["one", "two"] });
  h.by.three.down = true;
  const store = h.store();
  await store.checkWitnesses(COMPLETES);
  completed(h);
});

/** An old-key statement for another event at the rotation's position, straight to one witness: a copy that went on by another way. */
async function otherHead(h, w) {
  const state = h.disk(), signer = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)), { head } = state;
  const signed = await tp.signHeadStatement(signer, { version: tp.HEAD_STATEMENT_VERSION, historyId: h.id, domain: state.genesis.domain,
    head: { hash: `0x${"ab".repeat(32)}`, position: head.position + 1, canonicalTime: head.canonicalTime + 1 }, previous: { hash: head.hash, position: head.position } });
  const answer = await globalThis.fetch(`${w.url}/v1/histories/${h.id}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(signed) });
  assert.equal(answer.status, 201, await answer.text());
  assert.equal(w.latest(h.id).position, head.position + 1);
}
test("another witness holds another head at that position: the alarm, nothing appended", async (t) => {
  const h = await interrupted(t, { names: ["one", "two"], seed: 1351, quorum: 2, holders: ["one"] });
  await otherHead(h, h.by.two);
  await refusedCheck(h, h.store(), ["ROLLBACK_DETECTED", "WITNESS_AHEAD"]);
});

test("the one witness holds another head than the prepared one: the alarm, nothing appended", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1361, holders: [] });
  await otherHead(h, h.by.one);
  await refusedCheck(h, h.store(), ["ROLLBACK_DETECTED", "WITNESS_AHEAD"]);
});

test("an answer that does not verify is no answer: refused, nothing appended", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1371 });
  h.by.one.state.latestNote = "strip";
  await refusedCheck(h, h.store(), ["WITNESS_UNAVAILABLE", "INVALID_ANSWER"]);
  h.by.one.state.latestNote = undefined;
  const store = h.store();
  await store.checkWitnesses(COMPLETES);
  completed(h);
});

/** A head refusal of one witness, remembered in the side file as this process would write it; `undefined` takes it away. */
function rememberRefusal(h, name, refused = { code: "WITNESS_REJECTED", message: "refused (test)", position: h.before.position, detectedAt: Date.now(), config: witnessConfigFingerprint(h.policy.witnesses.find((w) => w.verifierKey === h.by[name].verifierKey)) }) {
  updateWitnessState(witnessStatePathFor(h.historyFile), h.id, (doc) => ({ ...doc, witnesses: Object.fromEntries(Object.entries(doc.witnesses).map(([origin, { headRefused, ...entry }]) =>
    [origin, entry.verifierKey !== h.by[name].verifierKey ? { ...entry, ...(headRefused === undefined ? {} : { headRefused }) } : { ...entry, ...(refused === null ? {} : { headRefused: refused }) }])) }));
}
test("the only witness holds the head and has a remembered head refusal: nothing appended, and the refusal does not promise that witness sync helps", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1381 });
  rememberRefusal(h, "one");
  const error = await refusedCheck(h, h.store(), ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"]);
  assert.match(error.message, /it refused an earlier head statement \(WITNESS_REJECTED at position \d+\) and is left out of the count until it accepts one, so its answer completes nothing/);
  assert.doesNotMatch(error.message, /witness sync/);
  assert.deepEqual(error.detail.headRefused, [h.by.one.url]);
});

test("a remembered head refusal of the holder decides also where the other witness is enough for the policy: the check ends well for this copy, nothing is appended; without it the rotation is completed", async (t) => {
  const h = await interrupted(t, { names: ["one", "two"], seed: 1384, quorum: 2, holders: ["one"] });
  rememberRefusal(h, "one");
  const store = h.store();
  const view = await store.checkWitnesses(COMPLETES);
  assert.deepEqual([view.consulted, view.required], [1, 1], "guard: the second witness alone is enough for the policy");
  assert.deepEqual([h.disk().head, existsSync(h.record)], [h.before, true], "nothing appended");
  store.close();
  resetWitnessViews();
  rememberRefusal(h, "one", null);
  await h.store().checkWitnesses(COMPLETES);
  completed(h);
});

test("the prepared record is changed while the witnesses are asked: only the counted event passes, so nothing is appended", async (t) => {
  const h = await interrupted(t, { names: ["one", "two"], seed: 1391 });
  // Two answers are needed with quorum 1 of 2. The second waits until the record on disk is another one.
  const store = h.store(), original = readFileSync(h.record, "utf8");
  let swapped = false;
  h.net.hook = async (url, init) => {
    if (swapped || !at(h.by.two)(url) || init.method !== "GET" || !/^\/v1\/histories\//.test(url.pathname)) return undefined;
    await new Promise((resolve) => setTimeout(resolve, 300)); // the first witness's answer is in
    swapped = true;
    const record = JSON.parse(original);
    assert.equal(original.split(`"createdAt":${record.createdAt}`).length, 2, "guard: the field is there once");
    writeFileSync(h.record, original.replace(`"createdAt":${record.createdAt}`, `"createdAt":${record.createdAt + 1}`), { mode: 0o600 });
    return undefined;
  };
  let error;
  try { await store.checkWitnesses(COMPLETES); } catch (caught) { error = caught; }
  assert.equal(swapped, true, "guard: the record was changed in between");
  assert.ok(error !== undefined, "the check refuses");
  assert.deepEqual(h.disk().head, h.before, "nothing appended");
  assert.throws(() => store.state(), (e) => { assert.ok(["WITNESS_UNAVAILABLE", "ROLLBACK_DETECTED"].includes(e.code), e.code); return true; });
});

test("the gate lets one append through and no other: while the check waits, a write of the same handle is refused", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1401 });
  const store = h.store(), seen = [];
  setStoreCutHookForTests((point) => { if (point === "before-append") seen.push(h.disk().head.position); });
  let during;
  h.net.hook = (url, init) => { if (during === undefined && init.method === "GET") { try { store.state(); during = "SERVED"; } catch (error) { during = refusal(error); } } return undefined; };
  await store.checkWitnesses(COMPLETES);
  assert.deepEqual(during, ["WITNESS_UNAVAILABLE", "NOT_CHECKED"]);
  assert.deepEqual(seen, [h.before.position], "one append, on the head the record names");
  completed(h);
});

test("the witness goes away right after the append: the rotation is recorded, the check fails and the gate stays closed until a check ends well", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1411 });
  const store = h.store();
  h.net.hook = () => (h.disk().head.position > h.before.position ? "drop" : undefined);
  await assert.rejects(store.checkWitnesses(COMPLETES), (e) => { assert.deepEqual(refusal(e), ["WITNESS_UNAVAILABLE", "UNREACHABLE"]); return true; });
  completed(h);
  closedGate(store, "still closed");
  h.net.hook = undefined;
  await store.checkWitnesses(COMPLETES);
  assert.equal(store.state().head.position, h.before.position + 1);
});

for (const point of ["before-append", "line-appended", "before-reply"]) {
  test(`stopped again during the completion (${point}): the next check ends it, with one rotation in the file`, async (t) => {
    const h = await interrupted(t, { names: ["one"], seed: 1421 + point.length });
    const store = h.store();
    let stopped = 0;
    setStoreCutHookForTests((name) => { if (name === point && stopped === 0) { stopped += 1; throw new RotationFault(point); } });
    try { await store.checkWitnesses(COMPLETES); } catch { /* stopped, or the failed append is what the check reports */ }
    setStoreCutHookForTests(undefined);
    assert.equal(stopped, 1, "guard: stopped at that point");
    try { store.close(); } catch { /* its state is what the next process finds */ }
    resetWitnessViews();
    const next = h.store();
    await next.checkWitnesses(COMPLETES);
    next.close();
    completed(h);
    const owner = h.owner();
    await owner.checkWitnesses();
    await owner.createAgent({ id: "agent:after" });
    assert.equal(h.disk().events.filter((event) => event.type === "OWNER_KEYS_ROTATED").length, 1);
    owner.close?.();
    assert.equal((await verifyHistoryWithWitnesses(h.historyFile, { witness: h.policy })).ok, true);
  });
}

test("stopped after the append of the rotation itself: the check opens the gate as before", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1451 });
  await h.store().checkWitnesses(COMPLETES);
  resetWitnessViews();
  const again = h.store();
  await again.checkWitnesses(COMPLETES);
  assert.equal(again.state().head.position, h.before.position + 1);
});

test("without the staged keys the rotation is not completed: the alarm, as before", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1471 });
  const kept = readFileSync(pendingOwnerKeyPathFor(h.historyFile));
  rmSync(pendingOwnerKeyPathFor(h.historyFile));
  await refusedCheck(h, h.store(), ["ROLLBACK_DETECTED", "WITNESS_AHEAD"]);
  writeFileSync(pendingOwnerKeyPathFor(h.historyFile), kept, { mode: 0o600 });
  resetWitnessViews();
  await h.store().checkWitnesses(COMPLETES);
  completed(h);
});

for (const requireOnOpen of [true, false]) {
  test(`Windows refuses the publication (the refusal put in at the append): the check names that refusal, never an unreachable witness (gate ${requireOnOpen ? "closed" : "open"})`, async (t) => {
    const h = await interrupted(t, { names: ["one"], seed: requireOnOpen ? 1481 : 1491, requireOnOpen });
    const store = h.store();
    setStoreCutHookForTests((name) => { if (name === "before-append") throw rotationBlocked("HELPER_NOT_APPROVED", "publication", h.historyFile); });
    let error;
    try { await store.checkWitnesses(requireOnOpen ? COMPLETES : { force: true }); } catch (caught) { error = caught; }
    setStoreCutHookForTests(undefined);
    assert.deepEqual([...refusal(error ?? {}), error?.detail?.token], ["READ_UNAVAILABLE", "ROTATION_PUBLICATION_BLOCKED", "HELPER_NOT_APPROVED"]);
    assert.deepEqual(h.disk().head, h.before, "nothing appended");
    store.close();
    resetWitnessViews();
    const again = h.store();
    await again.checkWitnesses(requireOnOpen ? COMPLETES : { force: true });
    completed(h);
  });
}

for (const [what, swap] of [
  ["the prepared record names another time", (h) => { const text = readFileSync(h.record, "utf8"), { createdAt } = JSON.parse(text); writeFileSync(h.record, text.replace(`"createdAt":${createdAt}`, `"createdAt":${createdAt + 1}`)); }],
  ["the event in the prepared record is another one", (h) => { const text = readFileSync(h.record, "utf8"), { event } = JSON.parse(text); writeFileSync(h.record, text.replaceAll(event.id, `${event.id.slice(0, -1)}${event.id.endsWith("0") ? "1" : "0"}`)); }],
  ["the prepared record is another history's", (h, other) => writeFileSync(h.record, readFileSync(other.record))],
  ["the staged owner key is another one", (h, other) => writeFileSync(pendingOwnerKeyPathFor(h.historyFile), readFileSync(pendingOwnerKeyPathFor(other.historyFile)))],
  ["the staged next key is another one", (h, other) => writeFileSync(pendingNextOwnerKeyPathFor(h.historyFile), readFileSync(pendingNextOwnerKeyPathFor(other.historyFile)))],
]) {
  test(`after the stop, ${what}: the alarm, nothing appended; with the right files back it is completed`, async (t) => {
    const h = await interrupted(t, { names: ["one"], seed: 1501 }), other = await interrupted(t, { names: ["one"], seed: 1511 });
    const paths = [h.record, pendingOwnerKeyPathFor(h.historyFile), pendingNextOwnerKeyPathFor(h.historyFile)], kept = paths.map((path) => readFileSync(path));
    swap(h, other);
    assert.ok(paths.some((path, i) => !readFileSync(path).equals(kept[i])), "guard: a file is another one now");
    await refusedCheck(h, h.store(), ["ROLLBACK_DETECTED", "WITNESS_AHEAD"]);
    paths.forEach((path, i) => writeFileSync(path, kept[i], { mode: 0o600 }));
    resetWitnessViews();
    await h.store().checkWitnesses(COMPLETES);
    completed(h);
  });
}

test("the history was cut back below the prepared rotation: the alarm, nothing appended", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1521 });
  for (const [path, bytes] of h.early) writeFileSync(path, bytes, { mode: 0o600 });
  const cut = h.disk().head;
  assert.ok(cut.position < h.before.position, "guard: cut back");
  await assert.rejects(h.store().checkWitnesses(COMPLETES), (e) => { assert.deepEqual(refusal(e), ["ROLLBACK_DETECTED", "WITNESS_AHEAD"]); return true; });
  assert.deepEqual([h.disk().head, existsSync(h.record)], [cut, true]);
});

test("a copy made while the rotation was prepared comes back after the history went on: the alarm, nothing appended", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1531 }), folder = dirname(h.historyFile);
  const copy = readdirSync(folder).map((name) => [join(folder, name), readFileSync(join(folder, name))]);
  await h.store().checkWitnesses(COMPLETES);
  resetWitnessViews();
  const owner = h.owner();
  await owner.checkWitnesses();
  await owner.createAgent({ id: "agent:after" });
  await owner.flush();
  owner.close?.();
  assert.ok(h.by.one.latest(h.id).position > h.before.position + 1, "guard: the witness is past the rotation");
  for (const name of readdirSync(folder)) rmSync(join(folder, name), { recursive: true });
  for (const [path, bytes] of copy) writeFileSync(path, bytes, { mode: 0o600 });
  resetWitnessViews();
  await refusedCheck(h, h.store(), ["ROLLBACK_DETECTED", "WITNESS_AHEAD"]);
});

test("two owner commands at once: both checks end well, with one rotation in the file", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1541 }), stores = [h.store(), h.store()];
  const ends = await Promise.allSettled(stores.map((store) => store.checkWitnesses(COMPLETES)));
  assert.deepEqual(ends.map((end) => end.reason?.message ?? end.status), ["fulfilled", "fulfilled"]);
  completed(h);
  assert.deepEqual([h.disk().head.position, ...stores.map((store) => store.state().head.position)], Array(3).fill(h.before.position + 1));
});

test("the old owner key is held elsewhere and does not answer: the rotation is completed all the same, for it needs no signature", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1551 });
  const { signHashSync: _sync, ...key } = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile));
  const silent = { ...key, signHash: async () => { throw new Error("no answer (test)"); } };
  await h.store({ signer: silent }).checkWitnesses(COMPLETES);
  completed(h);
});

/** Runs `act` once, while the named witness's first history answer is held back and the others' are in. */
function whileAsking(h, name, act) {
  let done = false;
  h.net.hook = async (url, init) => {
    if (done || !at(h.by[name])(url) || init.method !== "GET" || !/^\/v1\/histories\//.test(url.pathname)) return undefined;
    done = true;
    await new Promise((resolve) => setTimeout(resolve, 300));
    act();
    return undefined;
  };
  return () => done;
}
for (const [what, pathFor] of [["owner key", pendingOwnerKeyPathFor], ["next key", pendingNextOwnerKeyPathFor]]) {
  test(`the staged ${what} goes away while the second witness is asked: nothing appended (nobody would hold the new key), the alarm names the file; with it back the rotation is completed`, async (t) => {
    const h = await interrupted(t, { names: ["one", "two"], seed: what === "owner key" ? 1561 : 1565, holders: ["one"] });
    const path = pathFor(h.historyFile), kept = readFileSync(path);
    const taken = whileAsking(h, "two", () => rmSync(path));
    const error = await refusedCheck(h, h.store(), ["ROLLBACK_DETECTED", "WITNESS_AHEAD"]);
    assert.equal(taken(), true, "guard: taken away during the check");
    assert.match(error.detail.supersede, /its staged .* is gone; it is not appended/);
    h.net.hook = undefined;
    writeFileSync(path, kept, { mode: 0o600 });
    resetWitnessViews();
    await h.store().checkWitnesses(COMPLETES);
    completed(h);
  });
}
test("the staged owner key goes away while the append waits for the writer lock, with the gate open (no check before reads): nothing appended, the alarm names the file", async (t) => {
  const h = await interrupted(t, { names: ["one"], seed: 1569, requireOnOpen: false });
  const other = h.store(), store = h.store(), path = pendingOwnerKeyPathFor(h.historyFile), kept = readFileSync(path);
  let release;
  const held = other.withExclusiveWriter(() => new Promise((resolve) => { release = resolve; }));
  const ended = refusedCheck(h, store, ["ROLLBACK_DETECTED", "WITNESS_AHEAD"], { force: true });
  await new Promise((resolve) => setTimeout(resolve, 400)); // the answer is in, the keys were looked at, the append waits
  rmSync(path);
  release();
  await held;
  assert.match((await ended).detail.supersede, /its staged owner key file .* is gone; it is not appended/);
  writeFileSync(path, kept, { mode: 0o600 });
  resetWitnessViews();
  await h.store().checkWitnesses({ force: true });
  completed(h);
});

test("an answer this process remembers does not count beside the holder: refused, nothing appended; a new process asks both and completes it", async (t) => {
  const h = await interrupted(t, { names: ["one", "two"], seed: 1573, holders: ["one"], cacheMs: 60_000 });
  updateWitnessState(witnessStatePathFor(h.historyFile), h.id, (doc) => ({ ...doc, witnesses: Object.fromEntries(Object.entries(doc.witnesses).map(([origin, { latest: _latest, ...entry }]) => [origin, entry])) }));
  const store = h.store();
  h.by.one.down = true;
  await refusedCheck(h, store, ["WITNESS_UNAVAILABLE", "UNREACHABLE"]);
  h.by.one.down = false;
  const asked = h.by.two.state.requests.length;
  await refusedCheck(h, store, ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"]);
  assert.equal(h.by.two.state.requests.length, asked, "guard: the second witness was not asked again");
  store.close();
  resetWitnessViews();
  await h.store().checkWitnesses(COMPLETES);
  completed(h);
});

for (const [what, change, reason] of [
  ["denies the registration it signed", (h) => h.by.two.histories.delete(h.id), ["WITNESS_INVALID_RESPONSE", "REGISTRATION_DENIED"]],
  ["shows a split view", (h) => h.by.two.splitView(), ["WITNESS_SPLIT_VIEW", undefined]],
]) {
  test(`the holder alone is enough for the policy, but the other witness ${what}: that finding, nothing appended`, async (t) => {
    const h = await interrupted(t, { names: ["one", "two"], seed: what.startsWith("denies") ? 1577 : 1581, quorum: 2, holders: ["one"] });
    change(h);
    await refusedCheck(h, h.store(), reason);
  });
}

test("the holder stands only in the policy of the handle and the witness the history binds is silent: nothing appended; with the bound one's answer it is completed", async (t) => {
  const h = await interrupted(t, { names: ["one", "two"], seed: 1585, quorum: 2, holders: [], bound: ["one"] });
  // The command gives a rotation only to bound witnesses; here the other one gets it from someone who has the request.
  const given = await globalThis.fetch(h.by.two.url + h.net.keyEvents.path, { method: "POST", headers: { "content-type": "application/json" }, body: h.net.keyEvents.body });
  assert.deepEqual([given.ok, h.by.two.latest(h.id).position], [true, h.before.position + 1], "guard: the other witness holds the rotation");
  h.by.one.down = true;
  const store = h.store();
  const { consulted, required } = (await refusedCheck(h, store, ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"])).detail;
  assert.deepEqual([consulted, required], [0, 1], "guard: one answer is enough for the policy as a whole, and the holder would be that one");
  h.by.one.down = false;
  await store.checkWitnesses(COMPLETES);
  completed(h);
});

test("the holder is enough for the history's policy, but the operator's minimum policy needs the other witness, which is silent: nothing appended; without the minimum it is completed", async (t) => {
  const h = await interrupted(t, { names: ["one", "two"], seed: 1589, quorum: 2, holders: ["two"] });
  h.by.one.down = true;
  const file = join(tracked(mkdtempSync(join(tmpdir(), "closed-gate-minimum-"))), "irontrellis-witness-policy.json");
  writeFileSync(file, JSON.stringify({ witnesses: [{ url: h.by.one.url, verifierKey: h.by.one.verifierKey }], requireOnOpen: true }), { mode: 0o600 });
  const had = process.env[WITNESS_POLICY_ENV];
  process.env[WITNESS_POLICY_ENV] = file;
  try {
    const store = h.store();
    await refusedCheck(h, store, ["WITNESS_UNAVAILABLE", "ROTATION_PENDING"]);
    store.close();
  } finally { if (had === undefined) delete process.env[WITNESS_POLICY_ENV]; else process.env[WITNESS_POLICY_ENV] = had; }
  resetWitnessViews();
  await h.store().checkWitnesses(COMPLETES);
  completed(h);
});

test("the gate closed under an open handle because the history got a new signed witness requirement: no check of that handle completes the rotation; a new handle does", async (t) => {
  let early;
  const h = await interrupted(t, { names: ["one", "two"], seed: 1593, requireOnOpen: false, bound: ["one"], between: async ({ owner, historyFile, policy, config }) => {
    early = openHistoryStore(historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)), witness: policy });
    await early.checkWitnesses();
    await owner.addWitness(config("two"));
  } });
  const ends = [];
  for (let i = 0; i < 3; i += 1) { try { await early.checkWitnesses(COMPLETES); ends.push("done"); } catch (error) { ends.push(refusal(error).join(" ")); } }
  assert.deepEqual(ends, Array(3).fill("WITNESS_UNAVAILABLE ROTATION_PENDING"));
  assert.deepEqual(h.disk().head, h.before, "nothing appended");
  early.close();
  resetWitnessViews();
  await h.store().checkWitnesses(COMPLETES);
  completed(h);
});
