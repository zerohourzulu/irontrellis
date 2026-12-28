// KNOWN-ISSUES 69 (founder decision 4cb): the published-identity check in the programming interface. verifyHistory (and
// its async and witness forms) and verifyExportView take expectHistoryId / expectOwnerKeys, the history id and first owner
// keys the history's owner published, and report `identity`; a different value is a failure (HISTORY_ID_MISMATCH,
// OWNER_KEYS_MISMATCH). Without expectations `ok` is unchanged. The CLI's --expect-* options use the same comparison.
import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, verifyHistory, verifyHistoryAsync, verifyHistoryWithWitnesses, verifyExportView } = core;
const code = (value) => (e) => e.code === value;

async function history(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki69-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 100;
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), witness: false });
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  const events = owner.exportHistory();
  const id = core.replay(events).state.eventHistoryHashes[0], keys = owner.ownerKeyStatus().ownerKeys.map((k) => k.credential.toLowerCase());
  const view = owner.exportView({ fromPosition: 0, toPosition: events.length - 1 });
  owner.close();
  return { historyFile, id, keys, view };
}
const other = "0x" + "ab".repeat(32);

test("KNOWN-ISSUES 69: verifyHistory confirms the published history id and first owner keys, and refuses others", async (t) => {
  const h = await history(t), h2 = await history(t);
  // The behavior first (decision 4cb): another history checked against the first one's published identity fails.
  assert.equal(verifyHistory(h2.historyFile, { allowUnpinned: true, expectHistoryId: h.id, expectOwnerKeys: h.keys }).ok, false, "a substitute history is refused");
  const plain = verifyHistory(h.historyFile, { allowUnpinned: true });
  assert.equal(plain.ok, true);
  assert.deepEqual([plain.identity.confirmed, plain.identity.historyId, plain.identity.ownerKeys, plain.identity.expected], [false, h.id, h.keys, { historyId: null, ownerKeys: null }]);

  const confirmed = verifyHistory(h.historyFile, { allowUnpinned: true, expectHistoryId: h.id.toUpperCase().replace("0X", "0x"), expectOwnerKeys: h.keys });
  assert.deepEqual([confirmed.ok, confirmed.identity.confirmed, confirmed.identity.mismatches], [true, true, []]);

  const wrongId = verifyHistory(h.historyFile, { allowUnpinned: true, expectHistoryId: other });
  assert.equal(wrongId.ok, false);
  assert.deepEqual(wrongId.identity.mismatches.map((m) => m.code), ["HISTORY_ID_MISMATCH"]);
  assert.ok(wrongId.failures.includes(`HISTORY_ID_MISMATCH: the history id is ${h.id}, not the expected ${other}`));

  const wrongKeys = verifyHistory(h.historyFile, { allowUnpinned: true, expectOwnerKeys: [other] });
  assert.deepEqual([wrongKeys.ok, wrongKeys.identity.mismatches.map((m) => m.code)], [false, ["OWNER_KEYS_MISMATCH"]]);

  // Decision 4cb's case: another history (its own owner key) checked against the first one's published identity.
  const substitute = verifyHistory(h2.historyFile, { allowUnpinned: true, expectHistoryId: h.id, expectOwnerKeys: h.keys });
  assert.deepEqual([substitute.ok, substitute.identity.confirmed, substitute.identity.mismatches.map((m) => m.code)], [false, false, ["HISTORY_ID_MISMATCH", "OWNER_KEYS_MISMATCH"]]);

  for (const verify of [(o) => verifyHistoryAsync(h.historyFile, o), (o) => verifyHistoryWithWitnesses(h.historyFile, { ...o, witness: false })]) {
    const good = await verify({ allowUnpinned: true, expectHistoryId: h.id, expectOwnerKeys: h.keys }), bad = await verify({ allowUnpinned: true, expectOwnerKeys: [other] });
    assert.deepEqual([good.ok, good.identity.confirmed, bad.ok, bad.identity.mismatches.map((m) => m.code)], [true, true, false, ["OWNER_KEYS_MISMATCH"]]);
  }
  for (const bad of [{ expectHistoryId: "0x12" }, { expectOwnerKeys: [] }, { expectOwnerKeys: ["nope"] }, { expectOwnerKeys: "0x" + "ab".repeat(32) }]) {
    assert.throws(() => verifyHistory(h.historyFile, { allowUnpinned: true, ...bad }), code("INVALID_INPUT"), JSON.stringify(bad));
  }
});

// The package's README said that verifyHistory has no option for this; it has had both since 1.0.0-rc.3.
test("KNOWN-ISSUES 69: the README's limit \"a file vouches only for itself\" names the options that compare the identity, and they do what it says", async (t) => {
  const h = await history(t), substitute = await history(t);
  const options = { allowUnpinned: true };
  assert.equal(verifyHistory(substitute.historyFile, options).ok, true, "without expected values a substitute verifies just as cleanly");
  const refused = verifyHistory(substitute.historyFile, { ...options, expectHistoryId: h.id, expectOwnerKeys: h.keys });
  assert.deepEqual([refused.ok, refused.identity.mismatches.map((m) => m.code)], [false, ["HISTORY_ID_MISMATCH", "OWNER_KEYS_MISMATCH"]]);
  assert.equal(verifyHistory(h.historyFile, { ...options, expectHistoryId: h.id, expectOwnerKeys: h.keys }).identity.confirmed, true);
  const limit = readFileSync(new URL("../README.md", import.meta.url), "utf8").split("\n").filter((line) => line.startsWith("- **A file vouches only for itself.**"));
  assert.equal(limit.length, 1);
  assert.doesNotMatch(limit[0], /no option/);
  for (const word of ["`expectHistoryId`", "`expectOwnerKeys`", "`HISTORY_ID_MISMATCH`", "`OWNER_KEYS_MISMATCH`", "`identity.confirmed`"]) assert.ok(limit[0].includes(word), word);
});

/** Every file beside the history whose name starts with its name (the pin `<history>.head` and the side files), with its sha256. */
const sideFiles = (historyFile) => {
  const dir = dirname(historyFile), base = basename(historyFile);
  return Object.fromEntries(readdirSync(dir).filter((name) => name.startsWith(base)).sort()
    .map((name) => [name, createHash("sha256").update(readFileSync(join(dir, name))).digest("hex")]));
};

// Astra's review of the port (093224Z), the Coordinator's ruling: a mismatch is found BEFORE anything is written. With
// acceptRollback, the substituted file was re-pinned by the open and the mismatch reported only afterwards.
test("KNOWN-ISSUES 69: with acceptRollback, a substituted history whose id is not the expected one is refused before anything is re-pinned or written; the mismatch is the first failure", async (t) => {
  const h = await history(t), h2 = await history(t);
  copyFileSync(h2.historyFile, h.historyFile); // h's pin and side files stay; its history is now another one
  const before = sideFiles(h.historyFile);
  assert.ok(Object.keys(before).includes(`${basename(h.historyFile)}.head`), `the pin is there: ${Object.keys(before)}`);
  for (const verify of [(o) => verifyHistory(h.historyFile, o), (o) => verifyHistoryAsync(h.historyFile, o)]) {
    const report = await verify({ acceptRollback: true, expectHistoryId: h.id });
    assert.deepEqual(sideFiles(h.historyFile), before, "nothing re-pinned or written: the pin and every side file are byte-identical");
    assert.equal(report.ok, false);
    assert.match(report.failures[0], /^HISTORY_ID_MISMATCH: /, JSON.stringify(report.failures));
    assert.deepEqual(report.identity.mismatches.map((m) => m.code), ["HISTORY_ID_MISMATCH"]);
  }
  // Without acceptRollback the pin's own failure is there too, after the mismatch.
  const plain = verifyHistory(h.historyFile, { expectHistoryId: h.id });
  assert.equal(plain.ok, false);
  assert.match(plain.failures[0], /^HISTORY_ID_MISMATCH: /, JSON.stringify(plain.failures));
  assert.ok(plain.failures.length > 1, `the pin failure follows: ${JSON.stringify(plain.failures)}`);
  // Control: the matching identity (the substitute's own) still re-pins as acceptRollback asks.
  const accepted = verifyHistory(h.historyFile, { acceptRollback: true, expectHistoryId: h2.id });
  assert.deepEqual(accepted.identity.mismatches, []);
  assert.notDeepEqual(sideFiles(h.historyFile), before, "the re-pin was written");
});

// Astra's trace (094033Z), the Coordinator's ruling: as the CLI does, a mismatch found on the read-only open stops before any
// witness is asked.
test("KNOWN-ISSUES 69: verifyHistoryWithWitnesses with a mismatched expectation asks no witness; the mismatch is the first failure", async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const w = await startFakeWitness({ name: "ki69-no-witness-call", seed: 690 });
  t.after(() => w.close());
  const h = await history(t);
  let calls = 0;
  const witness = { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch: async (...args) => { calls += 1; return globalThis.fetch(...args); } };
  const wrong = await verifyHistoryWithWitnesses(h.historyFile, { allowUnpinned: true, witness, allowUnreachableWitness: true, expectHistoryId: other });
  // The behavior first: no request reached the witness.
  assert.equal(calls, 0, "no witness was asked for a history that is not the published one");
  assert.equal(wrong.ok, false);
  assert.match(wrong.failures[0], /^HISTORY_ID_MISMATCH: /, JSON.stringify(wrong.failures));
  // Control: the matching identity asks the witness as usual.
  const right = await verifyHistoryWithWitnesses(h.historyFile, { allowUnpinned: true, witness, allowUnreachableWitness: true, expectHistoryId: h.id });
  assert.ok(calls > 0, "the witness was asked for the published history");
  assert.deepEqual(right.identity.mismatches, []);
});

test("KNOWN-ISSUES 69: verifyExportView confirms the published identity; a different history id is the first failure", async (t) => {
  const h = await history(t);
  // The behavior first: a view checked against another history id fails.
  assert.equal(verifyExportView(h.view, { expectHistoryId: other }).ok, false, "a view of another history id is refused");
  assert.equal(verifyExportView(h.view).identity.confirmed, false);
  const confirmed = verifyExportView(h.view, { expectHistoryId: h.id, expectOwnerKeys: h.keys });
  assert.deepEqual([confirmed.ok, confirmed.identity.confirmed, confirmed.identity.historyId, confirmed.identity.ownerKeys], [true, true, h.id, h.keys]);
  const wrong = verifyExportView(h.view, { expectHistoryId: other, expectOwnerKeys: [other] });
  assert.deepEqual([wrong.ok, wrong.identity.mismatches.map((m) => m.code)], [false, ["HISTORY_ID_MISMATCH", "OWNER_KEYS_MISMATCH"]]);
  assert.match(wrong.failures[0], /^HISTORY_ID_MISMATCH: /);
  assert.throws(() => verifyExportView(h.view, { expectOwnerKeys: ["nope"] }), code("INVALID_INPUT"));
});

// KNOWN-ISSUES 98: a file replaced AFTER the identity check (and before the open that re-pins, or the read the witnesses
// are asked about) was re-pinned, or sent to the witnesses, before the mismatch was reported. The check is now repeated on
// the exact state that is re-pinned or sent, before the write or the request.
test("KNOWN-ISSUES 98: with acceptRollback, a history replaced between the identity check and the re-pin is refused there; nothing is re-pinned or written", async (t) => {
  const { VERIFY_TEST_SEAMS } = await import("#test-seams");
  t.after(() => { delete VERIFY_TEST_SEAMS.afterIdentityCheck; });
  for (const verify of [(f, o) => verifyHistory(f, o), (f, o) => verifyHistoryAsync(f, o)]) {
    const h = await history(t), h2 = await history(t);
    const before = sideFiles(h.historyFile);
    // The identity check sees the published history; the file is replaced right after it.
    VERIFY_TEST_SEAMS.afterIdentityCheck = () => copyFileSync(h2.historyFile, h.historyFile);
    const report = await verify(h.historyFile, { acceptRollback: true, expectHistoryId: h.id });
    delete VERIFY_TEST_SEAMS.afterIdentityCheck;
    // The behavior first: the pin and every side file are as they were (only the history file itself was replaced).
    const after = sideFiles(h.historyFile), name = basename(h.historyFile);
    delete before[name]; delete after[name];
    assert.deepEqual(after, before, "nothing re-pinned or written");
    assert.equal(report.ok, false);
    assert.match(report.failures[0], /^HISTORY_ID_MISMATCH: /, JSON.stringify(report.failures));
    assert.deepEqual(report.identity.mismatches.map((m) => m.code), ["HISTORY_ID_MISMATCH"]);
  }
});

test("KNOWN-ISSUES 98: verifyHistoryWithWitnesses with a history replaced between the identity check and the witness read asks no witness; the mismatch is the first failure", async (t) => {
  const { VERIFY_TEST_SEAMS } = await import("#test-seams");
  t.after(() => { delete VERIFY_TEST_SEAMS.afterIdentityCheck; });
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const w = await startFakeWitness({ name: "ki98-no-witness-call", seed: 980 });
  t.after(() => w.close());
  const h = await history(t), h2 = await history(t);
  let calls = 0;
  const witness = { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch: async (...args) => { calls += 1; return globalThis.fetch(...args); } };
  VERIFY_TEST_SEAMS.afterIdentityCheck = () => copyFileSync(h2.historyFile, h.historyFile);
  const report = await verifyHistoryWithWitnesses(h.historyFile, { allowUnpinned: true, witness, allowUnreachableWitness: true, expectHistoryId: h.id });
  delete VERIFY_TEST_SEAMS.afterIdentityCheck;
  assert.equal(calls, 0, "no witness was asked about the replaced file");
  assert.equal(report.ok, false);
  assert.match(report.failures[0], /^HISTORY_ID_MISMATCH: /, JSON.stringify(report.failures));
  assert.equal(report.identity.historyId, h2.id, "the report is of the file actually read");
});

// KI98-F11-02 (Astra-Sec's re-review of eeb428a, 9 Nov 2026). (1) An EMPTY replacement skipped the in-open identity check
// (it ran only for a non-empty state), and acceptRollback then deleted the pin. An empty file is now a mismatch. (2) The
// open's accepted rollback wrote the pin outside the writer lock; every accept now runs repin's locked path (resync, the
// identity again, the witness guard, the pin and anchor log read afresh, the signer, the write). STORE_TEST_SEAMS
// .beforeLockedAccept runs between the open's judgment and that locked path.
const lines = (file) => { const b = readFileSync(file); const ends = []; for (let i = 0; i < b.length; i += 1) if (b[i] === 10) ends.push(i + 1); return { b, ends }; };
const cutTo = (file, count) => { const { b, ends } = lines(file); writeFileSync(file, b.subarray(0, ends[count - 1])); };
const outcomeOf = async (run) => { try { return await run(); } catch (error) { return error; } };

test("KNOWN-ISSUES 98: an empty replacement between the identity check and the accept is a mismatch; the pin and every side file stay byte-identical (sync and async)", async (t) => {
  const { VERIFY_TEST_SEAMS } = await import("#test-seams");
  t.after(() => { delete VERIFY_TEST_SEAMS.afterIdentityCheck; });
  for (const verify of [(f, o) => verifyHistory(f, o), (f, o) => verifyHistoryAsync(f, o)]) {
    const h = await history(t), name = basename(h.historyFile);
    const before = sideFiles(h.historyFile);
    assert.ok(before[`${name}.head`] !== undefined, "the pin is there");
    VERIFY_TEST_SEAMS.afterIdentityCheck = () => writeFileSync(h.historyFile, "");
    const outcome = await outcomeOf(() => verify(h.historyFile, { acceptRollback: true, expectHistoryId: h.id }));
    delete VERIFY_TEST_SEAMS.afterIdentityCheck;
    // The behavior first: the pin and every side file are as they were (only the history file was emptied).
    const after = sideFiles(h.historyFile);
    delete before[name]; delete after[name];
    assert.deepEqual(after, before, "the pin was not removed and nothing was written");
    assert.equal(outcome?.code ?? outcome?.failures?.[0]?.split(":")[0], "HISTORY_IDENTITY_MISMATCH", JSON.stringify(outcome?.failures ?? outcome?.message));
  }
});

test("KNOWN-ISSUES 98: an accept judged on one file and locked on another (replaced or emptied) is refused under the lock; nothing is written (sync and async)", async (t) => {
  const { STORE_TEST_SEAMS } = await import("#test-seams");
  t.after(() => { delete STORE_TEST_SEAMS.beforeLockedAccept; });
  for (const verify of [(f, o) => verifyHistory(f, o), (f, o) => verifyHistoryAsync(f, o)]) {
    for (const swap of ["another history", "an empty file"]) {
      const h = await history(t), h2 = await history(t), name = basename(h.historyFile);
      writeFileSync(`${h.historyFile}.head`, "not a pin\n"); // a malformed pin: the open records an accept
      const before = sideFiles(h.historyFile);
      let ran = 0;
      STORE_TEST_SEAMS.beforeLockedAccept = () => { ran += 1; if (swap === "an empty file") writeFileSync(h.historyFile, ""); else copyFileSync(h2.historyFile, h.historyFile); };
      const outcome = await outcomeOf(() => verify(h.historyFile, { acceptRollback: true, expectHistoryId: h.id }));
      delete STORE_TEST_SEAMS.beforeLockedAccept;
      const after = sideFiles(h.historyFile);
      delete before[name]; delete after[name];
      assert.equal(ran, 1, "the open's judgment recorded an accept, run through the locked path");
      assert.deepEqual(after, before, `${swap}: the malformed pin and every side file are byte-identical`);
      const failure = outcome?.code ?? outcome?.failures?.[0]?.split(":")[0];
      assert.ok(["HISTORY_IDENTITY_MISMATCH", "HISTORY_ID_MISMATCH"].includes(failure), `${swap}: ${JSON.stringify(outcome?.failures ?? outcome?.message)}`);
    }
  }
});

test("F-11: the open's accept is decided on the state under the writer lock, not on the state the open judged; the pin is written with the lock held", async (t) => {
  const { STORE_TEST_SEAMS } = await import("#test-seams");
  t.after(() => { delete STORE_TEST_SEAMS.beforeLockedAccept; });
  // (a) Judged behind its pin (the last record cut), put right before the lock: nothing to accept, the pin is untouched.
  {
    const h = await history(t), pin = readFileSync(`${h.historyFile}.head`), full = readFileSync(h.historyFile), { ends } = lines(h.historyFile);
    cutTo(h.historyFile, ends.length - 1);
    STORE_TEST_SEAMS.beforeLockedAccept = () => writeFileSync(h.historyFile, full);
    const report = verifyHistory(h.historyFile, { acceptRollback: true, expectHistoryId: h.id });
    delete STORE_TEST_SEAMS.beforeLockedAccept;
    assert.deepEqual(readFileSync(`${h.historyFile}.head`), pin, "the pin of the full history was kept: no rollback was accepted");
    assert.deepEqual(report.identity.mismatches, []);
  }
  // (b) Judged one record behind, cut one more before the lock: the pin written attests the locked head, signed under the lock.
  {
    const h = await history(t), { ends } = lines(h.historyFile), n = ends.length;
    const { loadOwnerKeyFile, ownerKeyPathFor } = core;
    const signer = loadOwnerKeyFile(ownerKeyPathFor(h.historyFile)), lockSeen = [];
    // A plain copy of the (frozen) signer whose signing functions note whether the writer lock is held when called.
    const watched = Object.fromEntries(Object.entries(signer).map(([key, value]) => [key, typeof value === "function" && /^sign/.test(key)
      ? (...args) => { lockSeen.push(existsSync(`${h.historyFile}.writer-lock`)); return value.apply(signer, args); } : value]));
    cutTo(h.historyFile, n - 1);
    STORE_TEST_SEAMS.beforeLockedAccept = () => { lockSeen.push(`seam:${existsSync(`${h.historyFile}.writer-lock`)}`); cutTo(h.historyFile, n - 2); };
    verifyHistory(h.historyFile, { acceptRollback: true, signer: watched });
    delete STORE_TEST_SEAMS.beforeLockedAccept;
    const written = JSON.parse(readFileSync(`${h.historyFile}.head`, "utf8"));
    assert.equal(written.position, n - 3, "the pin attests the head the lock saw (n - 2 records), not the judged one (n - 1)");
    assert.equal(typeof written.rollbackAcceptedAt, "number");
    assert.ok(written.attestation !== undefined, "attested by the signer");
    assert.equal(lockSeen[0], "seam:false", "the seam runs before the lock is taken");
    assert.ok(lockSeen.length > 1 && lockSeen.slice(1).every((held) => held === true), `every signature for the pin was made with the writer lock held: ${JSON.stringify(lockSeen)}`);
  }
});

// Astra-Sec's integration note on 6ee7876: the open's accept now takes the writer lock. With another writer holding it
// (default lock timeout 0), the accept is refused at once (the store's STORE_BUSY; the owner API's HISTORY_CONFLICT,
// with the lock path), and the pin and every side file stay byte-identical: nothing is written around the lock.
test("F-11: an accept while another writer holds the lock is refused busy; the pin and every side file stay byte-identical (sync, async, store)", async (t) => {
  const { openHistoryStore } = await import("../src/store.ts");
  const h = await history(t), name = basename(h.historyFile);
  const holder = openHistoryStore(h.historyFile);
  t.after(() => { try { holder.close(); } catch { /* closed */ } });
  const results = [];
  await holder.withExclusiveWriter(async () => {
    writeFileSync(`${h.historyFile}.head`, "not a pin\n"); // a malformed pin: an acceptRollback open must re-pin
    const before = sideFiles(h.historyFile);
    for (const [label, run] of [
      ["verifyHistory", () => verifyHistory(h.historyFile, { acceptRollback: true, expectHistoryId: h.id })],
      ["verifyHistoryAsync", () => verifyHistoryAsync(h.historyFile, { acceptRollback: true, expectHistoryId: h.id })],
      ["openHistoryStore", () => openHistoryStore(h.historyFile, { acceptRollback: true })],
    ]) {
      const outcome = await outcomeOf(run);
      assert.deepEqual(sideFiles(h.historyFile), before, `${label}: nothing written around the held lock`);
      results.push([label, outcome?.code, /writer lock/.test(String(outcome?.message)), typeof outcome?.detail?.lockPath === "string"]);
      if (outcome?.close) outcome.close();
    }
  });
  assert.deepEqual(results, [
    ["verifyHistory", "HISTORY_CONFLICT", true, true],
    ["verifyHistoryAsync", "HISTORY_CONFLICT", true, true],
    ["openHistoryStore", "STORE_BUSY", true, true],
  ], JSON.stringify(results));
  void name;
});

// Astra's review of 6ee7876 (her probe ki98-deferred-retry-probe-01.mjs): a deferred accept whose locked attempt failed was
// forgotten, and the next state() on the same handle served the rolled-back state. Now it stays pending: every later use
// retries the accept or fails as the first did, and the rolled-back state is never served without it.
async function acceptRollbackHandle(t) {
  const { openHistoryStore } = await import("../src/store.ts");
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki98-retry-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now, witness: false });
  await owner.createAgent({ id: "a" });
  const short = readFileSync(historyFile);
  await owner.createAgent({ id: "b" });
  owner.close();
  const store = openHistoryStore(historyFile, { acceptRollback: true, witness: false });
  t.after(() => { try { store.close(); } catch { /* closed */ } });
  const pin = readFileSync(`${historyFile}.head`);
  return { historyFile, store, short, pin, openHistoryStore };
}
const attempt = (fn) => { try { fn(); return "SERVED"; } catch (error) { return error.code; } };

test("KNOWN-ISSUES 98: a deferred accept that failed under a held lock stays pending: every later use fails closed until the accept is written", async (t) => {
  const r = await acceptRollbackHandle(t);
  const holder = r.openHistoryStore(r.historyFile, { witness: false });
  t.after(() => { try { holder.close(); } catch { /* closed */ } });
  writeFileSync(r.historyFile, r.short); // rolled back behind its pin, underneath the open handle
  const seen = holder.withExclusiveWriter(() => [attempt(() => r.store.state()), attempt(() => r.store.state()), attempt(() => r.store.state())]);
  assert.deepEqual(readFileSync(`${r.historyFile}.head`), r.pin, "nothing was written around the held lock");
  assert.deepEqual(seen, ["STORE_BUSY", "STORE_BUSY", "STORE_BUSY"], "never the rolled-back state while the accept is pending");
  // Once the lock is free, the next use writes the accept (the file pinned as it is now) and serves that state.
  assert.equal(attempt(() => r.store.state()), "SERVED");
  const written = JSON.parse(readFileSync(`${r.historyFile}.head`, "utf8"));
  assert.equal(typeof written.rollbackAcceptedAt, "number");
  assert.equal(written.position, r.store.state().head.position);
});

test("KNOWN-ISSUES 98: a deferred accept whose locked attempt failed once is retried by the next use", async (t) => {
  const { STORE_TEST_SEAMS } = await import("#test-seams");
  t.after(() => { delete STORE_TEST_SEAMS.beforeLockedAccept; });
  const r = await acceptRollbackHandle(t);
  writeFileSync(r.historyFile, r.short);
  let calls = 0;
  STORE_TEST_SEAMS.beforeLockedAccept = () => { calls += 1; if (calls === 1) throw Object.assign(new Error("synthetic failure of the locked attempt"), { code: "SYNTHETIC" }); };
  const first = attempt(() => r.store.state());
  assert.deepEqual(readFileSync(`${r.historyFile}.head`), r.pin, "the failed attempt wrote nothing");
  const second = attempt(() => r.store.state());
  delete STORE_TEST_SEAMS.beforeLockedAccept;
  assert.deepEqual([first, second, calls], ["SYNTHETIC", "SERVED", 2], "retried, then written");
  assert.equal(typeof JSON.parse(readFileSync(`${r.historyFile}.head`, "utf8")).rollbackAcceptedAt, "number");
});

test("KNOWN-ISSUES 98: a deferred accept refused by the witness guard stays refused on every later use of the handle", async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const { openHistoryStore } = await import("../src/store.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor } = core;
  const w = await startFakeWitness({ name: "ki98-retry-witness", seed: 981 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki98-witness-retry-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const witness = { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", cacheMs: 0 };
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now, witness });
  await owner.createAgent({ id: "a" });
  const short = readFileSync(historyFile);
  for (const id of ["b", "c"]) await owner.createAgent({ id });
  owner.close();
  const store = openHistoryStore(historyFile, { acceptRollback: true, signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)) });
  t.after(() => { try { store.close(); } catch { /* closed */ } });
  const pin = readFileSync(`${historyFile}.head`), statements = w.state.statements.length;
  writeFileSync(historyFile, short); // the witness and the side file still hold the later head
  const seen = [attempt(() => store.state()), attempt(() => store.state()), attempt(() => store.state())];
  assert.deepEqual(readFileSync(`${historyFile}.head`), pin, "nothing was re-pinned");
  assert.equal(w.state.statements.length, statements, "no statement for the rolled-back copy");
  assert.ok(seen.every((code) => code === "ROLLBACK_DETECTED"), `refused every time, never served: ${JSON.stringify(seen)}`);
});

// Astra's ask (with the Coordinator's 4gf ruling): after a failed locked accept, a WRITE on the same handle must retry the
// accept or fail closed, never write onto the rolled-back state without it. The append re-adds the record that was cut.
async function acceptRollbackWriter(t) {
  const { openHistoryStore } = await import("../src/store.ts"); const { STORE_TEST_SEAMS } = await import("#test-seams");
  const { loadOwnerKeyFile, ownerKeyPathFor } = core;
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki98-write-retry-")));
  t.after(() => { delete STORE_TEST_SEAMS.beforeLockedAccept; rmSync(dir, { recursive: true, force: true }); });
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now, witness: false });
  await owner.createAgent({ id: "a" });
  const short = readFileSync(historyFile);
  await owner.createAgent({ id: "b" });
  owner.close();
  const store = openHistoryStore(historyFile, { acceptRollback: true, witness: false, signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)) });
  t.after(() => { try { store.close(); } catch { /* closed */ } });
  const cut = store.readAll().at(-1);
  writeFileSync(historyFile, short); // rolled back behind its pin, underneath the open handle
  const shortHead = openHistoryStore(historyFile, { inspect: true, witness: false }).state().head;
  const append = () => store.withExclusiveWriter((writer) => writer.appendAtExpectedHead(cut, shortHead));
  return { historyFile, store, STORE_TEST_SEAMS, append };
}

test("KNOWN-ISSUES 98: after a failed locked accept, an append on the same handle fails closed while the accept keeps failing; the history and every side file stay byte-identical", async (t) => {
  const r = await acceptRollbackWriter(t);
  let calls = 0;
  r.STORE_TEST_SEAMS.beforeLockedAccept = () => { calls += 1; throw Object.assign(new Error("synthetic failure of the locked attempt"), { code: "SYNTHETIC" }); };
  assert.equal(attempt(() => r.store.state()), "SYNTHETIC");
  const before = sideFiles(r.historyFile);
  const outcome = attempt(r.append);
  // The behavior first: nothing was appended or re-pinned onto the rolled-back state.
  assert.deepEqual(sideFiles(r.historyFile), before, "the history and every side file are byte-identical");
  assert.deepEqual([outcome, calls], ["SYNTHETIC", 2], "the write retried the accept, and failed as it did");
});

test("KNOWN-ISSUES 98: after a failed locked accept, an append on the same handle retries the accept first, then appends", async (t) => {
  const r = await acceptRollbackWriter(t);
  let calls = 0;
  r.STORE_TEST_SEAMS.beforeLockedAccept = () => { calls += 1; if (calls === 1) throw Object.assign(new Error("synthetic failure of the locked attempt"), { code: "SYNTHETIC" }); };
  assert.equal(attempt(() => r.store.state()), "SYNTHETIC");
  const pinBefore = readFileSync(`${r.historyFile}.head`);
  assert.equal(attempt(r.append), "SERVED");
  assert.equal(calls, 2, "the accept was retried inside the write");
  assert.notDeepEqual(readFileSync(`${r.historyFile}.head`), pinBefore, "the pin moved on: accepted, then the append pinned");
  assert.equal(r.store.state().head.position, JSON.parse(readFileSync(`${r.historyFile}.head`, "utf8")).position);
});

test("KNOWN-ISSUES 98: after a failed locked accept, repin on the same handle is the accept itself: it writes the accepted pin under the lock (or, without acceptRollback, refuses)", async (t) => {
  const r = await acceptRollbackWriter(t);
  r.STORE_TEST_SEAMS.beforeLockedAccept = () => { throw Object.assign(new Error("synthetic failure of the locked attempt"), { code: "SYNTHETIC" }); };
  assert.equal(attempt(() => r.store.state()), "SYNTHETIC");
  const before = sideFiles(r.historyFile);
  assert.equal(attempt(() => r.store.repin({ acceptRollback: false })), "REPIN_REFUSED");
  assert.deepEqual(sideFiles(r.historyFile), before, "a repin that may not accept writes nothing");
  assert.equal(attempt(() => r.store.repin()), "SERVED");
  const pin = JSON.parse(readFileSync(`${r.historyFile}.head`, "utf8"));
  assert.equal(typeof pin.rollbackAcceptedAt, "number");
  assert.equal(pin.position, r.store.state().head.position);
});

// Fix 3 of Astra-Sec's witness-final review (the #lockedRepin half): a handle opened before a signed witness binding was
// recorded must observe that binding before its locked re-pin judges the witness guard. With the witness offline, the
// re-pin refuses and the pin is unchanged; requireOnOpen true and false.
//  - explicit repin(): another handle records the binding; the pin is then malformed, so a re-pin would write.
//  - the deferred accept: the history file is replaced under the handle by a fork that carries a new binding (a copy taken
//    before the handle's last record, extended elsewhere with addWitness): the handle reloads, its pin is behind the fork,
//    and the open's accept runs through #lockedRepin. After the refusal the accept stays pending: once the witness is back
//    and checked, the next use writes it.
for (const requireOnOpen of [true, false]) for (const path of ["explicit repin()", "the deferred accept"]) test(`a stale handle's ${path} observes a signed witness binding it has not seen (requireOnOpen ${requireOnOpen}): refused, the pin unchanged${path === "the deferred accept" ? "; the accept stays pending and is written once the witness is checked" : ""}`, async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const { openHistoryStore } = await import("../src/store.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor } = core;
  const w = await startFakeWitness({ name: `lockedrepin-binding-${requireOnOpen}-${path.length}`, seed: requireOnOpen ? 990 : 991 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-lockedrepin-binding-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const domain = createLocalDomain(), who = { domain, owner: "operator", controller: "host", now: Date.now };
  const owner = await createLocalOwner({ historyFile, ...who });
  t.after(() => { try { owner.close(); } catch { /* closed */ } });
  await owner.createAgent({ id: "a" });
  let stale;
  if (path === "explicit repin()") {
    stale = openHistoryStore(historyFile, { acceptRollback: true, signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)) });
    stale.state();
    const bound = await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync", requireOnOpen });
    assert.ok(bound.eventId !== undefined, "a signed binding was recorded");
    writeFileSync(`${historyFile}.head`, "not a pin\n");
  } else {
    // The fork: a copy of the history after "a", extended in another directory with a signed binding and one more record.
    const forkDir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-lockedrepin-fork-")));
    t.after(() => rmSync(forkDir, { recursive: true, force: true }));
    const forkFile = join(forkDir, "history.jsonl");
    owner.close();
    for (const suffix of ["", ".head", ".owner-key.json", ".owner-next-key.json"]) { try { copyFileSync(`${historyFile}${suffix}`, `${forkFile}${suffix}`); } catch { /* absent */ } }
    // The stale handle sees one more record ("b") than the fork's base.
    const later = core.openLocalOwner({ historyFile, ...who });
    await later.createAgent({ id: "b" });
    later.close();
    stale = openHistoryStore(historyFile, { acceptRollback: true, signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)) });
    stale.state();
    const fork = core.openLocalOwner({ historyFile: forkFile, ...who });
    const bound = await fork.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync", requireOnOpen });
    assert.ok(bound.eventId !== undefined, "a signed binding was recorded on the fork");
    await fork.createAgent({ id: "c" });
    fork.close();
    copyFileSync(forkFile, historyFile); // the history is replaced under the stale handle; its pin (at "b") stays
    copyFileSync(`${forkFile}.witness.json`, `${historyFile}.witness.json`);
  }
  w.down = true;
  const before = sideFiles(historyFile);
  const outcome = attempt(() => path === "explicit repin()" ? stale.repin() : stale.state());
  t.after(() => { try { stale.close(); } catch { /* closed */ } });
  // The behavior first: nothing was re-pinned past the binding the handle had not seen.
  assert.deepEqual(sideFiles(historyFile), before, "the pin and every side file are byte-identical");
  assert.notEqual(outcome, "SERVED", `refused, not re-pinned: ${outcome}`);
  if (path !== "the deferred accept") return;
  // The refused accept is still pending: once the witness is back and checked, the next use writes it.
  w.down = false;
  let checked;
  try { await stale.checkWitnesses({ force: true }); checked = "CHECKED"; } catch (error) { checked = error.code; }
  const retried = attempt(() => stale.state());
  const pin = (() => { try { return JSON.parse(readFileSync(`${historyFile}.head`, "utf8")); } catch { return undefined; } })();
  assert.deepEqual([checked, retried, typeof pin?.rollbackAcceptedAt], ["CHECKED", "SERVED", "number"], "the pending accept was retried and written after the witness check");
  assert.equal(pin.position, stale.state().head.position, "the accepted pin attests the fork's head");
});

// Astra-Sec's integration note on f2a0584 (040720Z): the WitnessHost.state callback reads with #syncFile for every
// witness-session state read, so flush, background submission and recovery inspection no longer try a pending accept.
// After a witness-refused deferred accept: flush() and a worker tick must not write the pin, append to the history, clear
// the pending accept, or let a public state read through without the locked accept; the next ordinary use still accepts
// under the lock (once the witness is checked) or fails closed.
for (const mode of ["sync", "async"]) for (const requireOnOpen of [true, false]) test(`after a witness-refused deferred accept, flush() and a worker tick write nothing and keep the accept pending; the next use accepts under the lock (${mode} mode, requireOnOpen ${requireOnOpen})`, async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const { openHistoryStore, witnessSessionOf } = await import("../src/store.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor } = core;
  const w = await startFakeWitness({ name: `flush-after-refused-accept-${mode}-${requireOnOpen}`, seed: (mode === "async" ? 2000 : 0) + (requireOnOpen ? 992 : 993) });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-flush-refused-")));
  const forkDir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-flush-refused-fork-")));
  t.after(() => { rmSync(dir, { recursive: true, force: true }); rmSync(forkDir, { recursive: true, force: true }); });
  const historyFile = join(dir, "history.jsonl"), forkFile = join(forkDir, "history.jsonl");
  const domain = createLocalDomain(), who = { domain, owner: "operator", controller: "host", now: Date.now };
  const owner = await createLocalOwner({ historyFile, ...who });
  await owner.createAgent({ id: "a" });
  owner.close();
  for (const suffix of ["", ".head", ".owner-key.json", ".owner-next-key.json"]) { try { copyFileSync(`${historyFile}${suffix}`, `${forkFile}${suffix}`); } catch { /* absent */ } }
  const later = core.openLocalOwner({ historyFile, ...who });
  await later.createAgent({ id: "b" });
  later.close();
  const stale = openHistoryStore(historyFile, { acceptRollback: true, signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)) });
  t.after(() => { try { stale.close(); } catch { /* closed */ } });
  stale.state();
  const fork = core.openLocalOwner({ historyFile: forkFile, ...who });
  assert.ok((await fork.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode, requireOnOpen })).eventId !== undefined);
  await fork.createAgent({ id: "c" });
  fork.close();
  copyFileSync(forkFile, historyFile); // replaced under the stale handle; its pin (at "b") stays behind the fork
  copyFileSync(`${forkFile}.witness.json`, `${historyFile}.witness.json`);
  w.down = true;
  const before = sideFiles(historyFile);
  assert.notEqual(attempt(() => stale.state()), "SERVED", "the deferred accept is refused while the witness is unchecked");
  assert.deepEqual(sideFiles(historyFile), before);
  // flush() and a worker tick, with the accept refused and pending.
  let flushed;
  try { await stale.flush(); flushed = "FLUSHED"; } catch (error) { flushed = error.code ?? String(error); }
  // A worker tick, deterministically: the worker's own code path (#work), awaited to its end (Astra-Sec: no timer guess).
  const session = witnessSessionOf(stale);
  assert.ok(session !== undefined, "the store has a witness session");
  await (await import("#test-seams")).workerTickOf(session);
  // The behavior first: no pin, no append, no side file changed by flush or the worker.
  assert.deepEqual(sideFiles(historyFile), before, `flush (${flushed}) and the worker wrote nothing`);
  // No public read is served without the locked accept, and the accept is still pending (not cleared).
  assert.notEqual(attempt(() => stale.state()), "SERVED", "still refused after flush: the accept was not cleared and nothing was served without it");
  assert.deepEqual(sideFiles(historyFile), before);
  // The next ordinary use, once the witness is back and checked, accepts under the lock.
  w.down = false;
  await stale.checkWitnesses({ force: true });
  assert.equal(attempt(() => stale.state()), "SERVED");
  const pin = JSON.parse(readFileSync(`${historyFile}.head`, "utf8"));
  assert.equal(typeof pin.rollbackAcceptedAt, "number", "written by the locked accept");
  assert.equal(pin.position, stale.state().head.position);
});

// Astra-Sec's integration note, part 2 (COMBINED-WITNESS-01): a refused deferred accept held while the prepared-rotation
// reconciliation runs (#witnessLocked → #completePending). #witnessLocked reads with #sync, so the pending accept is
// retried there, under the lock that section already holds. A REAL lost-outcome reconciliation with a SYNTHETIC refusal:
// STORE_TEST_SEAMS.beforeLockedAccept stands in for the witness guard refusing the accept. The two-witness test (a real
// guard refusal) follows separately. Pinned: no append, no pin rewrite, the prepared record and the pending accept kept.
test("a refused deferred accept held during the prepared-rotation reconciliation (real lost-outcome path, synthetic refusal): no append, no pin rewrite, record and accept kept; the next use accepts under the lock", async (t) => {
  const { startFakeWitness } = await import("./helpers/fake-witness.mjs");
  const { openHistoryStore } = await import("../src/store.ts"); const { STORE_TEST_SEAMS } = await import("#test-seams");
  const { pendingRotationPathFor } = await import("../src/rotation-pending.ts");
  const { pendingOwnerKeyPathFor, pendingNextOwnerKeyPathFor } = await import("../src/signer.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor } = core;
  t.after(() => { delete STORE_TEST_SEAMS.beforeLockedAccept; });
  const w = await startFakeWitness({ name: "reconcile-refused-accept", seed: 994 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reconcile-refused-")));
  const forkDir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-reconcile-refused-fork-")));
  t.after(() => { rmSync(dir, { recursive: true, force: true }); rmSync(forkDir, { recursive: true, force: true }); });
  const historyFile = join(dir, "history.jsonl"), forkFile = join(forkDir, "history.jsonl");
  const net = { hook: undefined };
  const fetch = async (url, init) => {
    const verdict = net.hook?.(new URL(url), init);
    if (verdict === "drop") throw new TypeError("fetch failed: connection refused (test)");
    const response = await globalThis.fetch(url, init);
    if (verdict === "lose") { await response.text(); throw new TypeError("fetch failed: connection reset (test)"); }
    return response;
  };
  const witness = { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch };
  const domain = createLocalDomain(), who = { domain, owner: "operator", controller: "host", now: Date.now };
  const owner = await createLocalOwner({ historyFile, ...who, witness });
  await owner.createAgent({ id: "a" });
  await owner.flush();
  owner.close();
  for (const suffix of ["", ".head", ".owner-key.json", ".owner-next-key.json", ".witness.json"]) { try { copyFileSync(`${historyFile}${suffix}`, `${forkFile}${suffix}`); } catch { /* absent */ } }
  // The stale handle sees one more local record ("b", never sent to the witness) and its pin.
  const local = core.openLocalOwner({ historyFile, ...who, witness: false });
  await local.createAgent({ id: "b" });
  local.close();
  const stale = openHistoryStore(historyFile, { acceptRollback: true, signer: loadOwnerKeyFile(ownerKeyPathFor(historyFile)), witness });
  t.after(() => { try { stale.close(); } catch { /* closed */ } });
  stale.state();
  // The fork's two-phase rotation: the witness records head r, the answer is lost, the file stays at r - 1 (OUTSTANDING record).
  const fork = core.openLocalOwner({ historyFile: forkFile, ...who, witness });
  let delivering = false;
  net.hook = (url, init) => { if (init.method === "POST" && url.pathname.endsWith("/key-events")) { delivering = true; return "lose"; } return delivering ? "drop" : undefined; };
  await assert.rejects(fork.rotateOwnerKey(), (e) => e.code === "WITNESS_UNAVAILABLE");
  fork.close();
  net.hook = undefined;
  const forkHead = openHistoryStore(forkFile, { inspect: true, witness: false }).state().head;
  assert.equal(w.latest(openHistoryStore(forkFile, { inspect: true, witness: false }).state().eventHistoryHashes[0]).position, forkHead.position + 1, "the witness holds the rotation head");
  // The history (and the fork's prepared record and staged keys) replace the stale handle's: its pin is one record ahead.
  copyFileSync(forkFile, historyFile);
  for (const [from, to] of [[pendingRotationPathFor(forkFile), pendingRotationPathFor(historyFile)], [pendingOwnerKeyPathFor(forkFile), pendingOwnerKeyPathFor(historyFile)], [pendingNextOwnerKeyPathFor(forkFile), pendingNextOwnerKeyPathFor(historyFile)]]) copyFileSync(from, to);
  const refusals = []; // per refusal: whether the writer lock was held (a locked section retried the accept)
  STORE_TEST_SEAMS.beforeLockedAccept = () => { refusals.push(existsSync(`${historyFile}.writer-lock`)); throw Object.assign(new Error("synthetic refusal of the locked accept (stands in for the witness guard)"), { code: "SYNTHETIC_REFUSAL" }); };
  assert.equal(attempt(() => stale.state()), "SYNTHETIC_REFUSAL", "the reload recorded the accept; its first locked attempt is refused");
  const kept = () => ({ history: readFileSync(historyFile).toString("hex"), pin: readFileSync(`${historyFile}.head`).toString("hex"), record: readFileSync(pendingRotationPathFor(historyFile)).toString("hex") });
  const before = kept(), refusedBefore = refusals.length;
  // The reconciliation: the witness reports head r; the session completes the OUTSTANDING record under the lock.
  let checked;
  try { await stale.checkWitnesses({ force: true }); checked = "CHECKED"; } catch (error) { checked = error.code; }
  // The behavior first: nothing appended, the pin not rewritten, the prepared record kept.
  assert.deepEqual(kept(), before, `no append, no pin rewrite, the prepared record kept (check: ${checked})`);
  assert.ok(refusals.slice(refusedBefore).includes(true), `the reconciliation's locked section retried the accept, with the lock held, and it was refused: ${JSON.stringify(refusals)}`);
  assert.equal(attempt(() => stale.state()), "SYNTHETIC_REFUSAL", "the accept is still pending: no state is served without it");
  // Once the accept may complete, the next ordinary use writes it under the lock.
  delete STORE_TEST_SEAMS.beforeLockedAccept;
  assert.equal(attempt(() => stale.state()), "SERVED");
  const pin = JSON.parse(readFileSync(`${historyFile}.head`, "utf8"));
  assert.equal(typeof pin.rollbackAcceptedAt, "number", "written by the locked accept");
  // The same reconciliation path is live: with the accept written, the next check appends the recorded rotation.
  await stale.checkWitnesses({ force: true });
  const after = stale.state();
  assert.deepEqual([after.head.position, after.events.at(-1).type], [forkHead.position + 1, "OWNER_KEYS_ROTATED"], "the prepared rotation was completed by the reconciliation");
});
