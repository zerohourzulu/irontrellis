// 4ge G2: version set 2.3 and OVERRIDE_DISPOSITION_RECORDED, readers only (SPEC-2.3 draft 02, Astra 145302Z). The
// writers (the CLI's same-append dispositions and `dispositions record`) come in G3; here the event is prepared and
// owner-signed directly, as a writer would.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openHistoryStore, replay, stateRootOf, historyUpgradePlan, historyVersionSetOf, acceptsOverrideDispositions } = core;
const { checkReason } = await import("../src/dispositions.ts");

async function history(t, versionSet) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-2-3-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, ...(versionSet === undefined ? {} : { versionSet }) });
  const state = () => openHistoryStore(historyFile, { inspect: true, witness: false }).state();
  const signer = () => core.loadOwnerKeyFile(core.ownerKeyPathFor(historyFile));
  const sign = async (type, data) => {
    const prepared = await owner.prepareControlEvent({ type, data });
    return owner.submitControlEvent(prepared, [await core.authorizeControlEvent(signer(), prepared)]);
  };
  currentHistoryId = state().eventHistoryHashes[0];
  return { dir, historyFile, owner, state, sign, signer, historyId: currentHistoryId };
}
/** 4ge R7: the id of the history the last history() call made (LOG_IMPORT records name it). */
let currentHistoryId;
let n = 0;
const intentId = () => (n += 1).toString(16).padStart(32, "0");
const H = (c) => `0x${c.repeat(64)}`;
/** A SAME_APPEND disposition of a no-require-on-open init, covering the genesis (a path that writes DEPLOYMENT_INITIALIZED). */
const disposition = (genesisId, extra = {}) => ({
  intentId: intentId(), path: "init --no-require-on-open", noticeId: "notice:init.no-require-on-open", noticeSha256: H("a"),
  reason: "a test history; nobody else opens it", operator: { osUser: "ops", uid: 501, host: "build-1", verification: "UNVERIFIED" },
  recordedFrom: "SAME_APPEND", coveredEventIds: [genesisId], outcome: "done", intentAt: Date.now() - 1000, ...extra,
});
const logImport = (extra = {}) => ({
  intentId: intentId(), path: "verify --accept-missing-anchor-entries", noticeId: "notice:verify.accept-missing-anchor-entries", noticeSha256: H("b"),
  reason: "the anchor log is being rebuilt; checked by hand", operator: { osUser: null, uid: null, host: null, verification: "UNVERIFIED" },
  recordedFrom: "LOG_IMPORT", coveredEventIds: [], outcome: "unknown-read-only", intentAt: Date.now() - 5000,
  log: { seq: 3, lineSha256: H("c"), intentSignature: "UNSIGNED", outcomeSeq: null, outcomeLineSha256: null, outcomeSignature: null, headSha256: H("d") },
  originHistoryId: currentHistoryId, historyBinding: "MATCHES", ...extra,
});
const refusedBy = (pattern) => (e) => pattern.test(`${e.code} ${e.message}`);

test("a new history (default 2.4) includes version set 2.3; its genesis declares overrideDispositionVersion; the format-releases table names both new labels", async (t) => {
  const h = await history(t);
  const s = h.state();
  assert.equal(historyVersionSetOf(s), "2.4");
  assert.equal(acceptsOverrideDispositions(s), true);
  assert.equal(s.genesis.versions.overrideDispositionVersion, core.OVERRIDE_DISPOSITION_VERSION);
  assert.equal(core.OVERRIDE_DISPOSITION_VERSION, "irontrellis-override-disposition/1");
  assert.equal(s.genesis.versions.refusalAccountingVersion, core.REFUSAL_ACCOUNTING_VERSION, "2.3 includes 2.2");
  assert.equal(core.EVENT_TYPE_CODES.get("OVERRIDE_DISPOSITION_RECORDED"), 45);
  assert.equal(core.CONTROL_EVENT_TYPES.has("OVERRIDE_DISPOSITION_RECORDED"), true);
  const labels = new Map(core.FORMAT_RELEASES.map((r) => [r.label, r]));
  assert.equal(labels.get("irontrellis-override-disposition/1")?.kind, "genesis-version");
  assert.equal(labels.get("irontrellis-disposition-log/1")?.kind, "side-file");
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
});

test("a SAME_APPEND disposition is accepted in 2.3: one overrideDisposition record keyed by the intentId; replay, verify and the state root agree", async (t) => {
  const h = await history(t);
  const genesisId = h.state().events[0].id, d = disposition(genesisId);
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", d);
  const s = h.state();
  assert.equal(s.events.at(-1).type, "OVERRIDE_DISPOSITION_RECORDED");
  assert.equal(s.overrideDispositions.get(d.intentId)?.reason, d.reason);
  const records = core.stateRecordsOf(s).filter((r) => r.kind === "overrideDisposition");
  assert.equal(records.length, 1);
  const all = h.owner.exportHistory(), r = replay(all);
  assert.equal(r.status, "ACCEPTED");
  assert.deepEqual(stateRootOf(r.state), stateRootOf(s));
  assert.equal(h.owner.verify().ok, true);
});

test("the event is refused in a 2.0, 2.1 or 2.2 history (the version set is checked first)", async (t) => {
  for (const set of ["2.0", "2.1", "2.2"]) {
    const h = await history(t, set);
    assert.equal(acceptsOverrideDispositions(h.state()), false);
    const head = h.state().head;
    await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(h.state().events[0].id)), refusedBy(/version set 2\.3/));
    assert.deepEqual(h.state().head, head, `${set}: nothing written`);
  }
});

test("upgrades: 2.1 → 2.2 → 2.3 keeps the first as `prior`; 2.1 → 2.3 and 2.0 → 2.3 directly; the event is accepted only after the 2.3 upgrade", async (t) => {
  const a = await history(t, "2.1");
  await a.owner.upgradeHistoryVersion({ to: "2.2", reason: "refusal counts" });
  const once = a.state().historyVersion;
  assert.deepEqual([once.from, once.to, once.prior], ["2.1", "2.2", undefined], "a history upgraded once keeps its exact 2.2 record");
  await assert.rejects(a.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(a.state().events[0].id)), refusedBy(/version set 2\.3/));
  const plan = historyUpgradePlan(a.state(), "2.3");
  assert.deepEqual([plan.current, plan.to, plan.alreadyAt], ["2.2", "2.3", false]);
  assert.doesNotMatch(plan.changes, /REFUSALS_RATE_LIMITED/, "a 2.2 history gains only the dispositions");
  await a.owner.upgradeHistoryVersion({ to: "2.3", reason: "override dispositions" });
  const twice = a.state().historyVersion;
  assert.deepEqual([twice.from, twice.to, twice.prior?.from, twice.prior?.to, twice.prior?.position], ["2.2", "2.3", "2.1", "2.2", once.position]);
  await a.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(a.state().events[0].id));
  assert.equal(replay(a.owner.exportHistory()).status, "ACCEPTED");
  await assert.rejects(a.owner.upgradeHistoryVersion({ to: "2.3", reason: "again" }), (e) => e.detail?.reason === "ALREADY_AT_VERSION");
  await assert.rejects(a.owner.upgradeHistoryVersion({ to: "2.2", reason: "down" }), (e) => e.detail?.reason === "ALREADY_AT_VERSION");
  for (const set of ["2.0", "2.1"]) {
    const b = await history(t, set);
    const p = historyUpgradePlan(b.state(), "2.3");
    assert.match(p.changes, /REFUSALS_RATE_LIMITED.*OVERRIDE_DISPOSITION_RECORDED/, "a 2.0/2.1 history gains both");
    await b.owner.upgradeHistoryVersion({ to: "2.3", reason: "straight to 2.3" });
    assert.deepEqual([historyVersionSetOf(b.state()), b.state().historyVersion.from, b.state().historyVersion.prior], ["2.3", set, undefined]);
    assert.equal(core.acceptsRateCounts(b.state()), true, "2.3 includes 2.2");
    await b.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(b.state().events[0].id));
    // Removing the upgrade leaves the event where the upgrade was: refused there. (A control signature binds the head
    // before it, so this refusal is the signature's; the version-set refusal of a signed event is the test above.)
    const events = b.owner.exportHistory(), at = events.findIndex((e) => e.type === "HISTORY_VERSION_UPGRADED");
    const r = replay([...events.slice(0, at), ...events.slice(at + 1)]);
    assert.deepEqual([r.status, r.position], ["REJECTED", at]);
  }
  // A second upgrade to the same target, signed and submitted directly, is refused by replay.
  const c = await history(t, "2.0");
  await c.owner.upgradeHistoryVersion({ to: "2.3", reason: "up" });
  await assert.rejects(c.sign("HISTORY_VERSION_UPGRADED", { from: "2.0", to: "2.3", reason: "again" }), refusedBy(/already upgraded to 2\.3/));
  await assert.rejects(c.sign("HISTORY_VERSION_UPGRADED", { from: "2.2", to: "2.3", reason: "again" }), refusedBy(/already upgraded to 2\.3/));
  const g = await history(t, "2.3");
  await assert.rejects(g.sign("HISTORY_VERSION_UPGRADED", { from: "2.2", to: "2.3", reason: "native" }), refusedBy(/genesis is already version set 2\.3/));
});

test("an intentId is recorded at most once", async (t) => {
  const h = await history(t);
  const gid = h.state().events[0].id, d = disposition(gid);
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", d);
  await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", { ...logImport(), intentId: d.intentId }), refusedBy(/already has a recorded disposition/));
});

test("coverage: ids must exist at lower positions, be of a type the path writes, and not be covered twice by the same path", async (t) => {
  const h = await history(t);
  const gid = h.state().events[0].id;
  await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(gid, { coveredEventIds: ["evt:nowhere"] })), refusedBy(/not an event at a lower position/));
  await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(gid, { path: "witness add --allow-offline" })), refusedBy(/DEPLOYMENT_INITIALIZED event, which the path "witness add --allow-offline" does not write/));
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(gid));
  await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(gid)), refusedBy(/already has a disposition of the path "init --no-require-on-open"/));
  // Another path may cover the same event (one command, two overrides).
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(gid, { path: "init --reuse-existing-key" }));
  // A path that writes no event cannot cover one; covering an earlier disposition is never type-appropriate.
  const last = h.state().events.at(-1).id;
  await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", disposition(gid, { coveredEventIds: [last] })), refusedBy(/OVERRIDE_DISPOSITION_RECORDED event, which the path/));
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
});

test("schema: SAME_APPEND needs a history-writing path, 1–64 unique covered ids, outcome done and no log; LOG_IMPORT needs the log with its signature status", async (t) => {
  const h = await history(t);
  const gid = h.state().events[0].id;
  const bad = [
    ["SAME_APPEND with nothing covered", disposition(gid, { coveredEventIds: [] })],
    ["SAME_APPEND on a path that writes no event", disposition(gid, { path: "verify --accept-missing-anchor-entries", coveredEventIds: [] })],
    ["covered ids on a path that writes no event", logImport({ coveredEventIds: [gid] })],
    ["duplicate covered ids", disposition(gid, { coveredEventIds: [gid, gid] })],
    ["65 covered ids", disposition(gid, { coveredEventIds: Array.from({ length: 65 }, (_, i) => `evt:${i}`) })],
    ["SAME_APPEND not done", disposition(gid, { outcome: "failed" })],
    ["SAME_APPEND with a log", disposition(gid, { log: logImport().log })],
    ["LOG_IMPORT without a log", (() => { const d = logImport(); delete d.log; return d; })()],
    ["LOG_IMPORT with no outcome line and a known outcome", logImport({ outcome: "done" })],
    ["outcome line before the intent", logImport({ outcome: "not-applied", log: { ...logImport().log, outcomeSeq: 2, outcomeLineSha256: H("e"), outcomeSignature: "VERIFIED" } })],
    ["outcome hash without its seq", logImport({ log: { ...logImport().log, outcomeLineSha256: H("e") } })],
    ["an unknown signature status", logImport({ log: { ...logImport().log, intentSignature: "VALID" } })],
    ["an operator not labeled UNVERIFIED", disposition(gid, { operator: { osUser: "ops", uid: 1, host: "h", verification: "VERIFIED" } })],
    ["the old reportedBy field", disposition(gid, { operator: { osUser: "ops", uid: 1, host: "h", reportedBy: "machine" } })],
    ["an unknown outcome", logImport({ outcome: "maybe" })],
    ["an intentId that is not 32 hex", disposition(gid, { intentId: "XYZ" })],
    ["an extra field", disposition(gid, { extra: 1 })],
    // 4ge R7: an import names its history and how it was bound; a same-append record names neither.
    ["an import without originHistoryId", (() => { const { originHistoryId, ...r } = logImport(); return r; })()],
    ["an import without historyBinding", (() => { const { historyBinding, ...r } = logImport(); return r; })()],
    ["an unknown historyBinding", logImport({ historyBinding: "TRUSTED" })],
    ["a same-append record with originHistoryId", disposition(gid, { originHistoryId: H("f") })],
    ["the old UNVERIFIABLE signature status", logImport({ log: { ...logImport().log, intentSignature: "UNVERIFIABLE" } })],
    ["a comment with a right-to-left override (U+202E)", disposition(gid, { reason: "approved \u202Edenied" })],
    ["a comment with a first-strong isolate (U+2068)", disposition(gid, { reason: "approved \u2068x\u2069" })],
  ];
  for (const [what, data] of bad) {
    await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", data), (e) => /EVENT_DATA_INVALID|INVALID_INPUT|LIMIT/.test(e.code), what);
  }
  // 4ge R7 (Astra-Sec HIGH 2): replay refuses an import that names another history (a record replayed across histories).
  await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ originHistoryId: H("9") })), refusedBy(/not this history/));
  // Valid LOG_IMPORT forms: no outcome line (read-only), and an outcome line after the intent.
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport());
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ historyBinding: "OWNER_CONFIRMED_UNBOUND" }));
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ path: "repin --accept-rollback", outcome: "done", log: { ...logImport().log, intentSignature: "VERIFIED", outcomeSeq: 4, outcomeLineSha256: H("e"), outcomeSignature: "UNKNOWN_KEY" } }));
  // A history-writing path imported from the log after a crash may cover its events, or none (not applied).
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ path: "init --reuse-existing-key", coveredEventIds: [gid], outcome: "reconciled-done", log: { ...logImport().log, outcomeSeq: 9, outcomeLineSha256: H("e"), outcomeSignature: "UNSIGNED" } }));
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
});

test("the comment: 1–200 characters of ordinary text, spaces and any script (not an Identifier: 200 such characters can pass 256 bytes); one line", async (t) => {
  const h = await history(t);
  const gid = h.state().events[0].id;
  const ok = ["ok", "a b c", "é".repeat(200), "検証のため一時的に許可".padEnd(200, "検"), "🙂".repeat(200), "Ελληνικά και عربي mixed text"];
  for (const reason of ok) {
    assert.equal(checkReason(reason), reason.normalize("NFC"), `checkReason: ${reason.slice(0, 12)}`);
    await h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ reason }));
  }
  assert.ok(Buffer.byteLength("🙂".repeat(200)) === 800 && Buffer.byteLength("検".repeat(200)) === 600, "past the Identifier's 256 bytes");
  const bad = ["", "x".repeat(201), "🙂".repeat(201), "two\nlines", "tab\there", "line separator", "c1\u0085control", "lone \ud800 surrogate", "del\u007f"];
  for (const reason of bad) {
    await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ reason })), (e) => /EVENT_DATA_INVALID|INVALID_INPUT/.test(e.code), JSON.stringify(reason));
    assert.throws(() => checkReason(reason), (e) => /^DISPOSITION_REASON_/.test(e.code), `checkReason ${JSON.stringify(reason)}`);
  }
  // NFC: a decomposed é counts once and is recorded composed.
  assert.equal(checkReason("é".repeat(200)), "é".repeat(200));
});

test("intentAt may not run ahead of the event by more than 300 s", async (t) => {
  const h = await history(t);
  await assert.rejects(h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ intentAt: Date.now() + 3_600_000 })), refusedBy(/intentAt is ahead/));
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport({ intentAt: Date.now() + 60_000 }));
});

test("state roots of older sets are unchanged: no overrideDisposition records, and a 2.2 history's records are exactly the kinds it had", async (t) => {
  for (const set of ["2.0", "2.1", "2.2", "2.3"]) {
    const h = await history(t, set);
    const kinds = new Set(core.stateRecordsOf(h.state()).map((r) => r.kind));
    for (const k of ["storageGeneration", "storageSlot", "recordRetention", "relayPolicy", "relay"]) assert.equal(kinds.has(k), false, `${set} ${k}`);
    if (set === "2.3") continue;
    assert.equal(kinds.has("overrideDisposition"), false, set);
    assert.equal(kinds.has("admissionLapse"), false, set);
    assert.equal(kinds.has("historyVersion"), false, set);
  }
  // Relay r4 section3.6 appends only relayPolicy/relay after every older kind.
  // Earlier histories above have neither relay event nor relay record; the prior tail keeps its order.
  assert.deepEqual(core.STATE_RECORD_KINDS.slice(core.STATE_RECORD_KINDS.indexOf("overrideDisposition")), ["overrideDisposition", "admissionLapse", "storageGeneration", "storageSlot", "recordRetention", "relayPolicy", "relay"]);
});

test("a resumed store (checkpoint) keeps the dispositions: same state root as a full replay", async (t) => {
  const h = await history(t, "2.1");
  await h.owner.upgradeHistoryVersion({ to: "2.2", reason: "counts" });
  await h.owner.upgradeHistoryVersion({ to: "2.3", reason: "dispositions" });
  const d = disposition(h.state().events[0].id);
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", d);
  await h.owner.checkpoint();
  await h.sign("OVERRIDE_DISPOSITION_RECORDED", logImport());
  const all = h.owner.exportHistory();
  h.owner.close();
  const resumed = openHistoryStore(h.historyFile, { witness: false, trust: "CHECKPOINT_RESUME" }).state();
  assert.equal(historyVersionSetOf(resumed), "2.3");
  assert.equal(resumed.historyVersion.prior?.to, "2.2");
  assert.equal(resumed.overrideDispositions.get(d.intentId)?.path, d.path);
  assert.deepEqual(stateRootOf(resumed), stateRootOf(replay(all).state));
  // A covered-twice check still works after the resume (the earlier disposition came from the snapshot).
  const again = core.openLocalOwner({ historyFile: h.historyFile, domain: resumed.genesis.domain, owner: "operations", controller: "operator", now: () => Date.now(), witness: false });
  t.after(() => again.close());
  const prepared = await again.prepareControlEvent({ type: "OVERRIDE_DISPOSITION_RECORDED", data: disposition(resumed.events?.[0]?.id ?? all[0].id) });
  await assert.rejects(again.submitControlEvent(prepared, [await core.authorizeControlEvent(core.loadOwnerKeyFile(core.ownerKeyPathFor(h.historyFile)), prepared)]), refusedBy(/already has a disposition of the path/));
});

// Notice-catalog ruling 1: in version set 2.3, OWNER_KEYS_ROTATED.reason and acceptedLoss.reason follow the comment rule
// (1-200 code points, one line), because one --reason is also the disposition comment. In 2.0-2.2 the old rule stays.
const CJK200 = "検".repeat(200);   // 600 UTF-8 bytes: over the old 256-byte Identifier bound

test("ruling 1: a 200-character CJK rotation reason is accepted in 2.3, refused in 2.2 (nothing written); 201 is refused in 2.3", async (t) => {
  const h23 = await history(t);
  const done = await h23.owner.rotateOwnerKey({ reason: CJK200 });
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.deepEqual([h23.state().events.at(-1).type, h23.state().events.at(-1).id], ["STATE_CHECKPOINT", done.checkpointEventId]);
  const rotated = h23.state().events.at(-2);
  assert.deepEqual([rotated.type, rotated.data.reason], ["OWNER_KEYS_ROTATED", CJK200]);
  assert.equal(replay(h23.owner.exportHistory()).status, "ACCEPTED");
  await assert.rejects(h23.owner.rotateOwnerKey({ reason: "検".repeat(201) }), (e) => /EVENT_DATA_INVALID|INVALID_INPUT/.test(e.code));
  const h22 = await history(t, "2.2");
  const head = h22.state().head;
  // Refused by the write path's own replay, before anything is committed (the 2.2 rule is the 256-byte Identifier).
  await assert.rejects(h22.owner.rotateOwnerKey({ reason: CJK200 }), (e) => e.code === "TRANSITION_REJECTED" && /\$\.data\.reason: must be an Identifier/.test(e.message));
  assert.deepEqual(h22.state().head, head, "nothing written to the 2.2 history");
  // An ordinary reason still works in both.
  await h22.owner.rotateOwnerKey({ reason: "scheduled rotation" });
});

test("ruling 1: the schema check follows the version set (commentReasons) for both reason fields", () => {
  const ev = (type, data) => ({ id: "e:1", type, timestamp: 1, data });
  const rot = (reason) => ev("OWNER_KEYS_ROTATED", { ownerKeys: [], reason });
  const old = core.validateEvent(rot(CJK200), core.TRELLIS2_FORMAT, 3);
  assert.equal(old.ok, false);
  assert.match(old.reason, /\$\.data\.reason/, "2.0-2.2: the reason itself is refused (the 256-byte Identifier bound)");
  const neu = core.validateEvent(rot(CJK200), core.TRELLIS2_FORMAT, 3, { commentReasons: true });
  assert.doesNotMatch(String(neu.reason ?? ""), /\$\.data\.reason/, "2.3: the reason is fine (any refusal is about something else)");
  const loss = (reason) => ev("WITNESSES_UNBOUND", { verifierKeys: [], policy: { minimum: 0 }, acceptedLoss: { reason, heads: [] } });
  assert.match(String(core.validateEvent(loss(CJK200), core.TRELLIS2_FORMAT, 3).reason), /acceptedLoss\.reason/);
  assert.doesNotMatch(String(core.validateEvent(loss(CJK200), core.TRELLIS2_FORMAT, 3, { commentReasons: true }).reason ?? ""), /acceptedLoss\.reason/);
});

// G3: same-append dispositions through the owner handle (withDisposition).
const { generateKeyPair: gkp } = await import("../src/crypto/suites.ts");
const sameAppend = (path, extra = {}) => ({
  intentId: intentId(), path, noticeId: "counterparty.allow-key-rebind/1", noticeSha256: H("c"), reason: "the shop rotated its key after an incident",
  intentAt: Date.now() - 1000, operator: { osUser: "ops", uid: 501, host: "build-1" }, ...extra,
});

test("G3 withDisposition: the override's event and its OVERRIDE_DISPOSITION_RECORDED are written in ONE append, the record covering the event", async (t) => {
  const h = await history(t);
  const k = gkp("ed25519", "key:acme");
  const before = h.state().head.position;
  const d = sameAppend("counterparty register --allow-key-rebind");
  const { recorded, coveredEventIds } = await h.owner.withDisposition(d, () => h.owner.registerCounterparty({ counterpartyId: "acme", keys: [{ keyId: "acme:1", scheme: "ed25519", credential: k.credential }] }));
  const events = h.state().events;
  assert.equal(events.length - 1, before + 2, "two events in this append");
  const [registered, record] = events.slice(-2);
  assert.deepEqual([registered.type, record.type, record.id], ["COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED", recorded]);
  assert.deepEqual([record.data.coveredEventIds, coveredEventIds], [[registered.id], [registered.id]]);
  assert.deepEqual([record.data.recordedFrom, record.data.outcome, record.data.operator.verification], ["SAME_APPEND", "done", "UNVERIFIED"]);
  assert.equal(h.state().overrideDispositions.get(d.intentId)?.path, d.path);
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
  assert.equal(h.owner.verify().ok, true);
});

test("G3 withDisposition: refused before anything is written on a pre-2.3 history, for a path that writes no event, and nested", async (t) => {
  const h22 = await history(t, "2.2");
  const head = h22.state().head;
  const k = gkp("ed25519", "key:acme");
  let ran = false;
  await assert.rejects(h22.owner.withDisposition(sameAppend("counterparty register --allow-key-rebind"), async () => { ran = true; }), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "VERSION_SET");
  assert.deepEqual([ran, h22.state().head], [false, head], "the body never ran; nothing written");
  const h = await history(t);
  await assert.rejects(h.owner.withDisposition(sameAppend("verify --accept-rollback"), async () => {}), (e) => e.detail?.reason === "NOT_A_HISTORY_PATH");
  await assert.rejects(h.owner.withDisposition(sameAppend("counterparty register --allow-key-rebind"), () => h.owner.withDisposition(sameAppend("counterparty register --allow-key-rebind"), async () => {})), /already open/);
  // A body that writes no covered event records nothing in the history.
  const none = await h.owner.withDisposition(sameAppend("counterparty register --allow-key-rebind"), async () => "nothing");
  assert.deepEqual([none.result, none.recorded, none.coveredEventIds], ["nothing", undefined, []]);
  void k;
});

test("G3 withDisposition around removeWitness (an exclusive method) settles: the body runs under the scope's lock, never waiting for it", async (t) => {
  // Before the fix the shared withDisposition held the handle's lock while the exclusive removeWitness waited for it:
  // the promise never settled (the CLI exited 13 with `witness remove --accept-loss` and no owner key).
  const h = await history(t);
  const head = h.state().head;
  // A referenced timer: on the old lock the race ends on it ("still waiting"), not on an empty event loop.
  let timer;
  const timeout = new Promise((done) => { timer = setTimeout(() => done("still waiting after 5 s"), 5000); });
  t.after(() => clearTimeout(timer));
  const outcome = await Promise.race([
    h.owner.withDisposition(sameAppend("witness remove --accept-loss", { noticeId: "witness.remove.accept-loss/1" }), () => h.owner.removeWitness("https://w.example.invalid", { acceptRemoteLoss: true, reason: "lost" }))
      .then(() => "resolved", (e) => `${e.code}: ${e.message}`),
    timeout,
  ]);
  assert.match(outcome, /^INVALID_INPUT: https:\/\/w\.example\.invalid is not a remote witness of this history$/);
  assert.deepEqual(h.state().head, head, "nothing written");
  // (A nested exclusive call inside a SHARED operation is refused: recovery.test.mjs, the recovery's confirm.)
});

test("G3 R2: a covered write after the scope recorded its disposition is refused, never reported as covered", async (t) => {
  const h = await history(t);
  const k1 = gkp("ed25519", "key:a"), k2 = gkp("ed25519", "key:b");
  const before = h.state().events.length;
  let second;
  const done = await h.owner.withDisposition(sameAppend("counterparty register --allow-key-rebind"), async () => {
    await h.owner.registerCounterparty({ counterpartyId: "a", keys: [{ keyId: "a:1", scheme: "ed25519", credential: k1.credential }] });
    second = await h.owner.registerCounterparty({ counterpartyId: "b", keys: [{ keyId: "b:1", scheme: "ed25519", credential: k2.credential }] }).then(() => "written", (e) => `${e.code} ${e.detail?.reason}`);
  });
  assert.equal(second, "INVALID_INPUT DISPOSITION_ALREADY_RECORDED");
  assert.equal(done.coveredEventIds.length, 1, "only the covered event is reported");
  assert.equal(h.state().events.length, before + 2, "the first registration and its record; the second was not written");
});

test("G3 R3: a SAME_APPEND scope refuses a covered write that would be a separate append; the record covers only its own append (Astra's multi-append control)", async (t) => {
  const h = await history(t);
  const k1 = gkp("ed25519", "key:a"), k2 = gkp("ed25519", "key:b");
  await h.owner.registerCounterparty({ counterpartyId: "a", keys: [{ keyId: "a:1", scheme: "ed25519", credential: k1.credential }] });
  const head = h.state().head;
  // Retire, then register, as two appends inside one rotate scope (11fd74c/d2bdb45 covered both with one SAME_APPEND record).
  let registered = "not reached";
  await assert.rejects(h.owner.withDisposition(sameAppend("counterparty rotate --allow-key-rebind"), async () => {
    await h.owner.retireCounterparty({ counterpartyId: "a" });
    registered = await h.owner.registerCounterparty({ counterpartyId: "a", keys: [{ keyId: "a:2", scheme: "ed25519", credential: k2.credential }], allowKeyRebind: true }).then(() => "written", (e) => e.code);
  }), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "SEPARATE_APPEND" && /COUNTERPARTY_RETIRED would be appended on its own/.test(e.message));
  assert.equal(registered, "not reached");
  assert.deepEqual(h.state().head, head, "nothing written: no retirement, no registration, no record");
  // The combined method writes them in ONE append, and the record covers exactly that append.
  const { coveredEventIds, recordedIds } = await h.owner.withDisposition(sameAppend("counterparty rotate --allow-key-rebind"), () => h.owner.rotateCounterparty({ counterpartyId: "a", keys: [{ keyId: "a:2", scheme: "ed25519", credential: k2.credential }], allowKeyRebind: true }));
  const events = h.state().events;
  assert.equal(events.length, head.position + 1 + 3, "one append of three events");
  assert.deepEqual([events.at(-1).id, events.at(-1).data.coveredEventIds, coveredEventIds], [recordedIds[0], [events.at(-3).id, events.at(-2).id], [events.at(-3).id, events.at(-2).id]]);
});

test("G3 R2: rotateCounterparty checks every input first (a refused key retires nothing) and writes retire + register + record in ONE append", async (t) => {
  const h = await history(t);
  const k1 = gkp("ed25519", "key:old"), k2 = gkp("ed25519", "key:new");
  await h.owner.registerCounterparty({ counterpartyId: "acme", keys: [{ keyId: "acme:1", scheme: "ed25519", credential: k1.credential }] });
  const head = h.state().head;
  // A malformed credential and a key already in use by another role: refused, the counterparty still ACTIVE, nothing written.
  for (const keys of [[{ keyId: "acme:2", scheme: "ed25519", credential: "0xnot-a-key" }], [{ keyId: "acme:2", scheme: "ed25519", credential: h.signer().credential }]]) {
    await assert.rejects(h.owner.withDisposition(sameAppend("counterparty rotate --allow-key-rebind"), () => h.owner.rotateCounterparty({ counterpartyId: "acme", keys, allowKeyRebind: true })),
      (e) => e.code === "INVALID_INPUT");
    assert.deepEqual(h.state().head, head, "nothing written, the old keys not retired");
    assert.equal(h.state().counterparties.get("acme").status, "ACTIVE");
  }
  const d = sameAppend("counterparty rotate --allow-key-rebind");
  const { result, recordedIds, coveredEventIds } = await h.owner.withDisposition(d, () => h.owner.rotateCounterparty({ counterpartyId: "acme", keys: [{ keyId: "acme:2", scheme: "ed25519", credential: k2.credential }], allowKeyRebind: true }));
  const events = h.state().events;
  const [retired, registered, record] = events.slice(-3);
  assert.deepEqual([retired.type, registered.type, record.type], ["COUNTERPARTY_RETIRED", "COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.deepEqual([record.data.coveredEventIds, coveredEventIds, recordedIds, result.retired.eventId], [[retired.id, registered.id], [retired.id, registered.id], [record.id], retired.id]);
  assert.equal(events.length, head.position + 1 + 3);
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
});

test("G3 R2 addendum: a call left running when withDisposition returns cannot write afterwards (the scope's hold is revoked)", async (t) => {
  const h = await history(t);
  const slow = (() => { const { signHashSync: _sync, ...s } = h.signer(); return { ...s, signHash: async (...a) => { await new Promise((r) => setTimeout(r, 100)); return s.signHash(...a); } }; })();
  const st = h.state();
  const handle = core.openLocalOwner({ historyFile: h.historyFile, domain: st.genesis.domain, owner: "operations", controller: "operator", now: () => Date.now(), witness: false, signer: slow });
  t.after(() => handle.close());
  const k = gkp("ed25519", "key:late");
  let detached;
  const head = h.state().head;
  await handle.withDisposition(sameAppend("counterparty register --allow-key-rebind"), async () => {
    detached = handle.registerCounterparty({ counterpartyId: "late", keys: [{ keyId: "late:1", scheme: "ed25519", credential: k.credential }] });
    detached.catch(() => {});
    return "returned without waiting";
  }).catch(() => {});
  const outcome = await detached.then(() => "written", (e) => `${e.code} ${e.detail?.reason}`);
  assert.equal(outcome, "INVALID_INPUT OPERATION_ENDED");
  assert.deepEqual(h.state().head, head, "nothing written by the detached call");
  // The handle works normally afterwards.
  await handle.registerCounterparty({ counterpartyId: "late", keys: [{ keyId: "late:1", scheme: "ed25519", credential: k.credential }] });
  assert.equal(h.state().counterparties.get("late").status, "ACTIVE");
});

test("G3 withDisposition on a rotation: ROTATED and its record in ONE append, the record signed by the INCOMING key", async (t) => {
  const h = await history(t);
  const before = h.state();
  const d = sameAppend("owner rotate-key --emergency", { noticeId: "owner.emergency/1" });
  const { result, recorded, coveredEventIds } = await h.owner.withDisposition(d, () => h.owner.rotateOwnerKey({ emergency: true, reason: "the old key was on a lost laptop" }));
  const events = h.state().events;
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.equal(events.length, before.events.length + 3);
  const [rotated, record, checkpoint] = events.slice(-3);
  assert.deepEqual([checkpoint.type, checkpoint.id], ["STATE_CHECKPOINT", result.checkpointEventId], "after the rotation's append, not inside it");
  assert.deepEqual([rotated.type, record.type, record.id, coveredEventIds], ["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED", recorded, [rotated.id]]);
  assert.equal(record.data.controlAuthorization.keyId, result.keyId, "signed by the new owner key");
  assert.notEqual(record.data.controlAuthorization.keyId, before.ownerKeyEpochs.at(-1).keys[0].keyId);
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
  assert.equal(h.owner.verify().ok, true);
  // The handle keeps working with the new key afterwards.
  await h.owner.createAgent({ id: "after-rotation" });
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
});

test("G3 genesisDispositions: init's override dispositions are in the first append, after the genesis; refused unless 2.3", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-2-3-init-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const d1 = sameAppend("init --reuse-existing-key", { noticeId: "new-history.reuse-existing-key/1" });
  const d2 = sameAppend("init --no-next-key", { noticeId: "new-history.no-next-key/1" });
  const historyFile = join(dir, "h.jsonl");
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, genesisDispositions: [d1, d2] });
  const events = owner.exportHistory();
  assert.deepEqual(events.map((e) => e.type), ["DEPLOYMENT_INITIALIZED", "PRINCIPAL_CREATED", "OVERRIDE_DISPOSITION_RECORDED", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.deepEqual(events.slice(2).map((e) => [e.data.path, e.data.coveredEventIds]), [[d1.path, [events[0].id]], [d2.path, [events[0].id]]]);
  assert.equal(replay(events).status, "ACCEPTED");
  owner.close();
  await assert.rejects(createLocalOwner({ historyFile: join(dir, "h22.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, versionSet: "2.2", genesisDispositions: [d1] }), (e) => e.detail?.reason === "VERSION_SET");
  await assert.rejects(createLocalOwner({ historyFile: join(dir, "hx.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, genesisDispositions: [sameAppend("witness add --allow-offline")] }), (e) => e.detail?.reason === "NOT_A_GENESIS_PATH");
});

test("G3 anchor (the CLI's own writer): ANCHOR_RECORDED and its disposition in ONE append; below 2.3 nothing is signed or written", async (t) => {
  const anchorOnce = async (h, d) => {
    const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.historyFile));
    const store = openHistoryStore(h.historyFile, { signer, witness: false });
    try {
      const state = store.state(), context = core.anchorContextOf(state);
      const attestation = await core.attestHead(signer, context.domain, state.head, context.algorithm);
      const target = core.localAnchorLog(`${h.historyFile}.anchors`);
      const receipt = await target.submit(attestation, context);
      const unsigned = core.anchorRecordedEvent(attestation, target, receipt, Date.now(), `event:anchor:${state.head.position}`);
      return await store.withExclusiveWriter(async (writer) => {
        const previous = store.head();
        const { event, record } = await core.signedWithSameAppendDisposition(signer, unsigned, store.state(), previous, d, "event:disposition:anchor-1");
        return { event, record, head: writer.appendAllAtExpectedHead([event, record], previous) };
      });
    } finally { store.close(); }
  };
  const h = await history(t);
  const before = h.state().events.length;
  const d = sameAppend("anchor --allow-remote", { noticeId: "anchor.allow-remote/1" });
  const { event, record } = await anchorOnce(h, d);
  const events = h.state().events;
  assert.equal(events.length, before + 2, "two events in one append");
  assert.deepEqual(events.slice(-2).map((e) => [e.type, e.id]), [["ANCHOR_RECORDED", event.id], ["OVERRIDE_DISPOSITION_RECORDED", record.id]]);
  assert.deepEqual(record.data.coveredEventIds, [event.id]);
  assert.equal(h.state().overrideDispositions.get(d.intentId)?.path, "anchor --allow-remote");
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
  // A 2.2 history: refused before anything is signed; the history is unchanged.
  const old = await history(t, "2.2");
  const count = old.state().events.length;
  await assert.rejects(anchorOnce(old, sameAppend("anchor --allow-remote")), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "VERSION_SET");
  assert.equal(old.state().events.length, count);
});

test("G3 two overrides on one command (rotate-key --emergency --reset-policy): one record per path id, both in the rotation's append; mixed paths are refused", async (t) => {
  const h = await history(t);
  const before = h.state().events.length;
  const a = sameAppend("owner rotate-key --emergency", { noticeId: "owner.emergency/1" });
  const b = sameAppend("owner rotate-key --reset-policy", { noticeId: "owner.reset-policy/1" });
  const { recordedIds, coveredEventIds } = await h.owner.withDisposition([a, b], () => h.owner.rotateOwnerKey({ emergency: true, resetPolicy: true, reason: "the old key was on a lost laptop" }));
  const events = h.state().events;
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.equal(events.length, before + 4, "the rotation and two records, then the checkpoint");
  assert.equal(events.at(-1).type, "STATE_CHECKPOINT");
  const [rotated, r1, r2] = events.slice(-4, -1);
  assert.deepEqual([rotated.type, r1.type, r2.type], ["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.deepEqual([r1.data.path, r2.data.path], [a.path, b.path]);
  assert.deepEqual([r1.data.coveredEventIds, r2.data.coveredEventIds, coveredEventIds], [[rotated.id], [rotated.id], [rotated.id]]);
  assert.deepEqual(recordedIds, [r1.id, r2.id]);
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
  const count = h.state().events.length;
  await assert.rejects(h.owner.withDisposition([sameAppend("counterparty register --allow-key-rebind"), sameAppend("owner rotate-key --emergency")], async () => {}),
    (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "MIXED_PATHS");
  await assert.rejects(h.owner.withDisposition([a, sameAppend("owner commit-next-key --reset-policy")],
    async () => assert.fail("mixed owner commands entered the disposition scope")), e => e.detail?.reason === "MIXED_PATHS");
  await assert.rejects(h.owner.withDisposition([a, { ...b, intentId: a.intentId }], async () => {}), (e) => e.detail?.reason === "DUPLICATE_DISPOSITION");
  assert.equal(h.state().events.length, count);
});

test("G3 LOG_IMPORT: logImports builds one record per intent not yet in the history; importDispositions writes them; a second import finds nothing", async (t) => {
  const { appendIntent, appendOutcome, readDispositionLog, logImports, noticeForPath, noticeSha256 } = core;
  const h = await history(t);
  const hid = h.historyId;
  const log = join(h.dir, "history.jsonl.dispositions.jsonl");
  const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.historyFile));
  const owner = { signer: { signer, role: "owner" } };
  const notice = noticeForPath("verify --accept-rollback");
  const base = (path, readOnly, history = { historyId: hid }) => ({ path, readOnly, noticeId: notice.noticeId, noticeSha256: noticeSha256(notice.text), noticeText: notice.text, reason: "restored from the nightly backup", args: [], ...(history === null ? {} : { history }) });
  const done = appendIntent(log, base("verify --accept-rollback", false), owner);
  appendOutcome(log, done.intentId, "done", { head: 3 }, owner);
  const unsigned = appendIntent(log, base("verify --accept-rollback", false), { keyUnavailable: "no key at hand" });
  appendOutcome(log, unsigned.intentId, "not-applied", {}, { keyUnavailable: "no key at hand" });
  const running = appendIntent(log, base("verify --accept-rollback", false), owner);            // this process: still running
  const crashed = appendIntent(log, base("verify --accept-rollback", false), { ...owner, testPid: 2 ** 22 + 12345 });
  const readOnly = appendIntent(log, base("verify --no-remote", true), owner);
  const credentialFor = (keyId) => h.state().ownerKeyEpochs.flatMap((e) => e.keys).find((k) => k.keyId === keyId)?.credential;
  const recorded = (id) => h.state().overrideDispositions.has(id);
  const view = readDispositionLog(log);
  const { imports, waiting } = logImports(view, hid, recorded, credentialFor);
  assert.deepEqual(waiting, [running.intentId], "an intent whose process still runs is not imported");
  const by = Object.fromEntries(imports.map((i) => [i.intentId, i]));
  assert.deepEqual([by[done.intentId].outcome, by[unsigned.intentId].outcome, by[crashed.intentId].outcome, by[readOnly.intentId].outcome], ["done", "not-applied", "reconciled-unknown", "unknown-read-only"]);
  assert.deepEqual([by[done.intentId].data.log.intentSignature, by[done.intentId].data.log.outcomeSignature], ["VERIFIED", "VERIFIED"]);
  assert.deepEqual([by[unsigned.intentId].data.log.intentSignature, by[unsigned.intentId].data.log.outcomeSignature], ["UNSIGNED", "UNSIGNED"]);
  assert.deepEqual([by[done.intentId].data.originHistoryId, by[done.intentId].data.historyBinding], [hid, "MATCHES"], "the import names this history (4ge R7)");
  assert.equal(by[crashed.intentId].data.log.outcomeSeq, null);
  assert.equal(by[done.intentId].data.log.headSha256, view.lastVerifiedHead);
  assert.equal(by[done.intentId].data.log.lineSha256, view.lineHashes[0]);
  const before = h.state().events.length;
  const written = await h.owner.importDispositions(imports.map((i) => i.data));
  assert.equal(h.state().events.length, before + imports.length);
  assert.equal(written.length, 4);
  for (const i of imports) assert.equal(h.state().overrideDispositions.get(i.intentId)?.recordedFrom, "LOG_IMPORT");
  assert.equal(replay(h.owner.exportHistory()).status, "ACCEPTED");
  assert.deepEqual(logImports(readDispositionLog(log), hid, recorded, credentialFor).imports, [], "nothing left to import");
  // A changed line under a known key is refused, nothing imported.
  const { readFileSync, writeFileSync } = await import("node:fs");
  const lastLine = () => { const lines = readFileSync(log, "utf8").split("\n").filter((l) => l !== ""); return { lines, last: JSON.parse(lines.at(-1)) }; };
  const rewriteLast = (mutate) => { const { lines, last } = lastLine(); mutate(last); writeFileSync(log, `${[...lines.slice(0, -1), JSON.stringify(last)].join("\n")}\n`); };
  appendIntent(log, base("verify --accept-rollback", false), { ...owner, testPid: 2 ** 22 + 12346 });
  const signedLast = readFileSync(log, "utf8");
  rewriteLast((l) => { l.reason = "restored from ANOTHER backup"; });   // the chain still links (prev unchanged); the signature does not verify
  assert.equal(readDispositionLog(log).torn, undefined, "the chain itself is intact");
  assert.throws(() => logImports(readDispositionLog(log), hid, recorded, credentialFor), (e) => e.code === "DISPOSITION_LINE_SIGNATURE_INVALID");
  // 4ge R7 (Astra-Sec MEDIUM): a stripped or malformed signature is REFUSED, never downgraded; an unknown key is UNKNOWN_KEY.
  const strip = [
    ["the signature removed, the key kept", (l) => { delete l.sig; }],
    ["the key tuple without a role", (l) => { delete l.key.role; }],
    ["a signature that is not hex", (l) => { l.sig = "not-a-signature"; }],
    ["a signature with no key", (l) => { l.key = null; }],
  ];
  for (const [what, mutate] of strip) {
    writeFileSync(log, signedLast); rewriteLast(mutate);
    assert.throws(() => logImports(readDispositionLog(log), hid, recorded, credentialFor), (e) => e.code === "DISPOSITION_LINE_SIGNATURE_INVALID", what);
  }
  writeFileSync(log, signedLast);
  const unknownKey = logImports(readDispositionLog(log), hid, recorded, () => undefined).imports.at(-1);
  assert.equal(unknownKey.intentSignature, "UNKNOWN_KEY", "a well-formed signature by a key the history does not know");
  // 4ge R8 (Astra's G3 R7 point 2): with a key the history does NOT know, a malformed key tuple, scheme or signature
  // encoding is still refused as malformed, never classed UNKNOWN_KEY (the key lookup comes after these checks).
  const malformedUnknown = [
    ["an Ed25519 key with sig 0x0", (l) => { l.sig = "0x0"; }],
    ["an Ed25519 signature one byte short", (l) => { l.sig = l.sig.slice(0, -2); }],
    ["an Ed25519 signature in uppercase hex", (l) => { l.sig = `0x${l.sig.slice(2).toUpperCase()}`; }],
    ["an eip191 key with an Ed25519-length signature", (l) => { l.key.scheme = "eip191-personal-sign-keccak256"; }],
    ["an unknown scheme", (l) => { l.key.scheme = "rsa-pss"; }],
    ["an unknown role", (l) => { l.key.role = "admin"; }],
    ["an extra field in the key tuple", (l) => { l.key.note = "x"; }],
  ];
  for (const [what, mutate] of malformedUnknown) {
    writeFileSync(log, signedLast); rewriteLast(mutate);
    assert.throws(() => logImports(readDispositionLog(log), hid, recorded, () => undefined), (e) => e.code === "DISPOSITION_LINE_SIGNATURE_INVALID", what);
  }
  writeFileSync(log, signedLast);
  // 4ge R7 (Astra-Sec HIGH 2): the same intent in another history is refused; an intent naming no history needs the owner's confirmation.
  const other = await history(t);
  const otherLog = join(other.dir, "o.dispositions.jsonl");
  const foreign = appendIntent(otherLog, base("verify --accept-rollback", false, { historyId: hid }), { ...owner, testPid: 2 ** 22 + 12347 });
  assert.throws(() => logImports(readDispositionLog(otherLog), other.historyId, () => false, () => undefined), (e) => e.code === "DISPOSITION_LINE_OTHER_HISTORY" && e.message.includes(foreign.intentId));
  const unboundLog = join(other.dir, "u.dispositions.jsonl");
  appendIntent(unboundLog, base("verify --accept-rollback", false, null), { keyUnavailable: "no key", testPid: 2 ** 22 + 12348 });
  assert.throws(() => logImports(readDispositionLog(unboundLog), other.historyId, () => false, () => undefined), (e) => e.code === "DISPOSITION_LINE_UNBOUND");
  const confirmed = logImports(readDispositionLog(unboundLog), other.historyId, () => false, () => undefined, { acceptUnbound: true }).imports[0];
  assert.deepEqual([confirmed.historyBinding, confirmed.data.historyBinding, confirmed.data.originHistoryId], ["OWNER_CONFIRMED_UNBOUND", "OWNER_CONFIRMED_UNBOUND", other.historyId]);
  await other.owner.importDispositions([confirmed.data]);
  assert.equal(replay(other.owner.exportHistory()).status, "ACCEPTED");
  // The import of the first history's record into the other one is refused by replay too (it names the first history).
  await assert.rejects(other.owner.importDispositions([{ ...by[done.intentId].data, intentId: "f".repeat(32) }]), (e) => /not this history/.test(`${e.code} ${e.message}`));
  // 4ge R7 (D1): an intent carries the notice text, and it must hash to noticeSha256.
  assert.throws(() => appendIntent(log, { ...base("verify --accept-rollback", false), noticeText: undefined }), (e) => e.code === "DISPOSITION_INPUT_INVALID");
  assert.throws(() => appendIntent(log, { ...base("verify --accept-rollback", false), noticeText: `${notice.text} (edited)` }), (e) => e.code === "DISPOSITION_INPUT_INVALID");
  // Below 2.3: refused.
  const old = await history(t, "2.2");
  await assert.rejects(old.owner.importDispositions([by[done.intentId].data]), (e) => e.detail?.reason === "VERSION_SET");
});

// CHECKPOINT-OUTCOME-01 (Astra-Sec STOP-SHIP 2, vm-final-01 review): a covered write that COMMITTED with a finding raises
// before its result sets the scope's markers. withDisposition must pass COMMITTED_WITH_FINDING through: its fallback would
// say DISPOSITION_NOT_RECORDED (mayHaveCommitted false) for an event whose record is in the same, committed append.
const { POST_APPEND_TEST_SEAMS } = await import("#test-seams");
const { EngineError } = await import("../src/errors.ts");
const severeWitnessOnce = (t) => {
  let fired = false;
  POST_APPEND_TEST_SEAMS.witness = () => { if (!fired) { fired = true; throw new EngineError("ROLLBACK_DETECTED", "synthetic: rollback evidence while delivering the committed head"); } };
  t.after(() => { delete POST_APPEND_TEST_SEAMS.witness; });
};
for (const [name, path, body] of [
  ["registerCounterparty", "counterparty register --allow-key-rebind", (h, k) => h.owner.registerCounterparty({ counterpartyId: "acme", keys: [{ keyId: "acme:1", scheme: "ed25519", credential: k.credential }] })],
  ["rotateCounterparty", "counterparty rotate --allow-key-rebind", (h, k) => h.owner.rotateCounterparty({ counterpartyId: "a", keys: [{ keyId: "a:2", scheme: "ed25519", credential: k.credential }], allowKeyRebind: true })],
]) {
  test(`withDisposition + ${name}: a finding after the committed append is COMMITTED_WITH_FINDING, never DISPOSITION_NOT_RECORDED; the record is in the append`, async (t) => {
    const h = await history(t);
    if (name === "rotateCounterparty") await h.owner.registerCounterparty({ counterpartyId: "a", keys: [{ keyId: "a:1", scheme: "ed25519", credential: gkp("ed25519", "key:a").credential }] });
    const before = h.state().head.position;
    const d = sameAppend(path);
    severeWitnessOnce(t);
    const caught = await h.owner.withDisposition(d, () => body(h, gkp("ed25519", "key:b"))).then(() => undefined, (e) => e);
    // The behaviour first: committed, the finding kept, not the false "not recorded".
    assert.equal(caught?.code, "COMMITTED_WITH_FINDING", `${caught?.code}: ${caught?.message}`);
    assert.deepEqual([caught.detail.committed, caught.detail.finding.code], [true, "ROLLBACK_DETECTED"]);
    const events = h.state().events.slice(before + 1);
    const record = events.at(-1);
    assert.equal(record.type, "OVERRIDE_DISPOSITION_RECORDED", "the disposition record is in the committed append");
    assert.deepEqual(record.data.coveredEventIds, events.slice(0, -1).map((e) => e.id));
    assert.equal(h.state().overrideDispositions.get(d.intentId)?.path, path);
  });
}
