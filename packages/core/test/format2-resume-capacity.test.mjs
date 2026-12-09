// MR-7: an owner's attestation covers a prefix; the unsigned store carries it forward while appending the tail.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { resetStoreCountersForTests, setCapacityLimitsForTests, storeCounters } from "#test-seams";
import * as core from "../src/index.ts";
import * as local from "../src/local.ts";
import * as adapter from "../src/adapter.ts";
import * as gateway from "../src/internal-memory-gateway.ts";
import { assertCapacityTransition, capacityOf, capacityVerdict, keyPairFromPrivateKey, observeState, stateRootOf } from "../src/index.ts";
import { loadOwnerKeyFile, ownerKeyPathFor, signerFromKeyPair } from "../src/signer.ts";
import { createHistoryStore, enablePooledPrefixChecks, openHistoryStore, resumeRootOf } from "../src/store.ts";
import { checklist, dispositionFixture } from "./helpers/duty-fixture.mjs";
import { tracked } from "./support/tmp.mjs";

const fixture = new URL("../../../conformance/v2-g3/histories/budget-v2.json", import.meta.url);
const fixtureEvents = JSON.parse(readFileSync(fixture, "utf8"));
const events = fixtureEvents.slice(0, 10);
const S = 8;
const digest = bytes => createHash("sha256").update(bytes).digest("hex");

function history(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "resume-capacity-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "history.jsonl");
  const signer = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:1", "0x" + "1001".padStart(64, "0")));
  createHistoryStore(path, events.slice(0, S + 1), { signer, witness: false }).close();
  const writer = openHistoryStore(path, { witness: false });
  try { writer.appendAll(events.slice(S + 1)); } finally { writer.close(); }
  return { path, canonical: readFileSync(path, "utf8") };
}

const reordered = line => {
  const { version, previousHash, event, recordHash } = JSON.parse(line);
  return JSON.stringify({ event, recordHash, version, previousHash });
};
const escaped = line => line.replace('"event":', '"\\u0065vent":').replace('"event:budget:', '"\\u0065vent:budget:');
const spaced = line => " \t" + line + "\r";
const variants = { canonical: line => line, escaped, whitespace: spaced, reordered,
  combined: line => spaced(escaped(reordered(line))) };

function observe(path, trust) {
  const store = openHistoryStore(path, { trust, witness: false });
  try {
    assert.equal(store.loadedBy(), trust);
    if (trust === "CHECKPOINT_RESUME") assert.deepEqual(resumeRootOf(store), { source: "PIN", position: S });
    const state = store.state(), view = observeState(state, { at: state.head.canonicalTime });
    return { head: store.head(), root: stateRootOf(state),
      why: view.why({ actor: "spender", action: "spend", resource: "vendor:acme", amount: 10n }),
      survives: view.survives("spender"), capacity: capacityOf(state) };
  } finally { store.close(); }
}

test("MR-7: the signed prefix and replayed tail give the same capacity for every format-2 spelling", t => {
  const { path, canonical } = history(t);
  const bytes = Buffer.byteLength(canonical);
  // One byte of canonical room before the reserve. The alternate prefix alone can exhaust this under H10.
  setCapacityLimitsForTests({ maxFileBytes: bytes + 4097, reservedFileBytes: 4096 });
  t.after(() => setCapacityLimitsForTests());
  const expected = observe(path, "FULL_REPLAY");
  assert.equal(expected.capacity.mode, "OPEN");
  assert.equal(expected.capacity.fileBytes, bytes);
  for (const [name, spell] of Object.entries(variants)) {
    const text = canonical.trimEnd().split("\n").map(spell).join("\n") + "\n";
    if (name !== "canonical") assert.notEqual(text, canonical);
    writeFileSync(path, text);
    t.diagnostic(`${name} bytes=${Buffer.byteLength(text)} sha256=${digest(text)}`);
    for (const trust of ["FULL_REPLAY", "CHECKPOINT_RESUME"]) {
      const actual = observe(path, trust);
      assert.equal(actual.capacity.fileBytes, bytes, `${name} ${trust} canonical fileBytes (mode ${actual.capacity.mode})`);
      assert.deepEqual(actual, expected, `${name} ${trust}`);
    }
  }
});

test("MR-7: a same-size reordering with the same last line invalidates the protected replay cache", t => {
  const { path, canonical } = history(t);
  const store = openHistoryStore(path, { trust: "FULL_REPLAY", witness: false });
  t.after(() => store.close());
  enablePooledPrefixChecks(store);
  const head = store.head();
  const checkedHead = () => store.withExclusiveWriter(() => store.head());
  resetStoreCountersForTests();
  assert.deepEqual(checkedHead(), head);
  assert.equal(storeCounters.poolReloads, 0);
  const lines = canonical.split("\n");
  lines[1] = reordered(lines[1]);
  const alternate = lines.join("\n");
  assert.equal(Buffer.byteLength(alternate), Buffer.byteLength(canonical));
  assert.notEqual(digest(alternate), digest(canonical));
  t.diagnostic(`cache rewrite sha256=${digest(alternate)}`);
  writeFileSync(path, alternate);
  assert.deepEqual(checkedHead(), head);
  assert.deepEqual([storeCounters.poolPrefixHashes, storeCounters.poolReloads, storeCounters.fullReplays], [2, 1, 1]);
  const id = events[1].id;
  lines[1] = lines[1].replace(JSON.stringify(id), JSON.stringify(id.slice(0, -1) + "x"));
  const invalid = lines.join("\n");
  assert.notEqual(invalid, alternate);
  assert.equal(Buffer.byteLength(invalid), Buffer.byteLength(alternate));
  writeFileSync(path, invalid);
  assert.throws(() => store.withExclusiveWriter(() => assert.fail("invalid cached prefix admitted")),
    // MR-190 (f22): the detail gains its closed reason (keys added only).
    { code: "INVALID_HISTORY", message: "record 1: record integrity check failed", detail: { position: 1, reason: "RECORD_INTEGRITY" } });
  t.diagnostic(`invalid cache rewrite sha256=${digest(invalid)}`);
});

// Count whole physical records passed to JSON.parse, including repeat calls, only while the store opens.
function openCountingLines(path, lines) {
  const counts = new Map(lines.map(line => [line, 0]));
  const parse = JSON.parse;
  JSON.parse = function(text, ...args) {
    if (counts.has(text)) counts.set(text, counts.get(text) + 1);
    return parse.call(this, text, ...args);
  };
  try {
    const reader = openHistoryStore(path, { trust: "CHECKPOINT_RESUME", witness: false });
    return { reader, counts };
  } finally { JSON.parse = parse; }
}

test("MR-7: prefix sizing preserves the resume parse budget and charges short C0 escapes at the reserve threshold", async t => {
  const d = await dispositionFixture(t);
  const reasons = checklist();
  reasons.SOURCE_REVIEWED.reason = "a\bb\tc\nd\fe\rf 😀";
  await d.duties.dispose({ ...d.input, checklist: reasons });
  const path = join(d.dir, "signed.jsonl");
  const signer = loadOwnerKeyFile(ownerKeyPathFor(d.config.historyFile));
  createHistoryStore(path, d.events, { signer, witness: false }).close();
  const canonical = readFileSync(path, "utf8");
  const lines = canonical.slice(0, -1).split("\n");
  assert.equal(lines.length, 20);
  const bytes = Buffer.byteLength(canonical);
  const short = JSON.stringify(JSON.parse(lines.at(-1)));
  assert.equal(Buffer.byteLength(short), Buffer.byteLength(lines.at(-1)) - 20);
  setCapacityLimitsForTests({ maxFileBytes: bytes + 4096, reservedFileBytes: 4096 });
  t.after(() => setCapacityLimitsForTests());
  for (const [label, shown, parseBudget] of [
    ["writer", lines, 1],
    ["short", [...lines.slice(0, -1), short], 1],
    ["spaced", lines.map(line => " " + line), 12],
  ]) {
    const raw = shown.join("\n") + "\n";
    writeFileSync(path, raw);
    const full = openHistoryStore(path, { trust: "FULL_REPLAY", witness: false });
    let expected;
    try { expected = capacityOf(full.state()); } finally { full.close(); }
    assert.equal(expected.fileBytes, bytes);
    assert.equal(expected.mode, "RESERVED");
    resetStoreCountersForTests();
    const { reader, counts } = openCountingLines(path, shown);
    try {
      assert.equal(reader.loadedBy(), "CHECKPOINT_RESUME");
      assert.deepEqual(resumeRootOf(reader), { source: "PIN", position: 19 });
      const actual = capacityOf(reader.state());
      const parsed = [...counts.values()].reduce((sum, n) => sum + n, 0);
      t.diagnostic(`${label}: physical=${Buffer.byteLength(raw)} charged=${actual.fileBytes} mode=${actual.mode} whole-line parses=${parsed} sha256=${digest(raw)}`);
      assert.deepEqual(actual, expected, label);
      assert.equal(storeCounters.fullReplays, 0);
      assert.ok(parsed <= parseBudget, `${label}: ${parsed} whole-line parses exceed the H10 budget of ${parseBudget}`);
    } finally { reader.close(); }
  }
});

test("MR-7: escaped UTF-8 scalars, quotes and backslashes retain their canonical widths", t => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "resume-string-")));
  const path = join(dir, "history.jsonl");
  const id = 'é中😀"\\/ x';
  const signer = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:1", "0x" + "1001".padStart(64, "0")));
  createHistoryStore(path, [{ ...events[0], id }], { signer, witness: false }).close();
  const raw = readFileSync(path, "utf8");
  const alternate = raw.replace(JSON.stringify(id), String.raw`"\u00E9\u4e2d\uD83D\uDE00\u0022\u005C\/\u0020x"`);
  assert.notEqual(raw, alternate);
  for (const text of [raw, alternate]) {
    writeFileSync(path, text);
    for (const trust of ["FULL_REPLAY", "CHECKPOINT_RESUME"]) {
      const reader = openHistoryStore(path, { trust, witness: false });
      try {
        assert.equal(reader.loadedBy(), trust);
        assert.equal(reader.state().events[0].id, id);
        assert.equal(capacityOf(reader.state()).fileBytes, Buffer.byteLength(raw));
      } finally { reader.close(); }
    }
  }
});

test("MR-7: an unread body stays lazy and a detected prefix failure cannot answer a capacity query", t => {
  const { path, canonical } = history(t);
  const lines = canonical.slice(0, -1).split("\n");
  const q = 1;
  const damage = id => " " + lines[q].replace(JSON.stringify(events[q].id), JSON.stringify(id));
  const options = { trust: "CHECKPOINT_RESUME", witness: false };
  // MR-190 (f22, the Coordinator's ruling 2026-11-29T18:20:32Z): the refusal's detail gains its closed reason (keys added only).
  const integrity = { code: "INVALID_HISTORY", detail: { position: q, reason: "RECORD_INTEGRITY" }, message: `record ${q}: record integrity check failed` };
  const write = line => writeFileSync(path, [...lines.slice(0, q), line, ...lines.slice(q + 1)].join("\n") + "\n");
  write(damage("x"));
  const { reader, counts } = openCountingLines(path, [damage("x")]);
  try {
    assert.equal(reader.loadedBy(), "CHECKPOINT_RESUME");
    assert.equal(counts.get(damage("x")), 0, "the shortened body has never been parsed");
    assert.throws(() => reader.state().events[q], integrity);
    assert.equal(existsSync(path + ".state"), false);
    resetStoreCountersForTests();
    assert.throws(() => capacityOf(reader.state()), integrity);
    assert.ok(storeCounters.fullReplays > 0);
  } finally { reader.close(); }

  // MR-190 (f22): the integrity refusal's detail gains its closed reason. MR-341 (P2): the unparsable record names one too
  // (UNPARSABLE; this parser message has no closed code of its own, so no parserCode).
  for (const [line, message, detail] of [
    // The rotation scan must read this line, and its recomputed hash disagrees.
    [damage("OWNER_KEYS_ROTATED"), integrity.message, { position: q, reason: "RECORD_INTEGRITY" }],
    // An escape with an undefined canonical width is already a defect during sizing.
    [damage("x").replace('"x"', '"\\q"'), /record 1: unparsable record: invalid escape/, { position: q, reason: "UNPARSABLE" }],
  ]) {
    writeFileSync(path, canonical);
    openHistoryStore(path, options).close();
    assert.ok(existsSync(path + ".state"));
    write(line);
    resetStoreCountersForTests();
    const inspection = openHistoryStore(path, { ...options, inspect: true });
    try {
      assert.equal(inspection.loadedBy(), "FULL_REPLAY");
      assert.equal(resumeRootOf(inspection), undefined);
      assert.ok(storeCounters.fullReplays > 0);
      assert.throws(() => capacityOf(inspection.state()), { code: "INVALID_HISTORY", detail, message });
    } finally { inspection.close(); }
    assert.throws(() => {
      const store = openHistoryStore(path, options);
      try { capacityOf(store.state()); } finally { store.close(); }
    }, { code: "INVALID_HISTORY", detail, message });
    assert.equal(existsSync(path + ".state"), false);
    assert.equal(existsSync(path + ".state.journal"), false);
  }
});

const resumeOptions = { trust: "CHECKPOINT_RESUME", witness: false };
const snapshotFiles = path => [path + ".state", path + ".state.journal"];
// MR-190 (f22, the Coordinator's ruling 2026-11-29T18:20:32Z): the refusal's detail gains its closed reason (keys added only).
const integrityAt = q => ({ code: "INVALID_HISTORY", detail: { position: q, reason: "RECORD_INTEGRITY" }, message: `record ${q}: record integrity check failed` });

// Change the bytes on disk before open. The signed prefix is adopted while this particular body is still unread.
function unreadMismatch(path, canonical) {
  const lines = canonical.split("\n");
  lines[1] = lines[1].replace(JSON.stringify(events[1].id), '"x"');
  writeFileSync(path, lines.join("\n"));
  const { reader, counts } = openCountingLines(path, [lines[1]]);
  assert.deepEqual(resumeRootOf(reader), { source: "PIN", position: S });
  assert.equal(counts.get(lines[1]), 0);
  return reader;
}

for (const detector of ["verify", "lazy read"]) {
  test(`MR-7: ${detector} as first detector invalidates fresh and retained capacity`, t => {
    const { path, canonical } = history(t);
    const reader = unreadMismatch(path, canonical);
    t.after(() => reader.close());
    const held = reader.state();
    let original;
    assert.throws(() => {
      try { return detector === "verify" ? reader.verify() : held.events[1]; }
      catch (error) { original = error; throw error; }
    }, integrityAt(1));
    assert.ok(snapshotFiles(path).every(file => !existsSync(file)));
    resetStoreCountersForTests();
    assert.throws(() => capacityOf(held), error => error === original);
    assert.throws(() => core.forkReplayState(held), error => error === original);
    assert.throws(() => core.withProspectiveEvent(held, fixtureEvents[10]), error => error === original);
    assert.throws(() => capacityVerdict(held, events[0], 1), error => error === original);
    assert.throws(() => assertCapacityTransition(held, [events[0]]), error => error === original);
    assert.equal(storeCounters.fullReplays, 0);
    assert.throws(() => capacityOf(reader.state()), integrityAt(1));
    assert.equal(storeCounters.fullReplays, 1);
    writeFileSync(path, canonical);
    const repaired = reader.state();
    assert.notEqual(repaired, held);
    assert.equal(capacityOf(repaired).fileBytes, Buffer.byteLength(canonical));
    assert.throws(() => capacityOf(held), error => error === original);
  });
}

test("MR-7: a detached state's first lazy failure leaves the replacement state and snapshot usable", t => {
  const { path, canonical } = history(t);
  const reader = unreadMismatch(path, canonical);
  t.after(() => reader.close());
  const held = reader.state();
  writeFileSync(path, canonical);
  const replacement = reader.state();
  assert.notEqual(replacement, held);
  assert.throws(() => held.events[1], integrityAt(1));
  assert.throws(() => capacityOf(held), integrityAt(1));
  assert.ok(snapshotFiles(path).every(file => existsSync(file)));
  assert.equal(reader.state(), replacement);
  assert.equal(capacityOf(replacement).fileBytes, Buffer.byteLength(canonical));
});

test("MR-7: a verification failure in the adopted tail preserves the signed prefix", t => {
  const { path, canonical } = history(t);
  const reader = openHistoryStore(path, resumeOptions);
  t.after(() => reader.close());
  assert.deepEqual(resumeRootOf(reader), { source: "PIN", position: S });
  const held = reader.state(), lines = canonical.split("\n");
  lines[S + 1] = lines[S + 1].replace(JSON.stringify(events[S + 1].id), '"x"');
  writeFileSync(path, lines.join("\n"));
  assert.throws(() => reader.verify(), integrityAt(S + 1));
  assert.throws(() => capacityOf(held), integrityAt(S + 1));
  assert.throws(() => capacityOf(reader.state()), integrityAt(S + 1));
  assert.ok(snapshotFiles(path).every(file => existsSync(file)));
  writeFileSync(path, canonical);
  assert.equal(capacityOf(reader.state()).fileBytes, Buffer.byteLength(canonical));
  assert.deepEqual(resumeRootOf(reader), { source: "PIN", position: S });
});

test("MR-7: oversize physical prefix and tail lines are refused before whole-line decoding", t => {
  const limit = 8_388_608;
  for (const q of [0, 1, S + 1]) {
    const { path, canonical } = history(t);
    const sidecars = snapshotFiles(path);
    const before = sidecars.map(file => readFileSync(file));
    const lines = canonical.slice(0, -1).split("\n");
    lines[q] += " ".repeat(limit + 1 - Buffer.byteLength(lines[q]));
    writeFileSync(path, lines.join("\n") + "\n");
    const decode = TextDecoder.prototype.decode;
    let oversizedDecodes = 0;
    TextDecoder.prototype.decode = function(bytes, ...args) {
      if (bytes?.byteLength > limit) oversizedDecodes++;
      return decode.call(this, bytes, ...args);
    };
    try {
      const reader = openHistoryStore(path, resumeOptions);
      t.after(() => reader.close());
      assert.throws(() => reader.state(),
        { code: "INVALID_HISTORY", message: "LINE_TOO_LONG", detail: { position: q, reason: "LINE_TOO_LONG" } });
    } finally { TextDecoder.prototype.decode = decode; }
    assert.equal(oversizedDecodes, 0, `position ${q}`);
    if (q <= S) {
      assert.ok(sidecars.every(file => !existsSync(file)));
    } else {
      assert.deepEqual(sidecars.map(file => readFileSync(file)), before);
      writeFileSync(path, canonical);
      resetStoreCountersForTests();
      const repaired = openHistoryStore(path, resumeOptions);
      try {
        assert.deepEqual(resumeRootOf(repaired), { source: "PIN", position: S });
        assert.equal(capacityOf(repaired.state()).fileBytes, Buffer.byteLength(canonical));
        assert.equal(storeCounters.fullReplays, 0);
      } finally { repaired.close(); }
    }
  }
});

function firstFailure(read, expected) {
  let original;
  assert.throws(() => {
    try { read(); } catch (error) { original = error; throw error; }
  }, expected);
  return original;
}

// MR-190 (f22, the Coordinator's ruling 2026-11-29T18:20:32Z): the refusal's detail gains its closed reason (keys added only).
const tornRecord = { code: "INVALID_HISTORY", message: "history file has an incomplete record", detail: { reason: "INCOMPLETE_RECORD" } };

for (const position of [0, 1, S, S + 1, S + 2]) {
  test(`MR-7: a torn record at position ${position} revokes only the affected generation and preserves its diagnostic`, t => {
    const { path, canonical } = history(t);
    const reader = openHistoryStore(path, resumeOptions);
    t.after(() => reader.close());
    assert.deepEqual(resumeRootOf(reader), { source: "PIN", position: S });
    const held = reader.state(), head = held.head.position;
    const files = snapshotFiles(path), before = files.map(file => readFileSync(file));
    const lines = canonical.trimEnd().split("\n");
    const torn = [...lines.slice(0, position), (lines[position] ?? "{").slice(0, 12)].join("\n");
    writeFileSync(path, torn);
    const original = firstFailure(() => reader.verify(), tornRecord);
    const retained = () => capacityOf(held).fileBytes;
    if (position <= head) assert.throws(retained, error => error === original);
    else assert.equal(retained(), Buffer.byteLength(canonical));
    if (position <= S) assert.ok(files.every(file => !existsSync(file)));
    else assert.deepEqual(files.map(file => readFileSync(file)), before);
    writeFileSync(path, canonical);
    resetStoreCountersForTests();
    assert.equal(capacityOf(reader.state()).fileBytes, Buffer.byteLength(canonical));
    assert.equal(reader.loadedBy(), position <= S ? "FULL_REPLAY" : "CHECKPOINT_RESUME");
    assert.equal(storeCounters.fullReplays, position <= S ? 1 : 0);
    if (position <= head) assert.throws(retained, error => error === original);
    else assert.equal(retained(), Buffer.byteLength(canonical));
  });
}

for (const detector of ["verify", "state"]) {
  test(`MR-7: ${detector} detects a torn signed record and completion cannot bypass full replay`, t => {
    const { path, canonical } = history(t);
    const reader = openHistoryStore(path, resumeOptions);
    t.after(() => reader.close());
    const held = reader.state();
    const lines = canonical.split("\n");
    lines[1] = lines[1].replace(JSON.stringify(events[1].id), '"x"');
    const complete = Buffer.from(lines.join("\n"));
    const split = complete.indexOf(10, complete.indexOf(10) + 1) - 1;
    writeFileSync(path, complete.subarray(0, split));
    const original = firstFailure(() => reader[detector](), tornRecord);
    assert.ok(snapshotFiles(path).every(file => !existsSync(file)));
    appendFileSync(path, complete.subarray(split));
    resetStoreCountersForTests();
    assert.throws(() => capacityOf(reader.state()), integrityAt(1));
    assert.equal(storeCounters.fullReplays, 1);
    assert.throws(() => core.withProspectiveEvent(held, fixtureEvents[10]), error => error === original);
  });
}

// Enumerate the published functions taking a state, a state projection or its capacity ledger.
// Test each argument slot independently so two-state queries cannot validate just one side.
const stateAnswerExports = [
  [adapter, 0, `
    admissionControlIsCurrent capacityOf evaluateReceiptPolicy observeState relayLogDataOf relayRecordOf
  `],
  [core, 0, `
    acceptsOverrideDispositions acceptsRateCounts accountCapacity admissionControlIsCurrent admittedSince
    anchorApprovalQuorum anchorContextOf anchorRecordEffects anchorRecordVisits applyEvent approveAnchorDisclosure
    approveWitnessDisclosure assertCapacityTransition attachAdministrativeSignatureState attachDutyFinding
    attemptDutyReviewStatus attestationExpiryFailure authorizeState boundPolicyOf boundRegistrationOf
    boundWitnessesOf boundedCapacityVerdict budgetCheckAfterAllow budgetMatches buildDutyPolicyDescriptor
    capacityOf capacityVerdict carryIn chargedUsage checkLocalAnchorReceipts checkpointDue controlRuleAt
    counterpartyRebindSigningRounds createAdministrativePolicyProof createReceiptState currentAdmittedDenial
    deriveAdapterIdentityState deriveAdministrativeRequirements deriveAllRecords deriveDutyEvidenceIndex
    deriveDutyFinding deriveDutyPolicyDescriptor deriveRecord deriveResponsibility deriveSurvives
    dutyDispositionProjection dutyOperationEligible dutyPolicyActivationRequirements dutyRecordsOf dutyRequirements
    dutySessionEligible epochOpenedAt evaluateReceiptPolicy exportViewState forkReplayState
    hasAdmissionDispatchEvidence hasRecordedIntentEffect headroom historyIdentityOf historyUpgradePlan
    historyVersionSetOf inspectAdmittedIntentState inspectDutyPolicyOf inspectDutyPolicyState judgePendingRotation
    matchingBudgets nextKeyCommitmentSigningRounds observationIndexOf observationNotes observeState
    outstandingWitnessApprovals ownerKeyEpochAt ownerKeyInForce ownerKeyRotationCounts ownerKeysAt ownerPolicyAt
    ownerRotationSigningRounds prepareAdministrativeEventState prepareAnchorDisclosure prepareDutyFinding
    prepareWitnessDisclosure produceAdministrativeEventState projectionHeadAt proposeIntentAdmissionState
    proposeReceiptRecordState rateCountsOf receiptCountOf recoveryDispositionSigningRounds remainingAmount
    replayFrom requireBoundWitnessForLoss reservationDelta responsibleState rolesHeldBy rootAt
    rotationCheckpointMissing sessionAuthorizationFailure sessionExpiredAt signAnchorRecord signWitnessRequester
    singleSignerTimeFailure stateRecordsOf stateRootOf storageGenerationView successionBlockFailure
    successionsInProgress survivesState timeListings unqualifiedHeadSigner validateAdministrativeTransition
    validateDutyFinding validateDutyFreshEligibility validateIntentAdmissionTransition verifyReceiptState
    verifyRekorAnchors verifyWitnessDisclosure verifyWitnessRequester versionSetAtLeast visibleAdmissionLapses
    whyState withProspectiveEvent witnessAddSigningRounds witnessLossSigningRounds
  `],
  [core, 1, `
    assertRotationAuthorityAvailable deriveResponsibility ownerKeyStatusOf pendingAnchorAttempt prEffective
    prepareAnchorReceipt readAnchorReceipt responsibleState signStatement verifyHeadAttestationAt
    verifyHeadAttestationFacts verifySignedStatement whyState
  `],
  [core, 2, `
    controlThreshold signedWithSameAppendDisposition survivesState
  `],
  [core, 3, `
    capacityVerdict
  `],
  [core, 4, `
    boundedCapacityVerdict
  `],
  [gateway, 0, `
    projectRecordReadFacts
  `],
  [gateway, 1, `
    judgeInspectReplay
  `],
  [local, 0, `
    assertCapacityTransition capacityOf checkpointDue counterpartyRebindSigningRounds historyUpgradePlan
    nextKeyCommitmentSigningRounds observeState ownerRotationSigningRounds rateCountsOf
    recoveryDispositionSigningRounds requireBoundWitnessForLoss rotationCheckpointMissing successionBlockFailure
    successionsInProgress witnessAddSigningRounds witnessLossSigningRounds
  `],
  [local, 1, `
    ownerKeyStatusOf
  `],
];

test("MR-7: every exported state answer refuses the original failure on all derivatives of the open", async t => {
  const { path, canonical } = history(t);
  const reader = openHistoryStore(path, resumeOptions);
  t.after(() => reader.close());
  const held = reader.state(), fork = core.forkReplayState(held), nested = core.forkReplayState(fork);
  const prospective = core.withProspectiveEvent(fork, fixtureEvents[10]);
  assert.equal(prospective.ok, true);
  const observation = observeState(held), cachedEvents = held.events;
  const viewKeys = Object.keys(observation), query = observation.survives;
  const full = core.replay(events);
  assert.equal(full.status, "ACCEPTED");
  const lines = canonical.split("\n");
  lines[1] = lines[1].replace(JSON.stringify(events[1].id), '"x"');
  writeFileSync(path, lines.join("\n"));
  const original = firstFailure(() => reader.verify(), integrityAt(1));
  const same = error => error === original;
  for (const derived of [held, fork, nested, prospective.state]) {
    assert.throws(() => derived.head, same);
    for (const [module, slot, names] of stateAnswerExports) {
      for (const name of names.trim().split(/\s+/)) {
        const args = Array(slot + 1).fill(full.state);
        args[slot] = derived;
        await assert.rejects(async () => module[name](...args), same, `${name} state argument ${slot}`);
      }
    }
  }
  assert.throws(() => cachedEvents[0], same);
  assert.throws(() => query("spender"), same);
  for (const validate of Object.values(core.defaultReplayHooks)) assert.throws(() => validate(held), same);
  for (const name of viewKeys) assert.throws(() => observation[name], same, name);
  assert.equal(capacityOf(full.state).fileBytes, Buffer.byteLength(canonical));
});

test("MR-7: first open on a torn history discards only an affected snapshot prefix", t => {
  for (const position of [1, S, S + 1]) {
    const { path, canonical } = history(t), files = snapshotFiles(path);
    const before = files.map(file => readFileSync(file));
    const lines = canonical.trimEnd().split("\n");
    writeFileSync(path, [...lines.slice(0, position), lines[position].slice(0, 12)].join("\n"));
    const reader = openHistoryStore(path, resumeOptions);
    try { assert.throws(() => reader.state(), tornRecord); } finally { reader.close(); }
    if (position <= S) assert.ok(files.every(file => !existsSync(file)));
    else assert.deepEqual(files.map(file => readFileSync(file)), before);
  }
});

test("MR-7: a lazy failure after close revokes detached states and leaves the replacement snapshot intact", t => {
  const { path, canonical } = history(t);
  const reader = unreadMismatch(path, canonical);
  const held = reader.state();
  reader.close();
  writeFileSync(path, canonical);
  const replacement = openHistoryStore(path, resumeOptions);
  t.after(() => replacement.close());
  const original = firstFailure(() => held.events[1], integrityAt(1));
  assert.throws(() => capacityOf(held), error => error === original);
  assert.equal(capacityOf(replacement.state()).fileBytes, Buffer.byteLength(canonical));
  assert.ok(snapshotFiles(path).every(file => existsSync(file)));
});

test("MR-7: a pin rollback through complete records revokes the matching generation", t => {
  for (const position of [1, S + 1]) {
    const { path, canonical } = history(t);
    const reader = openHistoryStore(path, resumeOptions);
    t.after(() => reader.close());
    const held = reader.state(), files = snapshotFiles(path), before = files.map(file => readFileSync(file));
    writeFileSync(path, canonical.split("\n").slice(0, position).join("\n") + "\n");
    const original = firstFailure(() => reader.state(), { code: "ROLLBACK_DETECTED" });
    assert.equal(original.detail.reason, "BEHIND_PIN");
    assert.throws(() => capacityOf(held), error => error === original);
    if (position <= S) assert.ok(files.every(file => !existsSync(file)));
    else assert.deepEqual(files.map(file => readFileSync(file)), before);
  }
});
