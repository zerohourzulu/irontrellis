import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createSimulatedAdapter, commitTerms, openHistoryStore } from "@ramex-labs/irontrellis";
import { openGatewaySharedCore } from "@ramex-labs/irontrellis/adapter";
import { createGatewayStorageInspector } from "../dist/shared-snapshot.js";
import { appendBarrier, dispatchPaths, liveAttempt } from "../dist/dispatch-files.js";
import { createRecoveryPermit, consumeRecoveryPermit } from "../dist/recovery-permit.js";
import { checkStorageGeneration } from "../dist/storage-generation.js";
import { setup } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const intent = "mcp:" + "ab".repeat(32);
const permission = { action: "read-document", resource: "document:incident", role: "analyst", tenure: "shift:1" };
const op = { id: intent, intentId: intent, ...permission, termsCommitment: commitTerms({ synthetic: true }) };
const profile = { profileId: "synthetic-profile", chainId: "synthetic-chain", mode: "CONSENSUS_VERIFIED" };
async function fixture(t, extra = {}) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-shared-snapshot-")));
  let f, shared;
  t.after(async () => { if (shared) await shared.close().catch(() => {}); f?.owner.close(); rmSync(directory, { recursive: true, force: true }); });
  const { versionSet, ...inspectorExtra } = extra;
  f = await setup(join(directory, "case"), versionSet === undefined ? {} : { versionSet });
  const binding = { id: f.config.storageId, slot: f.config.storageSlot ?? "attempts" };
  const storage = f.config.storage, options = { historyFile: f.local.historyFile, storage,
    ...(binding.id === undefined ? {} : { storageId: binding.id }), storageSlot: binding.slot, ...inspectorExtra };
  const inspector = createGatewayStorageInspector(options), other = openHistoryStore(f.local.historyFile);
  t.after(() => other.close());
  shared = await openGatewaySharedCore({ ...f.local, storageBinding: binding, inspectOperation(facts) {
    assert.throws(() => other.withExclusiveWriter(() => {}), (error) => error.code === "STORE_BUSY");
    return inspector.inspect(facts);
  } });
  return { ...f, shared, storage, inspector, options, binding, other, paths: dispatchPaths(storage, intent) };
}
function available(snapshot) { assert.equal(snapshot.storage.status, "AVAILABLE", JSON.stringify(snapshot)); return snapshot.storage; }
async function admit(f) {
  const simulator = createSimulatedAdapter();
  const adapter = { adapterProfile: simulator.adapterProfile, submit(value) { return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); } };
  assert.equal((await f.shared.run(op, adapter, { noDispatchStart: () => true, async beforeInvoke() { return { status: "READY" }; } })).invocation.status, "SUBMITTED");
  return f.shared.operationFacts(intent).admission;
}

test("shared snapshot permission and storage are detached under the sole Core writer lock", async (t) => {
  const f = await fixture(t), before = new Map(readdirSync(f.storage).map((name) => [name, readFileSync(join(f.storage, name))]));
  const snapshot = f.shared.inspectOperationStatus(intent, [], [permission]), storage = available(snapshot);
  assert.equal(snapshot.facts.scope, "VALIDATED_STATUS");
  assert.equal(snapshot.facts.permissions[0].decision, "ALLOW");
  assert.deepEqual(snapshot.facts.permissions[0].head, snapshot.facts.head);
  for (const key of ["attempt", "report", "stop", "permit"]) assert.equal(storage[key].status, "ABSENT");
  assert.equal(storage.barrier.status, "NOT_CONFIGURED");
  assert.equal(Object.isFrozen(snapshot), true); assert.equal(Object.isFrozen(storage.generation), true);
  assert.throws(() => { storage.generation.generationId = "modified"; }, TypeError);
  assert.deepEqual(readdirSync(f.storage), [...before.keys()]);
  for (const [name, bytes] of before) assert.deepEqual(readFileSync(join(f.storage, name)), bytes);
  f.options.historyFile = "/nonexistent/changed"; f.options.storage = "/nonexistent/changed";
  writeFileSync(f.paths.attempt, '{"synthetic":"later"}\n', { mode: 0o600 });
  assert.equal(storage.attempt.status, "ABSENT", "retained data cannot grow after unlock");
  const later = available(f.shared.inspectOperationLocked(intent));
  assert.equal(later.attempt.status, "PRESENT"); assert.equal(later.attempt.contents.value.synthetic, "later");
});

for (const kind of ["malformed", "linked", "oversize"]) test(`shared snapshot keeps ${kind} attempt presence fail closed`, { skip: kind === "linked" && WIN_SKIP_SYMLINK }, async (t) => {
  const f = await fixture(t);
  if (kind === "linked") symlinkSync(f.local.historyFile, f.paths.attempt);
  else writeFileSync(f.paths.attempt, kind === "malformed" ? "{bad json\n" : " ".repeat(131073), { mode: 0o600 });
  const attempt = available(f.shared.inspectOperationStatus(intent)).attempt;
  assert.equal(attempt.status, "PRESENT"); assert.equal(attempt.contents.status, "UNAVAILABLE");
  assert.equal(attempt.contents.reason, "STORAGE_UNAVAILABLE");
});

test("shared snapshot lost generation is unavailable and cannot assert file absence", async (t) => {
  const f = await fixture(t); unlinkSync(join(f.storage, "irontrellis-storage-generation.json"));
  const snapshot = f.shared.inspectOperationStatus(intent);
  assert.deepEqual(snapshot.storage, { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE", storageReason: "GENERATION_MISMATCH" });
  assert.equal(Object.hasOwn(snapshot.storage, "attempt"), false);
});

test("shared snapshot denied permission suppresses private storage reads", async (t) => {
  const f = await fixture(t); unlinkSync(join(f.storage, "irontrellis-storage-generation.json"));
  const snapshot = f.shared.inspectOperationStatus(intent, [], [{ ...permission, action: "ungranted-action" }]);
  assert.equal(snapshot.facts.permissions[0].decision, "DENY");
  assert.deepEqual(snapshot.storage, { status: "PERMISSION_DENIED" });
});

test("shared snapshot any denied permission suppresses storage and malformed stops stay present", async (t) => {
  const f = await fixture(t), stop = f.paths.attempt.replace(".attempt.json", ".stopping.json");
  writeFileSync(stop, "{malformed\n", { mode: 0o600 });
  const result = f.shared.inspectOperationStatus(intent, [], [permission, { ...permission, action: "ungranted-action" }]);
  assert.deepEqual(result.facts.permissions.map((p) => p.decision), ["ALLOW", "DENY"]);
  assert.equal(result.storage.status, "PERMISSION_DENIED");
  const observed = available(f.shared.inspectOperationStatus(intent)).stop;
  assert.equal(observed.status, "PRESENT"); assert.equal(observed.contents.status, "UNAVAILABLE");
});

test("shared snapshot unconfigured storage returns no invented absence facts", async (t) => {
  const f = await fixture(t), reader = createGatewayStorageInspector({ historyFile: f.local.historyFile });
  const shared = await openGatewaySharedCore({ ...f.local, inspectOperation: reader.inspect });
  t.after(() => shared.close());
  assert.deepEqual(shared.inspectOperationStatus(intent).storage, { status: "NOT_CONFIGURED" });
});

test("shared snapshot below2.4 keeps inspection available without inventing a recorded generation", async (t) => {
  const f = await fixture(t, { versionSet: "2.3" });
  const snapshot = f.shared.inspectOperationStatus(intent, [], [permission]);
  assert.equal(snapshot.facts.storageGeneration.atVersionSet24, false);
  assert.equal(available(snapshot).generation, null);
});

test("shared snapshot2.4 refuses a conflicting captured storage id with the specific reason", async (t) => {
  const f = await fixture(t), reader = createGatewayStorageInspector({ historyFile: f.local.historyFile, storage: f.storage,
    storageId: "0x" + "dd".repeat(32), storageSlot: f.binding.slot });
  const shared = await openGatewaySharedCore({ ...f.local, storageBinding: f.binding, inspectOperation: reader.inspect }); t.after(() => shared.close());
  assert.deepEqual(shared.inspectOperationStatus(intent).storage, { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE", storageReason: "STORAGE_ID_MISMATCH" });
});

test("shared trusted status distinguishes an unpublished generation without a live-state callback", async (t) => {
  const f = await fixture(t);
  await f.owner.advanceStorageGeneration({ slot: f.binding.slot, storageId: f.binding.id,
    generationId: "0x" + "ee".repeat(32), reason: "unpublished-recovery-test" });
  const preparatory = f.shared.inspectOperationLocked(intent);
  assert.equal(Object.hasOwn(preparatory.facts, "storagePublication"), false);
  assert.equal(preparatory.storage.storageReason, "GENERATION_MISMATCH");
  const trusted = f.shared.inspectOperationStatus(intent);
  assert.equal(trusted.facts.storagePublication.admittedSince, false);
  assert.equal(trusted.facts.storagePublication.eventPosition, trusted.facts.storageGeneration.record.eventPosition);
  assert.deepEqual(trusted.storage, { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE", storageReason: "GENERATION_UNPUBLISHED" });
  await admit(f);
  const afterAdmission = f.shared.inspectOperationStatus(intent);
  assert.equal(afterAdmission.facts.storagePublication.admittedSince, true);
  assert.equal(afterAdmission.storage.storageReason, "GENERATION_MISMATCH", "a later admission excludes republish");
  assert.equal(trusted.facts.storagePublication.admittedSince, false, "earlier query evidence stays detached");
});

test("shared snapshot used recovery permit remains present and unusable", async (t) => {
  const f = await fixture(t), admission = await admit(f), facts = f.shared.operationFacts(intent);
  const generation = checkStorageGeneration(f.local.historyFile, f.storage, f.binding, facts.storageGeneration);
  const permit = { version: "irontrellis-mcp-recovery-permit/1", operationId: intent, historyId: facts.historyId,
    admissionEventId: admission.admissionEventId, admissionHead: admission.admissionHead, approvedHead: facts.head, generation: generation.generationId, expiresAt: f.local.now() + 50000 };
  f.other.withExclusiveWriter(() => createRecoveryPermit(f.storage, permit, f.local.now(), liveAttempt(f.storage)));
  assert.equal(available(f.shared.inspectOperationStatus(intent)).permit.contents.status, "AVAILABLE");
  writeFileSync(f.paths.attempt, "{}\n", { mode: 0o600 });
  f.other.withExclusiveWriter(() => consumeRecoveryPermit(f.storage, permit));
  const entry = available(f.shared.inspectOperationStatus(intent)).permit;
  assert.equal(entry.status, "PRESENT"); assert.equal(entry.contents.status, "UNAVAILABLE");
  assert.equal(entry.contents.reason, "DISPATCH_STARTED");
});

test("shared snapshot live profile binds once, captures its value and validates the entire chain", async (t) => {
  const f = await fixture(t, { anchored: true });
  assert.throws(() => f.shared.inspectOperationStatus(intent), (error) => error.code === "READ_UNAVAILABLE");
  const selected = { ...profile }; f.inspector.bindBarrierProfile(selected); selected.profileId = "mutated";
  assert.throws(() => f.inspector.bindBarrierProfile(profile), (error) => error.code === "INVALID_INPUT");
  assert.equal(available(f.shared.inspectOperationStatus(intent)).barrier.status, "NO_ADMISSION");
  const admission = await admit(f), facts = f.shared.operationFacts(intent);
  const evidence = { ...profile, statementDigest: "0x" + "11".repeat(32), statementHead: { hash: facts.head.hash, position: facts.head.position },
    label: "L1_FINAL", reportDigest: "0x" + "22".repeat(32) };
  f.other.withExclusiveWriter(() => appendBarrier(f.storage, { operationId: intent, admissionHead: admission.admissionHead, resumed: false }, evidence, profile, liveAttempt(f.storage)));
  const barrier = available(f.shared.inspectOperationStatus(intent)).barrier;
  assert.equal(barrier.status, "AVAILABLE"); assert.equal(barrier.value.length, 1); assert.equal(barrier.value[0].profileId, profile.profileId);
  writeFileSync(join(dirname(f.paths.barrier), "barrier-2.json"), "{}\n", { mode: 0o600 });
  assert.deepEqual(available(f.shared.inspectOperationStatus(intent)).barrier, { status: "UNAVAILABLE", reason: "ADMISSION_MISMATCH" });
});

test("shared snapshot bounds chain bytes before parsing and refuses malformed startup options", async (t) => {
  const f = await fixture(t, { anchored: true }); f.inspector.bindBarrierProfile(profile); await admit(f);
  mkdirSync(dirname(f.paths.barrier), { recursive: true, mode: 0o700 });
  writeFileSync(f.paths.barrier, " ".repeat(1_048_577), { mode: 0o600 });
  assert.deepEqual(available(f.shared.inspectOperationStatus(intent)).barrier, { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE" });
  let getter = 0;
  for (const value of [{ get historyFile() { getter++; return f.local.historyFile; } }, { historyFile: f.local.historyFile, anchored: true }, { historyFile: f.local.historyFile, extra: true }])
    assert.throws(() => createGatewayStorageInspector(value), (error) => error.code === "INVALID_INPUT");
  assert.equal(getter, 0);
  assert.throws(() => createGatewayStorageInspector({ historyFile: f.local.historyFile }).bindBarrierProfile(profile), (error) => error.code === "INVALID_INPUT");
});

for (const budget of ["bytes", "entries"]) test(`shared snapshot bounds current barrier folder ${budget} before parsing`, async (t) => {
  const f = await fixture(t, { anchored: true }); f.inspector.bindBarrierProfile(profile); await admit(f);
  const folder = dirname(f.paths.barrier); mkdirSync(folder, { recursive: true, mode: 0o700 });
  const count = budget === "bytes" ? 9 : 4097;
  const contents = budget === "bytes" ? "{bad" + " ".repeat(131000 - 4) : "{}";
  for (let i = 0; i < count; i++) writeFileSync(join(folder, `barrier-${i}.json`), contents, { mode: 0o600 });
  // Invalid records would otherwise become ADMISSION_MISMATCH. The inspection
  // budget must fire before any JSON record is read or parsed.
  assert.deepEqual(available(f.shared.inspectOperationStatus(intent)).barrier, { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE" });
});

test("shared snapshot current folder budget excludes unrelated operations", async (t) => {
  const f = await fixture(t, { anchored: true }); f.inspector.bindBarrierProfile(profile); await admit(f);
  const other = dirname(dispatchPaths(f.storage, "mcp:" + "cd".repeat(32)).barrier);
  mkdirSync(other, { recursive: true, mode: 0o700 });
  writeFileSync(join(other, "barrier-0.json"), " ".repeat(1_048_577), { mode: 0o600 });
  assert.deepEqual(available(f.shared.inspectOperationStatus(intent)).barrier, { status: "AVAILABLE", value: [] });
});

test("shared snapshot refuses a symlinked current barrier folder", { skip: WIN_SKIP_SYMLINK }, async (t) => {
  const f = await fixture(t, { anchored: true }); f.inspector.bindBarrierProfile(profile); await admit(f);
  const folder = dirname(f.paths.barrier), elsewhere = join(dirname(f.storage), "elsewhere");
  mkdirSync(dirname(folder), { mode: 0o700 }); mkdirSync(elsewhere, { mode: 0o700 });
  symlinkSync(elsewhere, folder);
  assert.deepEqual(available(f.shared.inspectOperationStatus(intent)).barrier, { status: "UNAVAILABLE", reason: "STORAGE_UNAVAILABLE" });
});

test("shared snapshot missing current folder preserves legacy root-chain refusal", async (t) => {
  const f = await fixture(t, { anchored: true }); f.inspector.bindBarrierProfile(profile); await admit(f);
  writeFileSync(join(f.storage, intent.slice(intent.indexOf(":") + 1) + ".barrier.json"), "{}\n", { mode: 0o600 });
  assert.deepEqual(available(f.shared.inspectOperationStatus(intent)).barrier, { status: "UNAVAILABLE", reason: "ADMISSION_MISMATCH" });
});
