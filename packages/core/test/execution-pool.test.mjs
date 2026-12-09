// createLocalExecutionPool, API review (RULING-H2-ACCEPTANCE-01 §4): the lifecycle and concurrency contract the reference
// documents. Open, reuse, idempotent close, use after close (pool and the handles it opened), refused options, two pools on
// one history, a pool's process killed without closing (restart), and allowUnpinned (reads past a missing pin, writes refuse).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { mkdtempSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { h2Trace, setH2AwaitHook, storeCounters, resetStoreCountersForTests } from "#test-seams";
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

const core = await import("../src/index.ts");
const { createLocalExecutionPool } = await import("../src/adapter.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { admittedSubmissionIdentity } = await import("../src/coordinators.ts");
const { openGatewaySharedCore } = await import("../src/store.ts");

async function fixture(t, extra = {}, attempt = false) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-pool-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let now = 100;
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => now, witness: false };
  const owner = await (attempt ? core.createLocalAttemptOwner(config) : core.createLocalOwner(config));
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "pool-test-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000 });
  const local = { ...config, ...extra, session: "session:1", signHash: signHashWith(pair) };
  return { directory, owner, local, pair, privateKey: pair.privateKey };
}
const operation = (n) => ({ id: `operation:${n}`, intentId: `intent:${n}`, action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: `pool ${n}` }) });
const hooks = () => ({ resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { return { status: "READY" }; } });
const caught = async (fn) => { try { await fn(); return undefined; } catch (error) { return error?.code ?? error?.name; } };
const admitted = (f) => f.owner.exportHistory().filter((e) => e.type === "TRANSACTION_INTENT_ADMITTED").length;
const gatewayAdapter = () => {
  const simulator = core.createSimulatedAdapter();
  return { adapterProfile: simulator.adapterProfile, submit: (value) => simulator.submit(value), reconcile: (value) => simulator.reconcile(value) };
};

for (const point of ["sign-declaration", "sign-admission", "before-invoke", "upstream", "settlement-sign"]) {
  test(`shared core C-0035/C-0048: same-size old-byte edit with mtime restored at ${point}`, async (t) => {
    const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), simulator = core.createSimulatedAdapter();
    t.after(() => setH2AwaitHook(undefined));
    t.after(() => shared.close().catch(() => {}));
    let sent = 0, original;
    const adapter = { adapterProfile: simulator.adapterProfile, submit(input) { sent++; return simulator.submit(input); }, reconcile(input) { return simulator.reconcile(input); } };
    setH2AwaitHook((name) => {
      if (name !== point || original !== undefined) return;
      original = readFileSync(f.local.historyFile);
      const before = statSync(f.local.historyFile), changed = Buffer.from(original);
      changed[10] ^= 1;
      writeFileSync(f.local.historyFile, changed);
      utimesSync(f.local.historyFile, before.atime, before.mtime);
    });
    let result;
    try { result = await shared.run(operation("boundary-edit"), adapter, hooks()); } catch { /* A pre-dispatch refusal is valid. */ }
    assert.ok(original, "named await was exercised");
    if (["upstream", "settlement-sign"].includes(point)) {
      assert.equal(sent, 1);
      assert.equal(result?.invocation?.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
      writeFileSync(f.local.historyFile, original);
      const fresh = core.openHistoryStore(f.local.historyFile);
      try { assert.equal(fresh.state().intentConsumptions.has("intent:boundary-edit"), false); } finally { fresh.close(); }
    } else assert.equal(sent, 0);
  });
}

for (const side of ["head", "anchors", "witness"]) {
  test(`shared core ${side === "head" ? "C-0036" : side === "anchors" ? "C-0037" : "C-0038"}: malformed ${side} before dispatch refuses`, async (t) => {
    const f = await fixture(t, {}, true), local = { ...f.local };
    // Let the shared store read its witness side file, as the gateway does.
    delete local.witness;
    const shared = await openGatewaySharedCore(local), simulator = core.createSimulatedAdapter();
    t.after(() => setH2AwaitHook(undefined));
    t.after(() => shared.close().catch(() => {}));
    let sent = 0, injected = false;
    const adapter = { adapterProfile: simulator.adapterProfile, submit(input) { sent++; return simulator.submit(input); }, reconcile(input) { return simulator.reconcile(input); } };
    setH2AwaitHook((name) => {
      if (name !== "before-invoke" || injected) return;
      injected = true;
      writeFileSync(side === "anchors" ? core.anchorsPathFor(local.historyFile) : local.historyFile + (side === "head" ? ".head" : ".witness.json"), "{malformed\n");
    });
    try { await shared.run(operation("bad-side"), adapter, hooks()); } catch { /* refused */ }
    assert.equal(injected, true);
    assert.equal(sent, 0);
  });
}

test("shared core C-0046: older-line edit inside an asynchronous admission signer prevents dispatch", async (t) => {
  const f = await fixture(t, {}, true), simulator = core.createSimulatedAdapter();
  let signs = 0, injected = false, sent = 0;
  const local = { ...f.local, async signHash(hash) {
    if (++signs === 2) {
      await new Promise((resolve) => setImmediate(resolve));
      const changed = readFileSync(f.local.historyFile);
      changed[10] ^= 1;
      writeFileSync(f.local.historyFile, changed);
      injected = true;
    }
    return f.local.signHash(hash);
  } };
  const shared = await openGatewaySharedCore(local);
  t.after(() => shared.close().catch(() => {}));
  const adapter = { adapterProfile: simulator.adapterProfile, submit(input) { sent++; return simulator.submit(input); }, reconcile(input) { return simulator.reconcile(input); } };
  try { await shared.run(operation("signer-edit"), adapter, hooks()); } catch { /* refused */ }
  assert.equal(injected, true);
  assert.equal(sent, 0);
});

test("shared core reloads a same-byte replacement and writes to the current path", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const bytes = readFileSync(f.local.historyFile), old = f.local.historyFile + ".old";
  renameSync(f.local.historyFile, old);
  writeFileSync(f.local.historyFile, bytes, { mode: 0o600 });
  resetStoreCountersForTests();
  const result = await shared.run(operation("replaced"), gatewayAdapter(), hooks());
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  assert.ok(storeCounters.poolReloads >= 1);
  assert.ok(readFileSync(f.local.historyFile).length > bytes.length);
  assert.deepEqual(readFileSync(old), bytes, "the renamed old inode was not appended");
});

test("shared core permission query binds the session and returns a detached same-head explanation", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const request = { action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1" };
  const allowed = shared.permission(request, true);
  assert.equal(allowed.decision, "ALLOW");
  assert.ok(allowed.why);
  assert.equal(Object.isFrozen(allowed), true);
  assert.equal(Object.isFrozen(allowed.evidence), true);
  await f.owner.revoke("read");
  const denied = shared.permission(request);
  assert.notEqual(denied.decision, "ALLOW");
  assert.ok(denied.why, "a denial carries its captured explanation");
  assert.ok(denied.head.position > allowed.head.position);
  assert.equal(allowed.decision, "ALLOW", "the earlier query did not change");
  assert.throws(() => shared.permission({ ...request, actor: "someone-else" }), (error) => error.code === "INVALID_INPUT");
  assert.throws(() => shared.permission({ ...request, tenure: "wrong" }), (error) => error.code === "RUNTIME_NOT_CURRENT");
});

test("H2 trace names the dispatch and settlement locks but retains extra validations", async (t) => {
  const f = await fixture(t), pool = createLocalExecutionPool(f.local);
  t.after(() => pool.close());
  const hooked = [];
  setH2AwaitHook((name) => { hooked.push(name); });
  t.after(() => setH2AwaitHook(undefined));
  h2Trace.length = 0;
  const result = await pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation("trace"));
  assert.equal(result.invocation.status, "SUBMITTED");
  const locks = h2Trace.filter((entry) => entry.kind === "LOCK").length;
  assert.ok(locks > 2);
  assert.equal(h2Trace.filter((entry) => entry.kind === "UNLOCK").length, locks);
  const validations = h2Trace.filter((entry) => entry.kind === "VALIDATE");
  assert.equal(validations.length, locks);
  assert.deepEqual(validations.filter((entry) => entry.name !== "UNCLASSIFIED").map((entry) => entry.name), ["V1", "V2"]);
  assert.ok(validations.some((entry) => entry.name === "UNCLASSIFIED"));
  for (const name of ["sign-declaration", "sign-admission", "before-invoke", "upstream", "settlement-sign"]) assert.ok(hooked.includes(name), name);
  const index = (kind, name) => h2Trace.findIndex((entry) => entry.kind === kind && (name === undefined || entry.name === name));
  assert.ok(index("VALIDATE", "V1") < index("UPSTREAM_RETURN"));
  assert.ok(index("UPSTREAM_RETURN") < index("VALIDATE", "V2"));
  assert.ok(index("VALIDATE", "V2") < index("OUTCOME_APPEND"));
});

test("H2 await hook can revoke before dispatch and no adapter call starts", async (t) => {
  const f = await fixture(t), pool = createLocalExecutionPool(f.local), simulator = core.createSimulatedAdapter();
  t.after(() => { setH2AwaitHook(undefined); pool.close(); });
  let sent = 0, revoked = false;
  const adapter = { adapterProfile: simulator.adapterProfile, submit(input) { sent++; return simulator.submit(input); }, reconcile(input) { return simulator.reconcile(input); } };
  setH2AwaitHook(async (name) => {
    if (name === "before-invoke" && !revoked) { revoked = true; await f.owner.revoke("read"); }
  });
  const result = await pool.open(f.local.signHash, adapter, "REMOTE_REPORT", hooks()).run(operation("revoke-before"));
  assert.equal(revoked, true);
  assert.equal(sent, 0);
  assert.notEqual(result.invocation?.status, "SUBMITTED");
});

test("revocation after adapter entry cannot recall the dispatched call", async (t) => {
  const f = await fixture(t), pool = createLocalExecutionPool(f.local), simulator = core.createSimulatedAdapter();
  t.after(() => pool.close());
  let sent = 0;
  const adapter = {
    adapterProfile: simulator.adapterProfile,
    async submit(input) {
      sent++;
      // Defer the other writer until the dispatch-start writer lock is released.
      await new Promise((resolve) => setImmediate(resolve));
      await f.owner.revoke("read");
      return simulator.submit(input);
    },
    reconcile(input) { return simulator.reconcile(input); },
  };
  const result = await pool.open(f.local.signHash, adapter, "REMOTE_REPORT", hooks()).run(operation("revoke-after"));
  assert.equal(sent, 1);
  assert.ok(["SUBMITTED", "OUTCOME_UNKNOWN"].includes(result.invocation.status), JSON.stringify(result));
});

test("same-size prefix tamper during upstream work yields unknown outcome", async (t) => {
  const f = await fixture(t), pool = createLocalExecutionPool(f.local), simulator = core.createSimulatedAdapter();
  t.after(() => { setH2AwaitHook(undefined); pool.close(); });
  let sent = 0, untampered;
  const adapter = { adapterProfile: simulator.adapterProfile, submit(input) { sent++; return simulator.submit(input); }, reconcile(input) { return simulator.reconcile(input); } };
  setH2AwaitHook((name) => {
    if (name !== "upstream") return;
    untampered = readFileSync(f.local.historyFile);
    const changed = Buffer.from(untampered);
    changed[10] ^= 1;
    writeFileSync(f.local.historyFile, changed);
  });
  const result = await pool.open(f.local.signHash, adapter, "REMOTE_REPORT", hooks()).run(operation("prefix-tamper"));
  assert.equal(sent, 1);
  assert.ok(untampered);
  assert.equal(result.invocation.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
  writeFileSync(f.local.historyFile, untampered);
  const fresh = core.openHistoryStore(f.local.historyFile);
  try { assert.equal(fresh.state().intentConsumptions.has("intent:prefix-tamper"), false); } finally { fresh.close(); }
});

test("internal shared core owns one opaque store and captures configuration", async (t) => {
  const f = await fixture(t, {}, true), options = { ...f.local, domain: { ...f.local.domain } };
  resetStoreCountersForTests();
  const shared = await openGatewaySharedCore(options);
  assert.equal(storeCounters.fullReplays, 1, "one full replay on composite initialization");
  assert.equal(storeCounters.resumes, 0, "initialization does not trust a cached snapshot");
  t.after(() => shared.close());
  options.historyFile = "changed";
  options.session = "changed";
  const facts = shared.facts();
  assert.equal(facts.historyId, core.historyIdOfGenesis(f.owner.exportHistory()[0]));
  assert.equal(shared.historyHashAt(0), facts.historyId);
  assert.equal(shared.historyHashAt(Number.MAX_SAFE_INTEGER), undefined);
  assert.throws(() => shared.historyHashAt(-1), (error) => error.code === "INVALID_INPUT");
  const absent = shared.operationFacts("intent:shared");
  assert.equal(Object.hasOwn(absent, "admission"), false);
  assert.equal(Object.hasOwn(shared, "store"), false);
  assert.equal(Object.hasOwn(shared, "state"), false);
  resetStoreCountersForTests(); h2Trace.length = 0;
  const result = await shared.run(operation("shared"), gatewayAdapter(), hooks());
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  assert.equal(storeCounters.poolPrefixHashes, 2, "one validation at dispatch and one at settlement");
  assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE").map((entry) => entry.name), ["V1", "V2"]);
  assert.ok(h2Trace.some((entry) => entry.kind === "CHEAP_CHECK"));
  const present = shared.operationFacts("intent:shared");
  assert.ok(present.admission);
  assert.ok(present.consumption);
  assert.equal(present.dispatchEvidence, true);
  assert.equal(Object.isFrozen(present.admission), true);
  assert.throws(() => { present.admission.intentId = "changed"; }, TypeError);
  await f.owner.createAgent({ id: "later-agent" });
  const afterOtherWriter = shared.operationFacts("intent:shared");
  assert.ok(afterOtherWriter.head.position > present.head.position);
  assert.equal(shared.historyHashAt(afterOtherWriter.head.position), afterOtherWriter.head.hash);
  assert.ok(present.head.position < afterOtherWriter.head.position, "old detached result did not change");
  await shared.close();
  await shared.close();
  assert.throws(() => shared.facts(), (error) => error.code === "READ_UNAVAILABLE");
  await assert.rejects(shared.run(operation("closed"), core.createSimulatedAdapter(), hooks()), (error) => error.code === "READ_UNAVAILABLE");
});

test("internal shared core rejects new work on close and drains an admitted run", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local);
  let release, entered;
  const enteredWait = new Promise((resolve) => { entered = resolve; });
  const pending = shared.run(operation("drain"), gatewayAdapter(), {
    ...hooks(), beforeInvoke: () => new Promise((resolve) => { release = () => resolve({ status: "READY" }); entered(); }),
  });
  await enteredWait;
  const secondOperation = operation("queued");
  const second = shared.run(secondOperation, gatewayAdapter(), hooks());
  secondOperation.id = "changed-after-queue";
  let closed = false;
  const closing = shared.close().then(() => { closed = true; });
  await assert.rejects(shared.prepareWitness(), (error) => error.code === "READ_UNAVAILABLE");
  assert.equal(closed, false);
  release();
  const result = await pending;
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  const secondResult = await second;
  assert.equal(secondResult.operationId, "operation:queued");
  assert.equal(secondResult.invocation.status, "SUBMITTED", JSON.stringify(secondResult));
  await closing;
  assert.equal(closed, true);
});

test("global adapter envelope gives no live state while retaining the minted identity", async (t) => {
  const f = await fixture(t), simulator = core.createSimulatedAdapter();
  let observed;
  const adapter = {
    adapterProfile: simulator.adapterProfile,
    submit(input) {
      observed = input;
      assert.equal(Object.hasOwn(input, "state"), false);
      assert.equal(Reflect.ownKeys(input).includes("state"), false);
      assert.ok(input.admittedHistory.length > 0);
      assert.equal(Object.isFrozen(input), true);
      assert.equal(Object.isFrozen(input.admittedHistory), true);
      assert.equal(admittedSubmissionIdentity(input).submission.intentId, "intent:opaque");
      return simulator.submit(input);
    },
    reconcile(input) { return simulator.reconcile(input); },
  };
  const pool = createLocalExecutionPool(f.local);
  t.after(() => pool.close());
  const result = await pool.open(f.local.signHash, adapter, "REMOTE_REPORT", hooks()).run(operation("opaque"));
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result.invocation));
  assert.ok(observed);
  // A copied envelope has only its portable history and must replay it.
  assert.equal(admittedSubmissionIdentity({ ...observed }).submission.intentId, "intent:opaque");
});

for (const point of ["execution/guardedSigner/signHash:1", "execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1"]) {
  for (const occurrence of [1, 2, 3]) test(`shared named signer await ${point} occurrence ${occurrence} refuses a restored-mtime rewrite`, async (t) => {
    const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), simulator = core.createSimulatedAdapter();
    t.after(() => setH2AwaitHook(undefined)); t.after(() => shared.close().catch(() => {}));
    let reached = 0, sent = 0, original;
    setH2AwaitHook((name) => {
      if (name !== point || ++reached !== occurrence) return;
      original = readFileSync(f.local.historyFile);
      const before = statSync(f.local.historyFile), edited = Buffer.from(original); edited[10] ^= 1;
      writeFileSync(f.local.historyFile, edited); utimesSync(f.local.historyFile, before.atime, before.mtime);
    });
    const adapter = { adapterProfile: simulator.adapterProfile, submit(value) { sent++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); } };
    let result;
    try { result = await shared.run(operation(`new-await-${occurrence}`), adapter, hooks()); } catch { /* A pre-dispatch refusal is valid. */ }
    assert.ok(original, "the requested signer await occurrence was exercised");
    if (occurrence < 3) assert.equal(sent, 0);
    else {
      assert.equal(sent, 1); assert.equal(result?.invocation?.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
      writeFileSync(f.local.historyFile, original);
      const fresh = core.openHistoryStore(f.local.historyFile);
      try { assert.equal(fresh.state().intentConsumptions.has(`intent:new-await-${occurrence}`), false); } finally { fresh.close(); }
    }
  });
}

test("shared Core named-await trace preserves the locked V1 adapter entry and V2 append intervals", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), simulator = core.createSimulatedAdapter();
  t.after(() => shared.close()); h2Trace.length = 0;
  const result = await shared.run(operation("trace-await-order"), { adapterProfile: simulator.adapterProfile, submit(value) {
    h2Trace.push({ kind: "TEST_ADAPTER_ENTRY" }); return simulator.submit(value);
  }, reconcile(value) { return simulator.reconcile(value); } }, hooks());
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  const labels = h2Trace.filter((entry) => entry.kind === "AWAIT").map((entry) => entry.name);
  for (const label of ["sign-declaration", "sign-admission", "before-invoke", "upstream", "settlement-sign",
    "execution/localExecutionWithHooks/run/declarationEvent:1", "execution/localExecutionWithHooks/run/appendEvent:1",
    "execution/localExecutionWithHooks/run/waitBeforeInvoke:2", "execution/localExecutionWithHooks/run/coordinator.invoke:2",
    "execution/guardedSigner/signHash:1", "execution/gatewaySharedCoreForStore/run/checkedSign/signHash:1"]) assert.ok(labels.includes(label), label);
  assert.equal(labels.filter((name) => name === "execution/guardedSigner/signHash:1").length, 3);
  const validations = h2Trace.map((entry, index) => ({ ...entry, index })).filter((entry) => entry.kind === "VALIDATE");
  assert.deepEqual(validations.map((entry) => entry.name), ["V1", "V2"]);
  const start = h2Trace.findIndex((entry) => entry.kind === "TEST_ADAPTER_ENTRY"), outcome = h2Trace.findIndex((entry) => entry.kind === "OUTCOME_APPEND");
  for (const [first, last] of [[validations[0].index, start], [validations[1].index, outcome]]) {
    assert.ok(last > first);
    assert.ok(h2Trace.slice(first, last).every((entry) => !["AWAIT", "UNLOCK"].includes(entry.kind)));
  }
  // This is a Core simulator entry, not evidence of a gateway durable fence.
  assert.equal(h2Trace.some((entry) => entry.kind === "DISPATCH_START"), false);
});

test("shared storage view captures one binding and supplies the fresh generation under V1", async (t) => {
  const f = await fixture(t, {}, true), storageId = "0x" + "35".repeat(32), first = "0x" + "36".repeat(32), second = "0x" + "37".repeat(32);
  await f.owner.advanceStorageGeneration({ slot: "attempts", storageId, generationId: first, reason: "initial-recovery" });
  const binding = { id: storageId, slot: "attempts" }, shared = await openGatewaySharedCore({ ...f.local, storageBinding: binding });
  t.after(() => shared.close());
  const retained = shared.operationFacts("intent:storage-view").storageGeneration;
  assert.equal(retained.record.generationId, first); assert.equal(retained.atVersionSet24, true);
  assert.equal(Object.isFrozen(retained.record), true); assert.equal(Object.isFrozen(retained.retiredInSlot), true);
  binding.id = "0x" + "99".repeat(32); binding.slot = "changed";
  const simulator = core.createSimulatedAdapter(); let seen;
  h2Trace.length = 0;
  const result = await shared.run(operation("storage-view"), { adapterProfile: simulator.adapterProfile, submit(input, facts) {
    seen = facts.storageGeneration; assert.equal(seen.record.generationId, second); assert.equal(seen.record.storageId, storageId);
    assert.equal(Object.hasOwn(facts, "storagePublication"), false, "the V1 projection does not scan all admissions");
    return simulator.submit(input);
  }, reconcile(input) { return simulator.reconcile(input); } }, { ...hooks(), async beforeInvoke() {
    await f.owner.advanceStorageGeneration({ slot: "attempts", storageId, generationId: second, reason: "recovery-during-wait" });
    return { status: "READY" };
  } });
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  assert.equal(seen.slot, "attempts"); assert.equal(retained.record.generationId, first);
  assert.equal(shared.operationFacts("intent:storage-view").storageGeneration.record.generationId, second);
  assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE" && ["V1", "V2"].includes(entry.name)).map((entry) => entry.name), ["V1", "V2"]);
});

test("shared storage binding refuses hostile selectors and never returns a live map", async (t) => {
  const f = await fixture(t, {}, true); let getter = 0;
  for (const binding of [null, [], {}, { slot: "attempts", id: "not-a-hash" }, { slot: "attempts", extra: true }, { get slot() { getter++; return "attempts"; } }])
    await assert.rejects(openGatewaySharedCore({ ...f.local, storageBinding: binding }), (error) => error.code === "INVALID_INPUT");
  assert.equal(getter, 0);
  const shared = await openGatewaySharedCore({ ...f.local, storageBinding: { slot: "attempts", id: undefined } }); t.after(() => shared.close());
  const view = shared.operationFacts("intent:no-generation").storageGeneration;
  assert.equal(view.slotStorageId, null); assert.equal(view.record, null); assert.deepEqual(view.retiredInSlot, []);
  assert.equal(Object.values(view).some((value) => value instanceof Map), false);
});

test("pool: opens once, runs operations through several handles; close is idempotent", async (t) => {
  const f = await fixture(t);
  const pool = createLocalExecutionPool(f.local);
  for (const n of [1, 2, 3]) {
    const result = await pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation(n));
    assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result.invocation));
  }
  assert.equal(admitted(f), 3);
  pool.close();
  assert.doesNotThrow(() => pool.close(), "a second close is a no-op");
});

test("pool: after close, open and prepareWitness refuse (READ_UNAVAILABLE), and a handle it opened before cannot write", async (t) => {
  const f = await fixture(t);
  const pool = createLocalExecutionPool(f.local);
  const early = pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks());
  pool.close();
  const before = readFileSync(f.local.historyFile);
  assert.equal(await caught(() => pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks())), "READ_UNAVAILABLE");
  assert.equal(await caught(() => pool.prepareWitness()), "READ_UNAVAILABLE");
  assert.notEqual(await caught(() => early.run(operation(9))), undefined, "a handle of a closed pool refuses");
  assert.deepEqual(readFileSync(f.local.historyFile), before, "nothing written after close");
});

test("pool: acceptRollback and inspect are refused at creation (INVALID_INPUT); nothing is opened", async (t) => {
  const f = await fixture(t);
  for (const extra of [{ acceptRollback: true }, { inspect: true }]) {
    assert.equal(await caught(() => createLocalExecutionPool({ ...f.local, ...extra })), "INVALID_INPUT", JSON.stringify(extra));
  }
});

test("pool: two pools on one history interleave (each write takes the writer lock; each sees the other's appends)", async (t) => {
  const f = await fixture(t);
  const a = createLocalExecutionPool(f.local), b = createLocalExecutionPool(f.local);
  t.after(() => { a.close(); b.close(); });
  for (const [pool, n] of [[a, 1], [b, 2], [a, 3], [b, 4]]) {
    const result = await pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation(n));
    assert.equal(result.invocation.status, "SUBMITTED", `${n}: ${JSON.stringify(result.invocation)}`);
  }
  assert.equal(admitted(f), 4);
  assert.equal(core.verifyHistory(f.local.historyFile).ok, true);
});

test("pool: a process killed with its pool open (no close): a new pool opens and runs, and the history verifies", async (t) => {
  const f = await fixture(t);
  const here = dirname(fileURLToPath(import.meta.url));
  const script = join(f.directory, "child.mjs");
  writeFileSync(script, `
    const core = await import(${JSON.stringify(pathToFileURL(resolve(here, "../src/index.ts")).href)});
    const { createLocalExecutionPool } = await import(${JSON.stringify(pathToFileURL(resolve(here, "../src/adapter.ts")).href)});
    const { keyPairFromPrivateKey, signHashWith } = await import(${JSON.stringify(pathToFileURL(resolve(here, "../src/crypto/suites.ts")).href)});
    const local = { historyFile: ${JSON.stringify(f.local.historyFile)}, domain: ${JSON.stringify(f.local.domain)}, owner: "operations", controller: "operator", now: () => 100, witness: false, session: "session:1",
      signHash: signHashWith(keyPairFromPrivateKey("ed25519", "pool-test-session", ${JSON.stringify(f.privateKey)})) };
    const pool = createLocalExecutionPool(local);
    const hooks = { resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { return { status: "READY" }; } };
    const r = await pool.open(local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks).run({ id: "operation:child", intentId: "intent:child", action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: "child" }) });
    console.log(r.invocation.status);
    process.kill(process.pid, "SIGKILL");
  `);
  const child = spawnSyncBounded(process.execPath, ["--experimental-strip-types", "--no-warnings", script], { encoding: "utf8", timeout: 120_000 });
  killedBySignal(child, child.stderr);
  assert.match(child.stdout, /SUBMITTED/);
  const pool = createLocalExecutionPool(f.local);
  t.after(() => pool.close());
  const result = await pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation(5));
  assert.equal(result.invocation.status, "SUBMITTED");
  assert.equal(core.verifyHistory(f.local.historyFile).ok, true);
});

test("pool: allowUnpinned reads past a missing pin as a fresh handle does, and every write still refuses it", async (t) => {
  const f = await fixture(t, { allowUnpinned: true });
  const pool = createLocalExecutionPool(f.local);
  t.after(() => pool.close());
  const pin = readFileSync(`${f.local.historyFile}.head`);
  unlinkSync(`${f.local.historyFile}.head`);
  const before = readFileSync(f.local.historyFile);
  const refused = await caught(() => pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation(6)));
  assert.notEqual(refused, undefined, "the write refuses a missing pin");
  assert.deepEqual(readFileSync(f.local.historyFile), before, "nothing written");
  writeFileSync(`${f.local.historyFile}.head`, pin, { mode: 0o600 });
  const result = await pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation(7));
  assert.equal(result.invocation.status, "SUBMITTED", "repaired: the same pool writes again");
});

test("pool: two handles of one pool at the same time: one completes, the other is refused HISTORY_CONFLICT (retryable) with nothing half-written; run them one at a time", async (t) => {
  const f = await fixture(t);
  const pool = createLocalExecutionPool(f.local);
  t.after(() => pool.close());
  const runs = await Promise.allSettled([10, 11].map((n) => pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation(n))));
  const outcomes = runs.map((r) => r.status === "fulfilled" ? r.value.invocation.status : `rejected ${r.reason?.code ?? r.reason}`).sort();
  assert.deepEqual(outcomes, ["SUBMITTED", "rejected HISTORY_CONFLICT"]);
  assert.equal(admitted(f), 1, "only the completed operation is in the history");
  // The refused one, run again on its own, completes: the conflict is the retryable kind.
  const retried = await pool.open(f.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks()).run(operation(runs[0].status === "rejected" ? 10 : 11));
  assert.equal(retried.invocation.status, "SUBMITTED");
  assert.equal(admitted(f), 2);
  assert.equal(core.verifyHistory(f.local.historyFile).ok, true);
});

for (const query of ["permission", "operationFacts", "historyHashAt"]) {
  test(`shared core trusted ${query} refuses an unchanged-size middle edit`, async (t) => {
    const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local);
    t.after(() => shared.close().catch(() => {}));
    const before = statSync(f.local.historyFile), changed = readFileSync(f.local.historyFile);
    changed[10] ^= 1;
    writeFileSync(f.local.historyFile, changed); utimesSync(f.local.historyFile, before.atime, before.mtime);
    assert.throws(() => query === "permission" ? shared.permission({ action: "read", resource: "incident:42" })
      : query === "operationFacts" ? shared.operationFacts("intent:none") : shared.historyHashAt(0), (error) => error.code === "INVALID_HISTORY");
  });
}

test("shared core pins an omitted historyId and refuses a different valid same-domain history", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close().catch(() => {}));
  const otherFile = join(f.directory, "other.jsonl"), other = await core.createLocalAttemptOwner({ ...f.local, historyFile: otherFile });
  await other.createAgent({ id: "other-agent" }); await other.flush(); other.close();
  assert.equal(core.verifyHistory(otherFile).ok, true);
  writeFileSync(f.local.historyFile, readFileSync(otherFile));
  writeFileSync(`${f.local.historyFile}.head`, readFileSync(`${otherFile}.head`));
  assert.throws(() => shared.operationFacts("intent:none"), (error) => error.code === "HISTORY_IDENTITY_MISMATCH");
});

for (const outcome of ["SUBMITTED", "FAILED"]) for (const tamper of [false, true]) {
  test(`shared core idempotent ${outcome} settlement validates once at V2; tamper=${tamper}`, async (t) => {
    const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), other = createLocalExecutionPool(f.local);
    t.after(() => { other.close(); return shared.close().catch(() => {}); });
    const op = operation(`idempotent-v2-${outcome}`), simulator = core.createSimulatedAdapter({ failIntentIds: outcome === "FAILED" ? [op.intentId] : [] });
    const ordinary = { adapterProfile: simulator.adapterProfile, submit: (input) => simulator.submit(input), reconcile: (input) => simulator.reconcile(input) };
    let otherResult;
    const adapter = { ...ordinary, async submit(input) {
      const disposition = await simulator.submit(input);
      // Another cooperating process records the same definitive result while
      // the first request is awaiting its upstream response.
      otherResult = await other.open(f.local.signHash, ordinary, "REMOTE_REPORT", hooks()).run(op);
      resetStoreCountersForTests(); h2Trace.length = 0;
      if (tamper) {
        const before = statSync(f.local.historyFile), changed = readFileSync(f.local.historyFile);
        changed[10] ^= 1; writeFileSync(f.local.historyFile, changed); utimesSync(f.local.historyFile, before.atime, before.mtime);
      }
      return disposition;
    } };
    const result = await shared.run(op, adapter, hooks());
    assert.ok(otherResult, "the second writer ran");
    assert.equal(otherResult.invocation?.recorded ?? otherResult.result?.recorded, true, JSON.stringify(otherResult));
    assert.equal(result.invocation.status, tamper ? "OUTCOME_UNKNOWN" : outcome, JSON.stringify(result));
    if (!tamper) {
      assert.equal(result.invocation.recorded, true);
      assert.equal(storeCounters.poolPrefixHashes, 1, "exactly one full V2 after the other writer returned");
      assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE").map((entry) => entry.name), ["V2"]);
    } else assert.notEqual(result.invocation.recorded, true);
  });
}

test("shared locked inspection captures one callback, holds the writer lock and detaches retained data", async (t) => {
  const f = await fixture(t, {}, true), side = join(f.directory, "attempt-status.json");
  writeFileSync(side, JSON.stringify({ present: false }));
  const other = core.openHistoryStore(f.local.historyFile); t.after(() => other.close());
  let retained, liveResult = { ready: true }, calls = 0;
  const options = { ...f.local, inspectOperation(projection) {
    calls++; retained = projection;
    assert.equal(Object.isFrozen(projection), true);
    assert.equal(Object.isFrozen(projection.head), true);
    assert.throws(() => { projection.head.position = 999; }, TypeError);
    assert.throws(() => other.withExclusiveWriter(() => writeFileSync(side, '{"present":true}')), (error) => error.code === "STORE_BUSY");
    assert.deepEqual(JSON.parse(readFileSync(side, "utf8")), { present: false });
    return liveResult;
  } };
  const shared = await openGatewaySharedCore(options); t.after(() => shared.close());
  options.inspectOperation = () => { throw new Error("replacement callback must not run"); };
  const answer = shared.inspectOperationLocked("intent:inspect");
  assert.equal(answer.ready, true); assert.equal(calls, 1);
  liveResult.ready = false; assert.equal(answer.ready, true);
  const oldPosition = retained.head.position;
  await f.owner.createAgent({ id: "later-inspection" });
  assert.equal(retained.head.position, oldPosition);
  assert.ok(shared.operationFacts("intent:inspect").head.position > oldPosition);
  assert.equal(retained.intentId, "intent:inspect");
  assert.equal(retained.historyId, shared.facts().historyId);
});

test("shared locked inspection refuses every nested composite call", async (t) => {
  const f = await fixture(t, {}, true); let shared;
  const options = { ...f.local, inspectOperation() {
    const nested = [() => shared.facts(), () => shared.permission({ action: "read", resource: "incident:42" }),
      () => shared.operationFacts("intent:nested"), () => shared.historyHashAt(0), () => shared.inspectOperationLocked("intent:nested"), () => shared.inspectOperationStatus("intent:nested"),
      () => shared.prepareWitness(), () => shared.run(operation("nested"), gatewayAdapter(), hooks()), () => shared.recording(), () => shared.close()];
    for (const invoke of nested) assert.throws(invoke, (error) => error.code === "READ_UNAVAILABLE");
    return { refused: nested.length };
  } };
  shared = await openGatewaySharedCore(options); t.after(() => shared.close());
  assert.deepEqual(shared.inspectOperationLocked("intent:outer"), { refused: 10 });
  assert.doesNotThrow(() => shared.operationFacts("intent:outer"), "guard releases after callback");
});

for (const kind of ["throw", "proxy", "accessor", "thenable", "promise", "rejected-promise", "large", "deep", "function"]) {
  test(`shared locked inspection refuses ${kind} output without executing output hooks`, async (t) => {
    const f = await fixture(t, {}, true); let reads = 0;
    const shared = await openGatewaySharedCore({ ...f.local, inspectOperation() {
      if (kind === "throw") throw new Error("untrusted diagnostic");
      if (kind === "proxy") return new Proxy({}, { ownKeys() { reads++; throw new Error("trap"); } });
      if (kind === "accessor") return { get value() { reads++; return true; } };
      if (kind === "thenable") return { then() { reads++; } };
      if (kind === "promise") return Promise.resolve({ ready: true });
      if (kind === "rejected-promise") return Promise.reject(new Error("invalid asynchronous inspection"));
      if (kind === "large") return { text: "x".repeat(1_048_577) };
      if (kind === "deep") { let value = {}; for (let i = 0; i < 25; i++) value = { value }; return value; }
      return { call() { reads++; } };
    } });
    t.after(() => shared.close());
    assert.throws(() => shared.inspectOperationLocked("intent:hostile"), (error) => error.code === "READ_UNAVAILABLE");
    assert.equal(reads, 0);
    assert.doesNotThrow(() => shared.operationFacts("intent:hostile"));
  });
}

// rc3-integ-01 (Astra-Sec AMEND 180747Z; shape agreed 181311Z/181328Z): the version gate runs trusted synchronous work
// under one current validation boundary, passes only a boolean, and returns nothing. Every non-undefined result is refused
// without reading it; a native Promise is retired first; the work cannot re-enter the core; the gate releases afterwards.
test("shared version gate passes one current boolean and returns undefined", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  const seen = [];
  assert.equal(shared.withCurrentVersionGate((gate) => { seen.push(gate); }), undefined);
  assert.equal(seen.length, 1); assert.equal(typeof seen[0], "boolean");
});
for (const kind of ["value", "object", "promise", "rejected-promise", "accessor-then", "function-then", "not-a-function"]) {
  test(`shared version gate refuses ${kind} without reading it, and stays usable`, async (t) => {
    const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
    let reads = 0, ran = 0;
    const results = {
      value: () => 1, object: () => ({ ready: true }), promise: async () => undefined, "rejected-promise": () => Promise.reject(new Error("async gate work")),
      "accessor-then": () => ({ get then() { reads++; return undefined; } }), "function-then": () => ({ then() { reads++; } }),
    };
    const work = kind === "not-a-function" ? { call() { reads++; } } : (gate) => { ran++; return results[kind](gate); };
    assert.throws(() => shared.withCurrentVersionGate(work), (error) => error.code === "INVALID_INPUT");
    assert.equal(reads, 0, "no then accessor or method of the result was read");
    assert.equal(ran, kind === "not-a-function" ? 0 : 1);
    assert.doesNotThrow(() => shared.operationFacts("intent:after-gate"), "the gate released its boundary");
    assert.equal(shared.withCurrentVersionGate(() => {}), undefined);
  });
}
test("shared version gate refuses every re-entrant composite call", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  const nested = [() => shared.facts(), () => shared.permission({ action: "read", resource: "incident:42" }), () => shared.operationFacts("intent:nested"),
    () => shared.historyHashAt(0), () => shared.inspectOperationLocked("intent:nested"), () => shared.withCurrentVersionGate(() => {}), () => shared.recording()];
  let refused = 0;
  shared.withCurrentVersionGate(() => { for (const invoke of nested) { assert.throws(invoke, (error) => error.code === "READ_UNAVAILABLE"); refused++; } });
  assert.equal(refused, nested.length);
  assert.doesNotThrow(() => shared.operationFacts("intent:outer"), "guard releases after the gate");
});

test("shared locked inspection refuses mutated side files before invoking the callback", async (t) => {
  const f = await fixture(t, {}, true); let calls = 0;
  const shared = await openGatewaySharedCore({ ...f.local, inspectOperation() { calls++; return { ready: true }; } });
  t.after(() => shared.close().catch(() => {}));
  writeFileSync(`${f.local.historyFile}.head`, '{malformed\n');
  assert.throws(() => shared.inspectOperationLocked("intent:side-file"), (error) => error.code === "ROLLBACK_DETECTED");
  assert.equal(calls, 0);
});

test("shared locked inspection result is detached before a queued close; new queries refuse", async (t) => {
  const f = await fixture(t, {}, true); let shared, closing;
  const live = { ready: true };
  shared = await openGatewaySharedCore({ ...f.local, inspectOperation() {
    queueMicrotask(() => { live.ready = false; closing = shared.close(); });
    return live;
  } });
  const answer = shared.inspectOperationLocked("intent:close");
  await Promise.resolve(); await closing;
  assert.equal(answer.ready, true);
  assert.throws(() => shared.inspectOperationLocked("intent:closed"), (error) => error.code === "READ_UNAVAILABLE");
  assert.throws(() => shared.inspectOperationStatus("intent:closed"), (error) => error.code === "READ_UNAVAILABLE");
  assert.strictEqual(shared.close(), closing);
});

test("shared preparatory ALLOW cannot bypass V1 revocation after permission", async (t) => {
  const f = await fixture(t, {}, true), simulator = core.createSimulatedAdapter(); let sent = 0;
  const shared = await openGatewaySharedCore({ ...f.local, inspectOperation() { return { ready: true }; } });
  t.after(() => { setH2AwaitHook(undefined); return shared.close(); });
  assert.equal(shared.permission({ action: "read", resource: "incident:42" }).decision, "ALLOW");
  assert.equal(shared.inspectOperationLocked("intent:revoke-after-permission").ready, true);
  setH2AwaitHook(async (name) => { if (name === "before-invoke") await f.owner.revoke("read"); });
  const adapter = { adapterProfile: simulator.adapterProfile, submit(value) { sent++; return simulator.submit(value); }, reconcile: (value) => simulator.reconcile(value) };
  h2Trace.length = 0;
  await shared.run(operation("revoke-after-permission"), adapter, hooks());
  assert.equal(sent, 0);
  assert.ok(h2Trace.some((entry) => entry.kind === "VALIDATE" && entry.name === "V1"));
});

test("shared dispatch receives a fresh immutable V1 projection with no extra validation", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), simulator = core.createSimulatedAdapter();
  const other = core.openHistoryStore(f.local.historyFile);
  t.after(() => { other.close(); return shared.close(); });
  let retained, dispatchHead, checkedHead, sent = 0;
  const adapter = { adapterProfile: simulator.adapterProfile, submit(input, facts) {
    sent++; retained = facts; dispatchHead = facts.head;
    assert.equal(facts.intentId, input.intentId);
    assert.equal(facts.admission.admissionEventId, input.admissionEvent.id);
    assert.equal(facts.admissionPrefixHash, facts.admission.admissionHead.hash);
    assert.equal(facts.historyId, shared.facts().historyId);
    assert.ok(facts.declaration);
    assert.equal(Object.isFrozen(facts.admission), true);
    assert.throws(() => { facts.admission.intentId = "changed"; }, TypeError);
    assert.throws(() => other.withExclusiveWriter(() => {}), (error) => error.code === "STORE_BUSY");
    return simulator.submit(input);
  }, reconcile(input) { return simulator.reconcile(input); } };
  const h = { ...hooks(), async beforeInvoke() {
    await f.owner.createAgent({ id: "between-admission-and-v1" });
    return { status: "READY" };
  }, noDispatchStart(_id, facts) { checkedHead = facts.head; return true; } };
  resetStoreCountersForTests(); h2Trace.length = 0;
  const result = await shared.run(operation("projected-dispatch"), adapter, h);
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  assert.equal(sent, 1);
  assert.deepEqual(checkedHead, dispatchHead);
  assert.ok(dispatchHead.position > retained.admission.admissionHead.position, "the projection includes the pre-V1 owner append");
  assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE").map((entry) => entry.name), ["V1", "V2"]);
  assert.equal(storeCounters.poolPrefixHashes, 2);
  assert.equal(Object.hasOwn(retained, "consumption"), false, "retained V1 projection never grows after settlement");
});

test("shared run captures its synchronous host gate around the fixed signer without extra prefix validation", async (t) => {
  const f = await fixture(t, {}, true);
  let signatures = 0, gates = 0, phase = "before";
  const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) {
    assert.equal(phase, "signing"); signatures++;
    const signature = await f.local.signHash(hash); phase = "after"; return signature;
  } });
  t.after(() => shared.close());
  const h = { ...hooks(), assertCurrent() {
    gates++; phase = phase === "before" || phase === "after-checked" ? "signing" : "after-checked";
  } };
  resetStoreCountersForTests(); h2Trace.length = 0;
  const pending = shared.run(operation("fixed-signer-gate"), gatewayAdapter(), h);
  h.assertCurrent = () => { throw new Error("later mutation must not be used"); };
  const result = await pending;
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  assert.ok(signatures >= 3);
  assert.equal(gates, signatures * 2);
  assert.equal(phase, "after-checked");
  assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE").map((entry) => entry.name), ["V1", "V2"]);
  assert.equal(storeCounters.poolPrefixHashes, 2);
});

for (const phase of ["before", "after"]) {
  test(`shared signer host gate refuses ${phase} signing before dispatch`, async (t) => {
    const f = await fixture(t, {}, true); let signed = 0, sent = 0;
    const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) { signed++; return f.local.signHash(hash); } });
    t.after(() => shared.close());
    const simulator = core.createSimulatedAdapter();
    const adapter = { ...gatewayAdapter(), submit(input) { sent++; return simulator.submit(input); } };
    await assert.rejects(shared.run(operation(`gate-${phase}`), adapter, { ...hooks(), assertCurrent() {
      if (phase === "before" || signed > 0) throw new Error("host is no longer current");
    } }), (error) => error.code === "SIGNER_FAILED");
    assert.equal(signed, phase === "before" ? 0 : 1);
    assert.equal(sent, 0);
    assert.equal(admitted(f), 0);
  });
}

for (const phase of ["before", "after"]) test(`shared signer host gate ${phase} settlement signing retains unknown without trusted consumption`, async (t) => {
  const f = await fixture(t, {}, true); let sent = 0, settlementSigned = false;
  const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) {
    const signature = await f.local.signHash(hash);
    if (sent > 0) settlementSigned = true;
    return signature;
  } }); t.after(() => shared.close());
  const simulator = core.createSimulatedAdapter();
  const adapter = { ...gatewayAdapter(), submit(input) { sent++; return simulator.submit(input); } };
  const result = await shared.run(operation("settlement-host-gate"), adapter, { ...hooks(), assertCurrent() {
    if (sent > 0 && (phase === "before" || settlementSigned)) throw new Error("storage generation no longer available");
  } });
  assert.equal(sent, 1);
  assert.equal(settlementSigned, phase === "after");
  assert.equal(result.invocation.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
  const facts = shared.operationFacts("intent:settlement-host-gate");
  assert.ok(facts.admission);
  assert.equal(facts.admissionPrefixHash, facts.admission.admissionHead.hash);
  assert.equal(Object.hasOwn(facts, "consumption"), false);
});

test("shared signer host gate rejects asynchronous and malformed approvals without invoking thenables", async (t) => {
  const f = await fixture(t, {}, true); let signatures = 0, trapped = 0;
  const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) { signatures++; return f.local.signHash(hash); } });
  t.after(() => shared.close());
  const hostile = new Proxy({}, { get() { trapped++; throw new Error("unexpected read"); } });
  for (const [index, gate] of [() => true, () => hostile, async () => {}, async () => { throw new Error("async failure"); }].entries()) {
    await assert.rejects(shared.run(operation(`bad-host-gate-${index}`), gatewayAdapter(), { ...hooks(), assertCurrent: gate }), (error) => error.code === "SIGNER_FAILED");
  }
  const before = readFileSync(f.local.historyFile);
  await assert.rejects(shared.run(operation("invalid-host-gate"), gatewayAdapter(), { ...hooks(), assertCurrent: 1 }), (error) => error.code === "INVALID_INPUT");
  assert.deepEqual(readFileSync(f.local.historyFile), before);
  assert.equal(signatures, 0); assert.equal(trapped, 0);
  assert.equal(Object.hasOwn(shared.operationFacts("intent:missing-admission"), "admissionPrefixHash"), false);
});

test("shared reconciliation receives detached bounded facts and does not redispatch", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), simulator = core.createSimulatedAdapter();
  t.after(() => shared.close());
  const op = operation("projected-reconcile"); let sent = 0, retained;
  const adapter = { adapterProfile: simulator.adapterProfile, submit(input) { sent++; return simulator.submit(input); }, reconcile(input, facts) {
    retained = facts; assert.equal(facts.intentId, input.intentId); assert.ok(facts.admission); return simulator.reconcile(input);
  } };
  const first = await shared.run(op, adapter, hooks());
  assert.equal(first.invocation.status, "SUBMITTED");
  // Already consumed reconciliation returns from durable Core facts and need
  // not ask the adapter. Leave only admission by reporting unknown initially
  // on a second operation, then recover its retained simulator result.
  const second = operation("projected-reconcile-unknown");
  const unknown = { ...adapter, async submit(input) {
    sent++; const result = await simulator.submit(input);
    assert.equal(typeof result.idempotencyKey, "string");
    return { status: "OUTCOME_UNKNOWN", idempotencyKey: result.idempotencyKey, submissionFingerprint: result.submissionFingerprint };
  } };
  assert.equal((await shared.run(second, unknown, hooks())).invocation.status, "OUTCOME_UNKNOWN");
  const before = sent, result = await shared.run(second, adapter, { ...hooks(), noDispatchStart() { return false; } });
  assert.equal(result.status, "RECONCILIATION_ONLY", JSON.stringify(result));
  assert.equal(result.result.recorded, true, JSON.stringify(result));
  assert.equal(sent, before);
  assert.equal(Object.isFrozen(retained), true);
  assert.equal(Object.isFrozen(retained.admission), true);
  assert.equal(Object.hasOwn(retained, "consumption"), false);
});

test("shared anchor queries return only requested hashes and reject hostile or over-limit positions", async (t) => {
  const f = await fixture(t, {}, true);
  const shared = await openGatewaySharedCore({ ...f.local, inspectOperation(facts) { return facts; } });
  t.after(() => shared.close());
  const query = shared.operationFacts("intent:anchor", [0, Number.MAX_SAFE_INTEGER]);
  assert.deepEqual(query.anchorHashes, [{ position: 0, hash: shared.facts().historyId }, { position: Number.MAX_SAFE_INTEGER, hash: null }]);
  assert.equal(shared.facts().genesisEventHash, core.eventHash(f.owner.exportHistory()[0]));
  assert.equal(Object.isFrozen(query.anchorHashes), true); assert.equal(Object.isFrozen(query.anchorHashes[0]), true);
  assert.deepEqual(shared.inspectOperationLocked("intent:anchor", [0]).anchorHashes, query.anchorHashes.slice(0, 1));
  let trapped = 0;
  const proxy = new Proxy([], { get() { trapped++; throw new Error("get"); }, ownKeys() { trapped++; throw new Error("keys"); } });
  for (const positions of [[-1], [1.5], [0, 0], Array.from({ length: 4097 }, (_, i) => i), proxy]) {
    assert.throws(() => shared.operationFacts("intent:anchor", positions), (error) => error.code === "INVALID_INPUT");
    assert.throws(() => shared.inspectOperationLocked("intent:anchor", positions), (error) => error.code === "INVALID_INPUT");
  }
  assert.equal(trapped, 0);
  const op = operation("bounded-anchor-dispatch"), simulator = core.createSimulatedAdapter(); let projection;
  const result = await shared.run(op, { adapterProfile: simulator.adapterProfile, submit(input, facts) { projection = facts; return simulator.submit(input); }, reconcile(input) { return simulator.reconcile(input); } }, { ...hooks(), anchorPositions: () => [0] });
  assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  assert.deepEqual(projection.anchorHashes, [{ position: 0, hash: shared.facts().historyId }]);
});

test("shared retained reconciliation refuses a middle rewrite before returning recorded evidence", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), adapter = gatewayAdapter();
  t.after(() => shared.close().catch(() => {}));
  const op = operation("retained-query"), first = await shared.run(op, adapter, hooks());
  assert.equal(first.invocation.recorded, true);
  const before = statSync(f.local.historyFile), changed = readFileSync(f.local.historyFile);
  changed[10] ^= 1; writeFileSync(f.local.historyFile, changed); utimesSync(f.local.historyFile, before.atime, before.mtime);
  const result = await shared.run(op, adapter, { ...hooks(), noDispatchStart() { return false; } });
  assert.equal(result.status, "RECONCILIATION_ONLY", JSON.stringify(result));
  assert.equal(result.result.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
  assert.notEqual(result.result.recorded, true);
});

test("shared projection wrappers refuse missing callables before writing history", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close());
  const before = readFileSync(f.local.historyFile), adapter = gatewayAdapter();
  for (const [candidate, h] of [[{ ...adapter, submit: undefined }, hooks()], [{ ...adapter, reconcile: undefined }, hooks()], [adapter, { ...hooks(), noDispatchStart: false }]]) {
    await assert.rejects(shared.run(operation("invalid-wrapper"), candidate, h), (error) => error.code === "INVALID_INPUT");
    assert.deepEqual(readFileSync(f.local.historyFile), before);
  }
});

test("shared inspection captures permission and side-file facts at one head with explicit validation scope", async (t) => {
  const f = await fixture(t, {}, true); let calls = 0;
  const other = core.openHistoryStore(f.local.historyFile); t.after(() => other.close());
  const shared = await openGatewaySharedCore({ ...f.local, inspectOperation(view) {
    calls++;
    assert.equal(view.permissions.length, 2);
    assert.deepEqual(view.permissions[0].head, view.head);
    assert.deepEqual(view.permissions[1].head, view.head);
    assert.equal(view.permissions[0].at, view.permissions[1].at);
    assert.throws(() => other.withExclusiveWriter(() => {}), (error) => error.code === "STORE_BUSY");
    return view;
  } });
  t.after(() => shared.close());
  const requests = [{ action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1" }, { action: "read", resource: "incident:42", explain: true }];
  resetStoreCountersForTests();
  const prepared = shared.inspectOperationLocked("intent:query", [], requests);
  assert.equal(prepared.scope, "PREPARATORY_ONLY"); assert.equal(prepared.permissions[0].decision, "ALLOW");
  assert.ok(prepared.permissions[1].why); assert.equal(storeCounters.poolPrefixHashes, 0);
  const validated = shared.inspectOperationStatus("intent:query", [], requests);
  assert.equal(validated.scope, "VALIDATED_STATUS"); assert.equal(storeCounters.poolPrefixHashes, 1);
  assert.deepEqual(validated.permissions, prepared.permissions);
  const before = calls;
  for (const invalid of [[...requests, requests[0]], [{ ...requests[0], actor: "forged" }]]) {
    assert.throws(() => shared.inspectOperationLocked("intent:query", [], invalid), (error) => error.code === "INVALID_INPUT");
    assert.throws(() => shared.inspectOperationStatus("intent:query", [], invalid), (error) => error.code === "INVALID_INPUT");
  }
  assert.equal(calls, before);
  await f.owner.revoke("read");
  const revoked = shared.inspectOperationStatus("intent:query", [], requests);
  assert.notEqual(revoked.permissions[0].decision, "ALLOW");
  assert.ok(revoked.permissions[0].why);
  assert.equal(prepared.permissions[0].decision, "ALLOW", "the earlier immutable projection did not change");
});

test("cheap inspection remains preparatory while atomic validated status catches old-byte tampering", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore({ ...f.local, inspectOperation(view) { return view; } });
  t.after(() => shared.close().catch(() => {}));
  const before = statSync(f.local.historyFile), changed = readFileSync(f.local.historyFile);
  changed[10] ^= 1; writeFileSync(f.local.historyFile, changed); utimesSync(f.local.historyFile, before.atime, before.mtime);
  const requests = [{ action: "read", resource: "incident:42" }];
  const diagnostic = shared.inspectOperationLocked("intent:tampered-status", [], requests);
  assert.equal(diagnostic.scope, "PREPARATORY_ONLY");
  assert.equal(diagnostic.permissions[0].decision, "ALLOW", "cheap cached facts are not a trusted permission answer");
  assert.throws(() => shared.inspectOperationStatus("intent:tampered-status", [], requests), (error) => error.code === "INVALID_HISTORY");
});

const deniedRequest = (refusalId, action = "read") => ({ refusalId, request: { actorId: "bea", action, resource: "incident:42", claimedAt: 100 } });

test("shared recorder borrows one store for actor and connector and preserves ordinary V1/V2 scope", async (t) => {
  const f = await fixture(t, {}, true);
  const shared = await openGatewaySharedCore({ ...f.local, connectorSigner: { session: f.local.session, signHash: f.local.signHash } });
  t.after(() => shared.close());
  const recording = shared.recording();
  assert.equal(recording.connectorAgentId, "bea"); assert.equal(recording.format, "irontrellis-event/2");
  assert.equal(Object.isFrozen(recording.actor), true);
  for (const key of ["close", "store", "state", "append", "repin", "setSigner", "recordEffect"]) assert.equal(recording.actor[key], undefined, key);
  await f.owner.revoke("read"); resetStoreCountersForTests();
  const input = deniedRequest("refusal:borrowed"), result = await recording.actor.recordRefusal(input);
  assert.equal(typeof result.eventId, "string", JSON.stringify(result));
  assert.equal(recording.hasRefusal("refusal:borrowed"), true);
  assert.equal(Object.isFrozen(result), true);
  const repeated = await recording.actor.recordRefusal(input);
  assert.equal(repeated.eventId, result.eventId);
  const coalesced = await recording.actor.recordRefusal(deniedRequest("refusal:coalesced-other-id"));
  assert.equal(coalesced.recorded, false); assert.equal(coalesced.reason, "COALESCED");
  const connector = await recording.connector.recordRefusal({ ...deniedRequest("refusal:connector"), connector: { connectorId: "bea", refusalCode: "UPSTREAM_TEST", detailDigest: "0x" + "ab".repeat(32) } });
  assert.equal(typeof connector.eventId, "string", JSON.stringify(connector));
  await recording.actor.flushRateCounts("bea");
  assert.equal(storeCounters.fullReplays, 0, "recorders never reopen or replay a second store");
  assert.equal(storeCounters.resumes, 0);
  await f.owner.grant({ id: "read-again", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000 });
  resetStoreCountersForTests(); h2Trace.length = 0;
  assert.equal((await shared.run(operation("after-recorder"), gatewayAdapter(), hooks())).invocation.status, "SUBMITTED");
  assert.equal(storeCounters.poolPrefixHashes, 2, "the stronger auxiliary scope does not leak to a later proof of dispatch");
  assert.deepEqual(h2Trace.filter((entry) => entry.kind === "VALIDATE").map((entry) => entry.name), ["V1", "V2"]);
});

test("shared connector records effects on the same owned history", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore({ ...f.local, connectorSigner: { session: f.local.session, signHash: f.local.signHash } });
  t.after(() => shared.close());
  const op = operation("borrowed-effect");
  assert.equal((await shared.run(op, gatewayAdapter(), hooks())).invocation.status, "SUBMITTED");
  resetStoreCountersForTests();
  const effect = { effectId: "effect:borrowed", intentId: op.intentId, measurer: { kind: "CONNECTOR", id: "bea" }, metric: "count", unit: "items", amount: "1", observedAt: 100 };
  const result = await shared.recording().connector.recordEffect(effect);
  assert.equal(typeof result.eventId, "string");
  assert.equal(storeCounters.fullReplays, 0);
  const fresh = core.openHistoryStore(f.local.historyFile);
  try { assert.equal(fresh.state().effects.get(effect.effectId).amount, "1"); } finally { fresh.close(); }
  await assert.rejects(shared.recording().connector.recordCounterpartyReceipt({ intentId: op.intentId, envelope: {} }), (error) => error.code === "INVALID_INPUT");
});

test("shared recorder captures queued inputs and close drains late signing before releasing the store", async (t) => {
  const f = await fixture(t, {}, true); await f.owner.revoke("read");
  let release, started; const gate = new Promise((resolve) => { release = resolve; }), entered = new Promise((resolve) => { started = resolve; });
  const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) { started(); await gate; return f.local.signHash(hash); } });
  const recording = shared.recording(), first = recording.actor.recordRefusal(deniedRequest("refusal:late-one"));
  await entered;
  const queued = deniedRequest("refusal:late-two", "other-denied-action"), second = recording.actor.recordRefusal(queued);
  queued.request.resource = "caller-mutated";
  const closing = shared.close(); let closed = false; void closing.then(() => { closed = true; });
  await Promise.resolve(); assert.equal(closed, false);
  assert.throws(() => shared.recording(), (error) => error.code === "READ_UNAVAILABLE");
  await assert.rejects(recording.actor.recordRefusal({}), (error) => error.code === "READ_UNAVAILABLE");
  release(); await Promise.all([first, second, closing]);
  const fresh = core.openHistoryStore(f.local.historyFile);
  try { assert.equal(fresh.state().refusals.get("refusal:late-two").resource, "incident:42"); } finally { fresh.close(); }
  assert.throws(() => recording.hasRefusal("refusal:late-one"), (error) => error.code === "READ_UNAVAILABLE");
  assert.strictEqual(shared.close(), closing);
});

test("shared recorder revalidates after its signer await and refuses an older-line rewrite", async (t) => {
  const f = await fixture(t, {}, true); await f.owner.revoke("read"); let original;
  const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) {
    await new Promise((resolve) => setImmediate(resolve));
    original = readFileSync(f.local.historyFile); const before = statSync(f.local.historyFile), changed = Buffer.from(original);
    changed[10] ^= 1; writeFileSync(f.local.historyFile, changed); utimesSync(f.local.historyFile, before.atime, before.mtime);
    return f.local.signHash(hash);
  } });
  t.after(() => shared.close().catch(() => {}));
  await assert.rejects(shared.recording().actor.recordRefusal(deniedRequest("refusal:tampered-sign")), (error) => error.code === "INVALID_HISTORY");
  assert.ok(original); assert.equal(readFileSync(f.local.historyFile).length, original.length);
  writeFileSync(f.local.historyFile, original);
  const fresh = core.openHistoryStore(f.local.historyFile);
  try { assert.equal(fresh.state().refusals.has("refusal:tampered-sign"), false); } finally { fresh.close(); }
});

test("shared recorder never returns idempotent evidence from a tampered cached prefix", async (t) => {
  const f = await fixture(t, {}, true); await f.owner.revoke("read");
  const shared = await openGatewaySharedCore(f.local); t.after(() => shared.close().catch(() => {}));
  const input = deniedRequest("refusal:repeat-tamper"), recording = shared.recording();
  assert.equal(typeof (await recording.actor.recordRefusal(input)).eventId, "string");
  const before = statSync(f.local.historyFile), changed = readFileSync(f.local.historyFile);
  changed[10] ^= 1; writeFileSync(f.local.historyFile, changed); utimesSync(f.local.historyFile, before.atime, before.mtime);
  await assert.rejects(recording.actor.recordRefusal(input), (error) => error.code === "INVALID_HISTORY");
});

test("shared connector selection is captured and refuses an unknown session", async (t) => {
  const f = await fixture(t, {}, true);
  await assert.rejects(openGatewaySharedCore({ ...f.local, connectorSigner: { session: "missing", signHash: f.local.signHash } }), (error) => error.code === "RUNTIME_NOT_CURRENT");
  const connectorSigner = { session: f.local.session, signHash: f.local.signHash }, shared = await openGatewaySharedCore({ ...f.local, connectorSigner });
  t.after(() => shared.close()); connectorSigner.session = "missing"; connectorSigner.signHash = () => { throw new Error("mutated signer"); };
  assert.equal(shared.recording().connectorAgentId, "bea");
  const result = await shared.recording().connector.recordRefusal({ ...deniedRequest("refusal:captured-connector"), connector: { connectorId: "bea", refusalCode: "UPSTREAM_TEST", detailDigest: "0x" + "cd".repeat(32) } });
  assert.equal(typeof result.eventId, "string", JSON.stringify(result));
});

for (const signedAt of [1, 2]) test(`staged shared admission: tamper at signature ${signedAt} leaves no appended history`, async (t) => {
  const f = await fixture(t, {}, true), simulator = core.createSimulatedAdapter();
  let signatures = 0, changed, sent = 0;
  const shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) {
    if (++signatures === signedAt) {
      const before = statSync(f.local.historyFile), bytes = readFileSync(f.local.historyFile);
      bytes[10] ^= 1; writeFileSync(f.local.historyFile, bytes); utimesSync(f.local.historyFile, before.atime, before.mtime);
      changed = bytes;
    }
    return f.local.signHash(hash);
  } });
  t.after(() => shared.close().catch(() => {}));
  try { await shared.run(operation(`staged-sign-${signedAt}`), {
    adapterProfile: simulator.adapterProfile, submit(value) { sent++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); },
  }, { ...hooks(), stageFirstAdmission: true }); } catch { /* a pre-dispatch refusal is valid */ }
  assert.ok(changed); assert.equal(sent, 0); assert.deepEqual(readFileSync(f.local.historyFile), changed);
});

test("staged shared admission: declaration and admission stay private through host wait; V1/V2 remain the only validations", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), simulator = core.createSimulatedAdapter();
  t.after(() => shared.close());
  const before = readFileSync(f.local.historyFile); let waited = false;
  h2Trace.length = 0;
  const result = await shared.run(operation("staged-control"), { adapterProfile: simulator.adapterProfile,
    submit(value) { h2Trace.push({ kind: "TEST_ADAPTER_ENTRY" }); return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); },
  }, { ...hooks(), stageFirstAdmission: true, async beforeInvoke(context) {
    waited = true; assert.equal(context.resumed, false);
    assert.deepEqual(readFileSync(f.local.historyFile), before, "neither preparatory record is durable at the wait");
    await Promise.resolve(); return { status: "READY" };
  } });
  assert.equal(waited, true); assert.equal(result.invocation.status, "SUBMITTED", JSON.stringify(result));
  const validations = h2Trace.map((entry, index) => ({ ...entry, index })).filter((entry) => entry.kind === "VALIDATE");
  assert.deepEqual(validations.map((entry) => entry.name), ["V1", "V2"]);
  for (const [first, kind] of [[validations[0].index, "TEST_ADAPTER_ENTRY"], [validations[1].index, "OUTCOME_APPEND"]]) {
    const last = h2Trace.findIndex((entry) => entry.kind === kind);
    assert.ok(last > first); assert.ok(h2Trace.slice(first, last).every((entry) => !["AWAIT", "UNLOCK"].includes(entry.kind)));
  }
  const events = f.owner.exportHistory().slice(-3);
  assert.deepEqual(events.map((event) => event.type), ["TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED", "TRANSACTION_INTENT_CONSUMED"]);
});

test("staged shared admission: revocation in the host wait cannot publish the staged records or dispatch", async (t) => {
  const f = await fixture(t, {}, true), shared = await openGatewaySharedCore(f.local), simulator = core.createSimulatedAdapter();
  t.after(() => shared.close()); let sent = 0, revoked;
  const result = await shared.run(operation("staged-revoked"), { adapterProfile: simulator.adapterProfile,
    submit(value) { sent++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); },
  }, { ...hooks(), stageFirstAdmission: true, async beforeInvoke() {
    await f.owner.revoke("read"); revoked = readFileSync(f.local.historyFile); return { status: "READY" };
  } });
  assert.equal(sent, 0); assert.equal(result.status, "NOT_ADMITTED");
  assert.deepEqual(readFileSync(f.local.historyFile), revoked);
});

for (const afterAppend of [1, 2]) test(`staged shared admission: process crash after durable append ${afterAppend} preserves separate recovery prefix`, async (t) => {
  const f = await fixture(t, {}, true), here = dirname(fileURLToPath(import.meta.url));
  const script = join(f.directory, "staged-crash.mjs");
  writeFileSync(script, `
    import { openGatewaySharedCore } from ${JSON.stringify(pathToFileURL(resolve(here, "../src/store.ts")).href)};
    import { createSimulatedAdapter } from ${JSON.stringify(pathToFileURL(resolve(here, "../src/index.ts")).href)};
    import { signHashWith } from ${JSON.stringify(pathToFileURL(resolve(here, "../src/crypto/suites.ts")).href)};
    import { setStoreCutHookForTests } from ${JSON.stringify(pathToFileURL(resolve(here, "./support/seams-live.mjs")).href)};
    const config = JSON.parse(process.env.STAGED_CRASH_CONFIG);
    const shared = await openGatewaySharedCore({ ...config.local, now: () => 100, signHash: signHashWith(config.pair) });
    let appends = 0;
    // check-test-asserts: armed in a child process, which this test kills at the cut.
    setStoreCutHookForTests((name) => {
      if (name === "before-reply" && ++appends === config.afterAppend) {
        process.stdout.write("STAGED_CUT " + appends + "\\n"); process.kill(process.pid, "SIGKILL");
      }
    });
    const simulator = createSimulatedAdapter();
    const adapter = { adapterProfile: simulator.adapterProfile, submit: value => simulator.submit(value), reconcile: value => simulator.reconcile(value) };
    await shared.run(config.operation, adapter, { stageFirstAdmission: true, noDispatchStart: () => true,
      async beforeInvoke() { return { status: "READY" }; } });
    throw new Error("requested crash was not reached");
  `);
  const op = operation(`staged-crash-${afterAppend}`), local = { ...f.local }; delete local.signHash; delete local.now;
  const killed = spawnSyncBounded(process.execPath, [script], { encoding: "utf8", timeout: 30_000,
    env: { ...process.env, STAGED_CRASH_CONFIG: JSON.stringify({ local, pair: f.pair, afterAppend, operation: op }) } });
  killedBySignal(killed, killed.stderr); assert.match(killed.stdout, new RegExp(`STAGED_CUT ${afterAppend}`));
  const fresh = core.openHistoryStore(f.local.historyFile);
  try {
    assert.equal(fresh.state().intentDeclarations.has(op.intentId), true);
    assert.equal(fresh.state().intentAdmissions.has(op.intentId), afterAppend === 2);
    assert.equal(fresh.state().intentConsumptions.has(op.intentId), false);
  } finally { fresh.close(); }
  const shared = await openGatewaySharedCore(f.local); t.after(() => shared.close());
  const resumed = await shared.run(op, gatewayAdapter(), { ...hooks(), stageFirstAdmission: true });
  assert.equal(resumed.invocation.status, "SUBMITTED", JSON.stringify(resumed));
  assert.equal(resumed.resumed === true, afterAppend === 2);
  assert.equal(f.owner.exportHistory().filter((event) => event.type === "TRANSACTION_INTENT_DECLARED" && event.data.intentId === op.intentId).length, 1);
  assert.equal(f.owner.exportHistory().filter((event) => event.type === "TRANSACTION_INTENT_ADMITTED" && event.data.intentId === op.intentId).length, 1);
});

test("staged shared admission: tamper matrix covers every observed named await occurrence", async (t) => {
  const baseline = await fixture(t, {}, true), control = await openGatewaySharedCore(baseline.local);
  h2Trace.length = 0;
  const good = await control.run(operation("staged-await-control"), gatewayAdapter(), { ...hooks(), stageFirstAdmission: true });
  assert.equal(good.invocation.status, "SUBMITTED");
  const seen = new Map(), boundaries = h2Trace.filter((entry) => entry.kind === "AWAIT").map((entry) => {
    const occurrence = (seen.get(entry.name) ?? 0) + 1; seen.set(entry.name, occurrence);
    return { name: entry.name, occurrence };
  });
  await control.close();
  assert.ok(boundaries.length >= 10, "the baseline must exercise signing, host wait, invocation and settlement");
  console.log(JSON.stringify({ stagedNamedAwaitOccurrences: boundaries }));
  for (const boundary of boundaries) for (const mutation of ["same-size-prefix", "torn-tail", "head", "anchors", "witness"]) {
    await t.test(`${boundary.name}#${boundary.occurrence}: ${mutation}`, async (sub) => {
      const f = await fixture(sub, {}, true), simulator = core.createSimulatedAdapter();
      const local = { ...f.local }; delete local.witness;
      const shared = await openGatewaySharedCore(local);
      sub.after(() => setH2AwaitHook(undefined)); sub.after(() => shared.close().catch(() => {}));
      let visits = 0, injected = false, sent = 0, historyAfter;
      setH2AwaitHook((name) => {
        if (name !== boundary.name || ++visits !== boundary.occurrence) return;
        injected = true;
        if (mutation === "same-size-prefix") {
          const old = statSync(local.historyFile), bytes = readFileSync(local.historyFile); bytes[10] ^= 1;
          writeFileSync(local.historyFile, bytes); utimesSync(local.historyFile, old.atime, old.mtime);
        } else if (mutation === "torn-tail") {
          writeFileSync(local.historyFile, Buffer.concat([readFileSync(local.historyFile), Buffer.from('{"unfinished":')]));
        } else writeFileSync(mutation === "anchors" ? core.anchorsPathFor(local.historyFile) : local.historyFile + (mutation === "head" ? ".head" : ".witness.json"), "{malformed\n");
        historyAfter = readFileSync(local.historyFile);
      });
      let result;
      try { result = await shared.run(operation("staged-await-tamper"), { adapterProfile: simulator.adapterProfile,
        submit(value) { sent++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); },
      }, { ...hooks(), stageFirstAdmission: true }); } catch { /* pre-dispatch refusal */ }
      assert.equal(injected, true, "the exact await occurrence was reached");
      assert.deepEqual(readFileSync(local.historyFile), historyAfter, "no durable history write after injected tamper");
      if (sent > 0) assert.equal(result?.invocation?.status, "OUTCOME_UNKNOWN", JSON.stringify(result));
      else assert.notEqual(result?.invocation?.status, "SUBMITTED");
    });
  }
});

test("staged shared admission: expiry during signing records the refusal without publishing preparatory records", async (t) => {
  let now = 100, signatures = 0;
  const f = await fixture(t, { now: () => now }, true), shared = await openGatewaySharedCore({ ...f.local, async signHash(hash) {
    if (++signatures === 2) now = 9_100;
    return f.local.signHash(hash);
  } });
  t.after(() => shared.close());
  let sent = 0; const simulator = core.createSimulatedAdapter();
  const result = await shared.run(operation("staged-expired-refusal"), { adapterProfile: simulator.adapterProfile,
    submit(value) { sent++; return simulator.submit(value); }, reconcile(value) { return simulator.reconcile(value); },
  }, { ...hooks(), stageFirstAdmission: true });
  assert.equal(result.status, "NOT_AUTHORIZED", JSON.stringify(result)); assert.equal(result.refusalRecorded, true); assert.equal(sent, 0);
  const events = f.owner.exportHistory();
  assert.equal(events.some((event) => ["TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED"].includes(event.type)), false);
  assert.equal(events.at(-1).type, "REQUEST_REFUSED");
});

// r14b-8 (Coordinator 20261127T024134Z): on a free lock, public reconcile() and run() settle as on trial 02 (76e0671b): 0 and 2
// microtasks queued after the call run before the caller's reaction (r14b's free-order probe, with its counts pinned).
test('free lock: reconcile() and run() settle after 0 and 2 queued microtasks, as on trial 02', async t => {
  const { DurableAdmissionCoordinator } = await import('../src/coordinators.ts');
  const f = await fixture(t, {}, true), op = operation('free-clock'), shared = await openGatewaySharedCore(f.local);
  t.after(() => shared.close());
  const first = await shared.run(op, gatewayAdapter(), hooks()); assert.equal(first.invocation.status, 'SUBMITTED');
  const store = core.openHistoryStore(f.local.historyFile, { witness: false }); t.after(() => store.close());
  const c = new DurableAdmissionCoordinator(store, gatewayAdapter(), { authoritativeNow: () => 100 });
  const order = async p => { const seen = []; let i = 0; const pulse = () => { seen.push(++i); if (i < 20) queueMicrotask(pulse); };
    p.then(() => seen.push('answer')); queueMicrotask(pulse); const r = await p; return { ticks: seen.indexOf('answer'), status: r.status }; };
  const reconciled = await order(c.reconcile(op.intentId));
  const exec = core.openLocalExecution(f.local, gatewayAdapter(), 'REMOTE_REPORT', { ...hooks(), noDispatchStart() { throw Error('unavailable'); } });
  t.after(() => exec.close());
  const ran = await order(exec.run(op));
  await exec.close();
  assert.deepEqual(reconciled, { ticks: 0, status: 'RETRY' }); assert.deepEqual(ran, { ticks: 2, status: 'RECONCILIATION_ONLY' });
});
