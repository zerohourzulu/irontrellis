// An execution handle on a history whose witnesses must be asked before it is read (requireOnOpen). openLocalExecution used to
// read the history without asking, so a program without the owner key worked only while an earlier answer counted (cacheMs),
// and then never again. The witness is the in-test fake over real HTTP. The host here never asks by itself.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { isRefusedBeforeOperation } = await import("../src/before-operation.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

const CACHE_MS = 3000; // longer than one run takes on a loaded machine
const runOut = () => new Promise((done) => setTimeout(done, CACHE_MS + 200));
async function setup(t, label, policy = { requireOnOpen: true, cacheMs: CACHE_MS }) {
  const witness = await startFakeWitness({ name: label, seed: 9700 + label.length }), directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-asks-"))));
  t.after(async () => { await witness.close(); rmSync(directory, { recursive: true, force: true }); });
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => 100 };
  const owner = await core.createLocalOwner({ ...config, witness: policy === undefined ? false : { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], mode: "sync", maxUnwitnessedEvents: 1000, ...policy } });
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "asks-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read", "collect-evidence-packet"], resources: ["incident:42"], expiresAt: 9_000 });
  await owner.flush();
  const local = { ...config, session: "session:1", signHash: signHashWith(pair) };
  return { witness, owner, local, directory, asked: () => witness.state.requests.filter((r) => r.startsWith("GET /v1/histories/")).length,
    lines: () => readFileSync(config.historyFile, "utf8").trimEnd().split("\n").length };
}
const operation = (n) => ({ id: `operation:${n}`, intentId: `intent:${n}`, action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: `asks ${n}` }) });
const open = (s, adapter = core.createSimulatedAdapter()) => core.openLocalExecution(s.local, adapter, "REMOTE_REPORT");
const submitted = (result) => assert.equal(result.invocation?.status, "SUBMITTED", JSON.stringify(result));
const unavailable = (error) => error.code === "WITNESS_UNAVAILABLE" && error.mayHaveCommitted === false && isRefusedBeforeOperation(error);

test("a new handle and a handle kept open both work after the answer has run out", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "runs-out"), kept = open(s);
  submitted(await kept.run(operation(1)));
  for (const n of [2, 4]) {
    await runOut();
    const before = s.asked();
    submitted(await open(s).run(operation(n)));
    submitted(await kept.run(operation(n + 1)));
    assert.equal(s.asked() - before, 2); // one for each handle: a handle keeps the answer it had
    submitted(await kept.run(operation(n + 100)));
    assert.equal(s.asked() - before, 2);
  }
});

test("a handle and a runtime handle opened before the witness was required ask from then on", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "bound-later", undefined), kept = open(s), runtime = core.openLocalRuntime(s.local), observe = (n) => runtime.recordRefusal({ refusalId: `refusal:${n}`, request: { actorId: "bea", action: "write", resource: `incident:${n}`, termsCommitment: core.commitTerms({ n }), claimedAt: 100 } });
  submitted(await kept.run(operation(1)));
  const owner = core.openLocalOwner({ ...s.local, witness: undefined });
  t.after(() => owner.close());
  await owner.addWitness({ url: s.witness.url, verifierKey: s.witness.verifierKey }, { mode: "sync", requireOnOpen: true, cacheMs: CACHE_MS });
  for (const n of [2, 3]) {
    await runOut();
    submitted(await kept.run(operation(n)));
    assert.equal((await observe(n)).recorded, undefined);
  }
});

test("many calls in a row ask once, not at every call", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "many");
  await runOut();
  const before = s.asked(), start = performance.now();
  let calls = 0;
  while (calls < 8 && performance.now() - start < CACHE_MS / 2) submitted(await open(s).run(operation(calls += 1)));
  assert.ok(calls > 1, String(calls));
  assert.equal(s.asked() - before, 1);
});

test("two calls at the same moment both work, each submitted once", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "two"), adapter = core.createSimulatedAdapter();
  await runOut();
  for (const result of await Promise.all([open(s, adapter).run(operation(1)), open(s, adapter).run(operation(2))])) submitted(result);
  assert.equal(adapter.attempts.length, 2);
  await runOut();
  const one = open(s, adapter);
  for (const result of await Promise.all([one.run(operation(3)), one.run(operation(4))])) submitted(result);
  assert.equal(adapter.attempts.length, 4);
});

test("witness gone: refused, nothing written or submitted; the same handle works when it is back", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "gone"), adapter = core.createSimulatedAdapter();
  await runOut();
  const lines = s.lines(), handle = open(s, adapter);
  s.witness.down = true;
  assert.throws(() => handle.headroom({ budgetId: "none" }), (error) => error.code === "WITNESS_UNAVAILABLE" && error.detail.reason === "NOT_CHECKED");
  await assert.rejects(handle.run(operation(1)), unavailable);
  await assert.rejects(handle.recordRefusal({ refusalId: "r", request: {} }), unavailable);
  assert.deepEqual([s.lines(), adapter.attempts.length], [lines, 0]);
  s.witness.down = false;
  submitted(await handle.run(operation(1)));
  assert.equal(handle.headroom({ budgetId: "none" }), null);
  assert.equal(adapter.attempts.length, 1);
});

test("a history older than the head the witness holds is refused, nothing written or submitted", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "older"), adapter = core.createSimulatedAdapter(), files = ["", ".head", ".witness.json"].map((end) => s.local.historyFile + end), older = files.map((path) => readFileSync(path));
  await s.owner.createRole({ id: "later" });
  s.owner.close();
  await runOut();
  files.forEach((path, i) => writeFileSync(path, older[i], { mode: 0o600 }));
  const lines = s.lines();
  await assert.rejects(async () => open(s, adapter).run(operation(1)), (error) => error.code === "ROLLBACK_DETECTED");
  assert.deepEqual([s.lines(), adapter.attempts.length], [lines, 0]);
});

test("an answer that runs out during a call: the call is admitted, sent and recorded; with the witness gone its outcome is unknown, never sent again", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "during", { requireOnOpen: true, cacheMs: 1000 }), pause = () => new Promise((done) => setTimeout(done, 1200));
  const simulated = core.createSimulatedAdapter(), adapter = Object.defineProperties({}, { ...Object.getOwnPropertyDescriptors(simulated), submit: { enumerable: true, value: async (x) => { const answer = simulated.submit(x); await pause(); return answer; } } });
  const hooks = { resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { await pause(); return { status: "READY" }; } };
  submitted(await core.openLocalExecution(s.local, adapter, "REMOTE_REPORT", hooks).run(operation(1)));
  const goes = { ...adapter, submit: async (x) => { const answer = await adapter.submit(x); s.witness.down = true; return answer; } };
  const unknown = await core.openLocalExecution(s.local, goes, "REMOTE_REPORT", hooks).run(operation(2));
  assert.equal(unknown.invocation?.status, "OUTCOME_UNKNOWN", JSON.stringify(unknown));
  s.witness.down = false;
  assert.equal((await open(s, adapter).run(operation(2))).status, "RECONCILIATION_ONLY");
  assert.equal(simulated.attempts.length, 2);
});

test("no witness, or a witness that need not be asked: no question and no waiting", { timeout: 60_000 }, async (t) => {
  for (const [label, policy] of [["none", undefined], ["not-required", { requireOnOpen: false, cacheMs: CACHE_MS }]]) {
    const s = await setup(t, label, policy);
    s.witness.down = true;
    const before = s.witness.state.requests.length;
    submitted(await open(s).run(operation(1)));
    assert.equal(s.witness.state.requests.length, before, label);
  }
});

test("the evidence tool works after the answer has run out", { timeout: 60_000 }, async (t) => {
  const s = await setup(t, "evidence"), [inputDirectory, outputDirectory] = ["source", "packets"].map((name) => { const path = join(s.directory, name); mkdirSync(path, { mode: 0o700 }); return path; });
  writeFileSync(join(inputDirectory, "incident.txt"), "Synthetic event.\n", { mode: 0o600 });
  const tool = core.openLocalEvidenceTool({ ...s.local, inputDirectory, outputDirectory, selection: core.selectEvidence(inputDirectory), resource: "incident:42", role: "reviewer", tenure: "shift:1" });
  for (const operationId of ["one", "two"]) {
    await runOut();
    const answer = await tool.collect({ operationId, resource: "incident:42" });
    assert.deepEqual([answer.result.invocation?.status, answer.packet.status], ["SUBMITTED", "PACKET_VERIFIED"], JSON.stringify(answer.result));
  }
});
