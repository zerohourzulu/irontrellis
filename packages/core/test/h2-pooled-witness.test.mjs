// RULING-H2-ACCEPTANCE-01 §4, the witness cases (the Coordinator, 9 Nov 2026): a pooled execution handle under a witness
// policy must reach the same outcome as a fresh handle at every step, including COMMITTED_WITH_FINDING and the sticky head
// refusal (WITNESS_REJECTED / HEAD_REFUSED). The pool is opened as the MCP gateway opens it: the execution options carry no
// `witness`, so the store reads the policy from <history>.witness.json and the history, exactly as a fresh open does, and
// the pooled side calls prepareWitness() before each handle, as the gateway does (gateway.ts, before every execution).
// The design these cases pin (docs/reference/witness-policy.md, maxUnwitnessedEvents): an execution handle signs with the
// runtime session key, not the owner key, so its writes send no head statements; the next owner-keyed write covers their
// events and carries the witness outcome. SESSION-WITNESS-GATE (Astra-Sec 20261109T200931Z): once a head refusal is
// recorded and the two-gate test fails, a new execution run is refused too (session-witness-gate.test.mjs has the rest). So each case mixes execution runs (RUN) with
// owner writes (OWNER) and compares the whole sequence. Each case builds two identical histories with their own fake
// witnesses (real HTTP, no seams): one runs every operation through ONE pool opened before the witnesses change their
// answers, the other through a new fresh handle per operation. Outcomes: status or error code, reason, step, finding,
// events appended.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalExecutionPool } = await import("../src/adapter.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");

async function setup(t, label, witnessCount, quorum, extraPolicy = {}) {
  const witnesses = [];
  for (let i = 0; i < witnessCount; i += 1) {
    const w = await startFakeWitness({ name: `${label}-${i}`, seed: 9100 + 10 * i + label.length });
    t.after(() => w.close());
    witnesses.push(w);
  }
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-h2w-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const now = () => 100;
  const policy = { witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })), mode: "sync", maxUnwitnessedEvents: 1000, ...(quorum === undefined ? {} : { quorum }), ...extraPolicy };
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now };
  const owner = await core.createLocalOwner({ ...config, witness: policy });
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "h2w-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000 });
  await owner.flush();
  // As the gateway: no `witness` in the execution options (the policy comes from the side file and the history).
  const local = { ...config, session: "session:1", signHash: signHashWith(pair) };
  return { witnesses, owner, local };
}
const operation = (n) => ({ id: `operation:${n}`, intentId: `intent:${n}`, action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: `h2w ${n}` }) });
const hooks = () => ({ resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { return { status: "READY" }; } });
const summary = async (history, run) => {
  const before = history().length;
  let outcome;
  try { const r = await run(); outcome = { status: r.invocation?.status ?? r.status ?? "OK", ...(r.witness === undefined ? {} : { witness: r.witness.code }) }; }
  catch (e) {
    const finding = e?.detail?.finding;
    outcome = { code: e?.code ?? e?.name, reason: e?.detail?.reason, step: e?.detail?.step, finding: finding === undefined ? undefined : (finding.cause ?? finding.code) };
  }
  return { ...outcome, appended: history().length - before };
};
/** Runs `steps` on a pooled and on a fresh setup; returns the pooled outcome list after requiring the fresh one equal. */
async function both(t, label, witnessCount, quorum, steps, extraPolicy = {}) {
  const results = {};
  for (const kind of ["pooled", "fresh"]) {
    const s = await setup(t, `${label}-${kind}`, witnessCount, quorum, extraPolicy);
    const history = () => s.owner.exportHistory();
    const pool = kind === "pooled" ? createLocalExecutionPool(s.local) : undefined;
    if (pool !== undefined) t.after(() => pool.close());
    const handle = async () => {
      if (pool === undefined) {
        // The fresh side asks the witnesses the way the gateway asks before a fresh handle (its witnessCheck on its own
        // store; the pool's prepareWitness is the same check on the pooled store).
        const store = openHistoryStore(s.local.historyFile, {});
        try { const status = store.witnessStatus(); if (status !== undefined && (status.checkRequired || status.policy.requireOnOpen)) await store.checkWitnesses(); }
        finally { store.close(); }
        return core.openLocalExecution(s.local, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks());
      }
      await pool.prepareWitness();
      return pool.open(s.local.signHash, core.createSimulatedAdapter(), "REMOTE_REPORT", hooks());
    };
    const out = [];
    let n = 0;
    for (const step of steps) {
      if (typeof step === "function") { await step(s.witnesses); continue; }
      n += 1;
      const k = n;
      out.push({ kind: step, ...(await summary(history, step === RUN ? async () => (await handle()).run(operation(k)) : () => s.owner.createAgent({ id: `agent:owner-${k}` }))) });
    }
    results[kind] = out;
  }
  t.diagnostic(`${label}: ${JSON.stringify(results.pooled)}`);
  assert.deepEqual(results.pooled, results.fresh, `${label}: pooled ${JSON.stringify(results.pooled)}, fresh ${JSON.stringify(results.fresh)}`);
  return results.pooled;
}
const RUN = "run", OWNER = "owner";
const down = (indexes) => (ws) => { for (const i of indexes) ws[i].down = true; };
/**
 * Past the requireOnOpen cache window, so the next open must ask the witnesses. The window is 5 s, not the 1 s minimum: under
 * full-suite load a healthy first run took longer than 1 s and its own cache expired mid-run (Mac run, 9 Nov: the fresh side
 * ended OUTCOME_UNKNOWN), a timing artifact of the test, not of the pool.
 */
const CACHE_MS = 5000;
const pastCache = () => new Promise((r) => setTimeout(r, CACHE_MS + 300));
const refuse = (indexes) => (ws) => { for (const i of indexes) ws[i].rejectHeads = "HEAD_REFUSED_BY_TEST"; };

test("H2 witness: one sync witness, healthy: execution runs and owner writes, pooled = fresh at every step", { timeout: 120000 }, async (t) => {
  const out = await both(t, "one-ok", 1, undefined, [RUN, OWNER, RUN, OWNER]);
  assert.deepEqual(out.map((o) => o.status), ["SUBMITTED", "OK", "SUBMITTED", "OK"]);
});

test("H2 witness: one sync witness that starts refusing heads after the pool is open: a run before any refusal is recorded still goes through; the owner write is COMMITTED_WITH_FINDING; then the sticky refusal (WITNESS_REJECTED / HEAD_REFUSED, nothing appended) stops owner writes and execution runs alike; pooled = fresh at every step", { timeout: 120000 }, async (t) => {
  const out = await both(t, "one-refuse", 1, undefined, [RUN, refuse([0]), RUN, OWNER, OWNER, RUN]);
  assert.deepEqual(out.map((o) => o.status ?? o.code), ["SUBMITTED", "SUBMITTED", "COMMITTED_WITH_FINDING", "WITNESS_REJECTED", "WITNESS_REJECTED"]);
  assert.deepEqual([out[2].kind, out[2].step, out[2].finding], [OWNER, "the witness delivery", "WITNESS_REJECTED"], JSON.stringify(out[2]));
  assert.deepEqual([out[3].reason, out[3].appended], ["HEAD_REFUSED", 0], JSON.stringify(out[3]));
  assert.deepEqual([out[4].kind, out[4].reason, out[4].appended], [RUN, "HEAD_REFUSED", 0], JSON.stringify(out[4]));
});

test("H2 witness: 2-of-3 sync quorum with one witness refusing heads after the pool is open: pooled = fresh at every step", { timeout: 120000 }, async (t) => {
  const out = await both(t, "quorum-refuse", 3, 2, [RUN, refuse([2]), RUN, OWNER, OWNER, RUN, OWNER]);
  assert.equal(out[0].status, "SUBMITTED");
  assert.ok(out.some((o) => o.kind === OWNER && (o.code === "COMMITTED_WITH_FINDING" || o.code === "WITNESS_REJECTED")), `the refusal is seen by an owner write: ${JSON.stringify(out)}`);
});

test("H2 witness: requireOnOpen with the only witness down after the pool is open: pooled (prepareWitness) = fresh (the same check on its own store, as the gateway) at every step; the run is refused, nothing written", { timeout: 120000 }, async (t) => {
  const out = await both(t, "require-down", 1, undefined, [RUN, down([0]), pastCache, RUN, OWNER, RUN], { requireOnOpen: true, cacheMs: CACHE_MS });
  assert.equal(out[0].status, "SUBMITTED");
  assert.deepEqual([out[1].code, out[1].appended], ["WITNESS_UNAVAILABLE", 0], "the run after the witness went down is refused before anything is written");
});
