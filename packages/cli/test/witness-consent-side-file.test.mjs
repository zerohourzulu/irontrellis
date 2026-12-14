// T20 (consent path): `witness add --allow-insecure-http --cosign-dir` binds under a co-signed disclosure, and its side-file
// update runs after the commit (owner.ts addWitness, afterCommit). A side file that cannot be written then is a finding of the
// committed binding (event and position kept), never plain success. A side-file policy changed (in the fields this add sets, or
// this witness's entry) while the add runs refuses before anything is committed, as the co-signed path does.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { events, nthPrepared, start, twoOfTwo, waitFor } from "./support/cosign-fixture.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const LOCK_CHILD = fileURLToPath(new URL("../../core/test/support/witness-lock-child.mjs", import.meta.url));
const MODULE = new URL("../../core/src/witness-state.ts", import.meta.url).href;
const reason = "Owners reviewed this witness and its plain http address";

/** A process that holds the side file's lock (an unrelated real-field update) until `release()`. */
function holder(dir, statePath) {
  const id = "holder", go = join(dir, "holder.go");
  const spec = { id, dir, module: MODULE, statePath, lockPath: statePath + ".lock", edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold: go };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", LOCK_CHILD, JSON.stringify(spec)], { stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  return { inside: join(dir, id + ".inside"), release: async () => { writeFileSync(go, ""); await ended; } };
}

async function consentAdd(t, extra = []) {
  const w = await startFakeWitness({ name: "consent", seed: 733 });
  t.after(() => w.close());
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 2 } });
  const trusted = join(h.dir, "independent.jsonl");
  writeFileSync(trusted, readFileSync(h.history), { mode: 0o600 });
  const job = start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--allow-insecure-http", "--mode", "sync", ...extra, "--reason", reason,
    "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "30s"]);
  const first = await nthPrepared(h.cosignDir, 1, job);
  const sideFile = core.witnessStatePathFor(h.history);
  const bound = () => events(h.history).filter((e) => e.type === "WITNESSES_BOUND").some((e) => e.data.witnesses.some((b) => b.verifierKey === w.verifierKey));
  const sideNames = () => (existsSync(sideFile) ? JSON.parse(readFileSync(sideFile, "utf8")).policy?.witnesses ?? [] : []).some((c) => c.verifierKey === w.verifierKey);
  const cosign = () => start(["cosign", first, "--key", h.o2File, "--yes", "--trusted-history", trusted]).done;
  return { w, h, job, sideFile, bound, sideNames, cosign };
}

test("T20 consent path: a binding whose side-file update cannot be written after the commit is a committed finding", async (t) => {
  const c = await consentAdd(t);
  const hold = holder(c.h.dir, c.sideFile);
  try {
    await waitFor("the holder inside its update", () => existsSync(hold.inside), undefined, 15000);
    const signed = await c.cosign();
    assert.equal(signed.code, 0, signed.stdout + signed.stderr);
    const done = await c.job.done;
    assert.equal(c.bound(), true, "guard: the binding committed: " + done.stdout + done.stderr);
    assert.equal(done.code, 4, "not plain success while the side file lacks the witness (exit 4: committed with a finding): " + done.stdout);
    assert.equal(done.value.error.code, "COMMITTED_WITH_FINDING", done.stdout);
    assert.equal(done.value.error.context?.committed, true, done.stdout);
    assert.equal(typeof done.value.error.context?.eventId, "string", done.stdout);
    assert.equal(done.value.error.context?.finding?.reason, "WITNESS_LOCK_LIVE", "the finding names the held side file: " + done.stdout);
  } finally { await hold.release(); if (!c.job.finished()) c.job.child.kill(); await c.job.done; }
  assert.equal(c.sideNames(), false, "the side file was not written behind the holder");
});

test("T20 consent path: a side-file policy changed while the approved add runs refuses before the commit; nothing is bound", async (t) => {
  const c = await consentAdd(t, ["--max-unwitnessed", "500"]);
  try {
    // Once approved, the add first contacts the witness; at that moment another writer sets, in the side file (under the lock,
    // as any writer), the fields this add sets (mode, maxUnwitnessedEvents) in a policy of its own.
    const other = await startFakeWitness({ name: "consent-other", seed: 734 });
    t.after(() => other.close());
    const { updateWitnessState } = await import(MODULE);
    c.w.onRequest = async () => {
      updateWitnessState(c.sideFile, undefined, (d) => ({ ...d, policy: { witnesses: [{ url: other.url, verifierKey: other.verifierKey }], quorum: 1, mode: "async", maxUnwitnessedEvents: 1000, requireOnOpen: false, cacheMs: 1234 } }));
    };
    const signed = await c.cosign();
    const done = await c.job.done;
    assert.equal(c.bound(), false, "nothing was bound: " + done.stdout + signed.stdout);
    assert.equal(done.code, 1, done.stdout + done.stderr);
    assert.equal(done.value.error.code, "WITNESS_STATE_CONFLICT", "refused before the commit, not a finding after it: " + done.stdout);
    assert.equal(done.value.error.context?.reason, "POLICY_CHANGED", done.stdout);
    assert.equal(JSON.parse(readFileSync(c.sideFile, "utf8")).policy.cacheMs, 1234, "the other writer's policy stands");
    assert.equal(c.sideNames(), false);
  } finally { if (!c.job.finished()) c.job.child.kill(); await c.job.done; }
});
test("T20 consent path (control): a consent binding with no other writer succeeds and the side file names the witness", async (t) => {
  const c = await consentAdd(t, ["--max-unwitnessed", "500"]);
  try {
    const signed = await c.cosign();
    assert.equal(signed.code, 0, signed.stdout + signed.stderr);
    const done = await c.job.done;
    assert.equal(done.code, 0, "plain success (no finding of its own binding): " + done.stdout + done.stderr);
    assert.equal(c.bound(), true);
    assert.equal(c.sideNames(), true, "the side file names the witness");
    assert.equal(JSON.parse(readFileSync(c.sideFile, "utf8")).policy.maxUnwitnessedEvents, 500);
  } finally { if (!c.job.finished()) c.job.child.kill(); await c.job.done; }
});
