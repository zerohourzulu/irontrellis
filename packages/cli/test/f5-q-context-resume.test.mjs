// The override context opens the history with the existing CHECKPOINT_RESUME mode (the Coordinator's ruling
// 20261123T011932Z; cli/src/overrides.ts overrideContextState). Its plan equals today's full open; a resume is kept only
// when the pin attests exactly the head it reached, else today's full open; and the writer's own open is the authority:
// a history that moved between the context and the writer is refused (OVERRIDE_HISTORY_MOVED) before anything is signed.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { mkdtempSync, readFileSync, realpathSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { baseHistory, bindWitness, OWNER } from "../../core/test/support/f5-fixture.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const core = await import("@ramex-labs/irontrellis");
const { storeCounters, resetStoreCountersForTests } = await import("../../core/test/support/seams-live.mjs");
const { overrideContextState, withOverrides } = await import("../dist/overrides.js");
const { write } = await import("../dist/history.js");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const run = (args) => spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", input: "", timeout: 120_000, env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } });
let clock = Date.now();
const now = () => (clock += 1);
const fullOpen = (file) => { const s = core.openHistoryStore(file, { inspect: true, witness: false }); try { return s.state(); } finally { s.close(); } };
const resumes = (file) => { const s = core.openHistoryStore(file, { inspect: true, witness: false, trust: "CHECKPOINT_RESUME" }); try { s.state(); return s.loadedBy() === "CHECKPOINT_RESUME"; } finally { s.close(); } };
const plan = (state) => ({ head: { position: state.head.position, hash: state.head.hash }, historyId: state.eventHistoryHashes[0],
  acceptsDispositions: core.acceptsOverrideDispositions(state), witnesses: state.boundWitnesses.map(({ url, verifierKey }) => ({ url, verifierKey })) });

/** A history the owner wrote last (a witness bound): its pin attests its head, and its snapshot serves a resume. */
async function resumable(t, name, options = {}) {
  const dir = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-ctx-" + name + "-")));
  const { historyFile, domain } = await baseHistory(join(dir, "h"), 0, { now, ...options });
  const witness = await startFakeWitness({ name: "f5-ctx-" + name, seed: 913 });
  t.after(() => witness.close());
  const policy = await bindWitness({ historyFile, domain, now, witness });
  return { historyFile, domain, policy, witness };
}

test("the plan is the same with and without the resume (a witness bound; a history upgraded from version set 2.1)", async t => {
  const bound = await resumable(t, "bound");
  assert.ok(resumes(bound.historyFile), "the fixture is one the existing mode resumes");
  resetStoreCountersForTests();
  const viaContext = plan(overrideContextState(bound.historyFile));
  assert.deepEqual([storeCounters.resumes, storeCounters.fullReplays], [1, 0], "the context used the resume");
  assert.deepEqual(viaContext, plan(fullOpen(bound.historyFile)));
  const dir = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-ctx-upgraded-")));
  const historyFile = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), ...OWNER, now, witness: false, versionSet: "2.1" });
  try { await owner.createAgent({ id: "bot" }); await owner.upgradeHistoryVersion({ to: "2.4", reason: "upgrade for the control" }); await owner.createAgent({ id: "bot2" }); }
  finally { owner.close(); }
  assert.ok(resumes(historyFile));
  const resumed = overrideContextState(historyFile);
  assert.deepEqual(plan(resumed), plan(fullOpen(historyFile)));
  assert.equal(core.acceptsOverrideDispositions(resumed), true, "the upgrade after the genesis is in the plan");
  const r = run(["owner", "rotate-key", "--reset-policy", "--reason", "context control", "--history", historyFile, "--json"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).rotated, true);
});

test("a history that moved between the context and the writer is refused before anything is signed (OVERRIDE_HISTORY_MOVED)", async t => {
  const h = await resumable(t, "moved");
  const planned = overrideContextState(h.historyFile);
  const log = join(h.historyFile + ".control.dispositions.jsonl");
  const ctx = { uses: [{ path: "owner rotate-key --reset-policy", readOnly: false }], explicitLog: log, args: [], keyUnavailable: "test", show: () => {},
    comment: { given: "the history moves", isTTY: false }, historyPath: realpathSync(h.historyFile),
    history: { path: realpathSync(h.historyFile), historyId: planned.eventHistoryHashes[0], head: { position: planned.head.position, hash: planned.head.hash } } };
  const owner = core.openLocalOwner({ historyFile: h.historyFile, domain: h.domain, ...OWNER, now, witness: h.policy });
  try { await owner.createAgent({ id: "moved-in" }); } finally { owner.close(); }
  const moved = readFileSync(h.historyFile);
  let reached = false;
  await assert.rejects(withOverrides(ctx, () => write({ history: h.historyFile, json: true }, async (w) => { reached = true; return w.owner.rotateOwnerKey(); })),
    e => e.code === "OVERRIDE_HISTORY_MOVED" && /The requested operation was not applied\. Run the command again\./.test(e.message));
  assert.equal(reached, false, "the command body never ran");
  assert.deepEqual(readFileSync(h.historyFile), moved, "nothing was written");
  assert.equal(existsSync(core.pendingRotationPathFor(h.historyFile)), false, "nothing was prepared or sent");
  const lines = readFileSync(log, "utf8").trim().split("\n").map(l => JSON.parse(l));
  assert.deepEqual(lines.filter(l => l.kind === "outcome").map(l => l.result), ["not-applied"]);
});

test("a stale pin, a tampered pin and a missing pin fall back to today's full open; the pin at the head keeps the resume", async t => {
  const h = await resumable(t, "pins");
  const owner = core.openLocalOwner({ historyFile: h.historyFile, domain: h.domain, ...OWNER, now, witness: h.policy });
  const older = readFileSync(h.historyFile + ".head");
  try { await owner.createAgent({ id: "after" }); await owner.checkpoint(); } finally { owner.close(); }
  const good = readFileSync(h.historyFile + ".head");
  const expected = plan(fullOpen(h.historyFile));
  const context = (label) => {
    resetStoreCountersForTests();
    const got = plan(overrideContextState(h.historyFile));
    assert.deepEqual(got, expected, label);
    return { resumes: storeCounters.resumes, fullReplays: storeCounters.fullReplays };
  };
  assert.deepEqual(context("the pin at the head"), { resumes: 1, fullReplays: 0 });
  writeFileSync(h.historyFile + ".head", older);
  assert.equal(resumes(h.historyFile), true, "the existing mode resumes from the older pin's root");
  assert.equal(context("a stale pin").fullReplays, 1, "a stale pin falls back to today's full open");
  const tampered = JSON.parse(good.toString());
  tampered.attestation.signature = tampered.attestation.signature.slice(0, -2) + (tampered.attestation.signature.endsWith("00") ? "11" : "00");
  writeFileSync(h.historyFile + ".head", JSON.stringify(tampered));
  assert.equal(resumes(h.historyFile), true, "the existing mode resumes from the checkpoint's root");
  assert.equal(context("a tampered pin").fullReplays, 1, "a tampered pin falls back to today's full open");
  writeFileSync(h.historyFile + ".head", "");
  assert.equal(context("a missing pin").fullReplays, 1);
  writeFileSync(h.historyFile + ".head", good);
});
