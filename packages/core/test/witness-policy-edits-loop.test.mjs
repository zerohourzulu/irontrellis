// The last seconds-long synchronous waits of a witness round (the Builder's order after RESULT-04; Astra 20261213T030938Z): the
// owner API's policy edits (addWitness, the undo of a failed binding, removeWitness's reconcile) and the split-view alarm record
// wait for a lock another process holds without blocking the event loop. A heartbeat and a second live request run meanwhile.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { witnessStatePathFor } = await import("../src/witness-state.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));
async function history(t, witnesses = []) {
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wedits-"))));
  const historyFile = join(directory, "history.jsonl");
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now }));
  t.after(() => owner.close());
  await owner.createAgent({ id: "agent:1" });
  for (const w of witnesses) await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  return { directory, historyFile, owner, statePath: witnessStatePathFor(historyFile) };
}
async function holder(h) {
  const go = join(h.directory, "go-" + Math.random().toString(16).slice(2)), id = "holder" + Math.random().toString(16).slice(2, 8);
  const spec = { id, dir: h.directory, module: MODULE, statePath: h.statePath, lockPath: h.statePath + ".lock", edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold: go };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", CHILD, JSON.stringify(spec)], { stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  const end = Date.now() + 15000;
  while (!existsSync(join(h.directory, id + ".inside"))) { if (Date.now() > end) throw new Error("holder never got in"); await sleep(5); }
  return async () => { writeFileSync(go, ""); await ended; };
}
/** While `fn` runs: the largest event-loop gap (5 ms ticks; the final interval at completion counts too), every gap over
 * 100 ms with its time from the start, and how many of a second client's requests to the witness answered. */
async function watched(w, fn) {
  const t0 = performance.now(), startedAt = Date.now(), over = [];
  let last = t0, worst = 0, live = 0, stop = false;
  const gap = (t) => { const g = t - last; worst = Math.max(worst, g); if (g > 100) over.push({ atMs: Math.round(last - t0), gapMs: Math.round(g) }); last = t; };
  const beat = setInterval(() => gap(performance.now()), 5); beat.unref();
  const other = (async () => { while (!stop) { try { const r = await fetch(w.url + "/v1/witness"); await r.text(); if (r.ok) live += 1; } catch { /* not answered */ } await sleep(50); } })();
  let value, error;
  try { value = await fn(); } catch (e) { error = e; }
  const end = performance.now(), final = end - last;
  gap(end); // a block that ends the operation counts too
  stop = true; clearInterval(beat); await other;
  return { value, error, worst, final, over, live, startedAt, endedAt: Date.now() };
}
/** Every outcome of one run, printed before any assertion, so a failed bound still shows the second client's progress
 * (Astra 20261214T005501Z: the readings of PE and RL aligned). The assertions and their bounds are unchanged. */
const reading = (t, r) => t.diagnostic("reading " + JSON.stringify({ test: t.name.split(" ")[0], worstMs: Math.round(r.worst), finalMs: Math.round(r.final),
  over100Ms: r.over, secondClientAnswers: r.live, outcome: r.error?.code ?? (r.error === undefined ? "ok" : String(r.error).slice(0, 200)), startedAt: r.startedAt, endedAt: r.endedAt }));

test("PE1 addWitness while another process holds the side file's lock: refused without stalling the event loop", async (t) => {
  const a = await startFakeWitness({ name: "pe1", seed: 141 });
  t.after(() => a.close());
  const h = await history(t);
  const release = await holder(h);
  const r = await watched(a, () => h.owner.addWitness({ url: a.url, verifierKey: a.verifierKey }, { mode: "sync" }));
  reading(t, r);
  await release();
  assert.ok(r.error !== undefined, "the policy edit could not take the lock");
  assert.ok(r.worst < 300, "no blocking wait: worst gap " + r.worst.toFixed(0) + " ms");
  assert.ok(r.live >= 3, "a second live request made progress: " + r.live);
});

test("PE2 removeWitness while another process holds the side file's lock: a finding of the committed unbinding, without stalling", async (t) => {
  const a = await startFakeWitness({ name: "pe2", seed: 142 });
  t.after(() => a.close());
  const h = await history(t, [a]);
  const release = await holder(h);
  const r = await watched(a, () => h.owner.removeWitness(a.url));
  reading(t, r);
  await release();
  assert.equal(r.error?.code, "COMMITTED_WITH_FINDING", String(r.error));
  assert.ok(r.worst < 300, "no blocking wait: worst gap " + r.worst.toFixed(0) + " ms");
  assert.ok(r.live >= 3, "a second live request made progress: " + r.live);
});

test("PE3 a split view found while another process holds the side file's lock: the alarm is raised and said not recorded, without stalling", async (t) => {
  const a = await startFakeWitness({ name: "pe3", seed: 143 });
  t.after(() => a.close());
  const h = await history(t, [a]);
  a.splitView();
  const release = await holder(h);
  const r = await watched(a, () => h.owner.createAgent({ id: "agent:2" }));
  reading(t, r);
  await release();
  assert.ok(r.error !== undefined, "the split view is reported");
  assert.match(String(r.error.message) + JSON.stringify(r.error.detail ?? {}), /WITNESS_SPLIT_VIEW|split view/i);
  assert.match(String(r.error.message), /NOT recorded in the side file/, "the alarm's failed record is said: " + r.error.message);
  assert.ok(r.worst < 300, "no blocking wait: worst gap " + r.worst.toFixed(0) + " ms");
  assert.ok(r.live >= 3, "a second live request made progress: " + r.live);
});
