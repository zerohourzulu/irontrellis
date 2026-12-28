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
import { inWords, measured, stallOf } from "./helpers/machine-time.mjs";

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
  const t0 = performance.now(), startedAt = Date.now(), over = [], stalls = []; let longest = { from: 0, to: 0 };
  let last = t0, worst = 0, live = 0, stop = false;
  const gap = (t) => { const g = t - last; worst = Math.max(worst, g); if (g > 100) over.push({ atMs: Math.round(last - t0), gapMs: Math.round(g) }); if (g >= 300) stalls.push({ from: last, to: t }); if (g >= longest.to - longest.from) longest = { from: last, to: t }; last = t; };
  const beat = setInterval(() => gap(performance.now()), 5); beat.unref();
  const other = (async () => { while (!stop) { try { const r = await fetch(w.url + "/v1/witness"); await r.text(); if (r.ok) live += 1; } catch { /* not answered */ } await sleep(50); } })();
  let value, error;
  try { value = await fn(); } catch (e) { error = e; }
  const end = performance.now(), final = end - last;
  gap(end); // a block that ends the operation counts too
  stop = true; clearInterval(beat); await other;
  return { value, error, worst, final, over, stalls, longest, live, startedAt, endedAt: Date.now() };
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

// Invalid when a measured stall of the disk alone explains every gap of 300 ms or more. A blocking wait for the lock is no disk time.
// The normal figures are fixed: always 86 calls in the longest gap, and the most they took, 54 ms.
// Source: 20 quiet runs, 10 on each of Node 22.23.5 and 24.19.0, local disk, 24 December 2026, in ms:
// 24 22 22 24 22 21 25 22 25 54, then 21 24 27 23 23 25 24 30 21 25. The 54 stands alone; it was one slower round of the whole disk.
const GAP_DISK = { calls: 86, ms: 54 };
test("PE3 a split view found while another process holds the side file's lock: the alarm is raised and said not recorded, without stalling", (t) => measured(t, async (t, m) => {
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
  t.diagnostic(`longest gap ${r.worst.toFixed(0)} ms; in it ${inWords(m.disk.between(r.longest.from, r.longest.to))}`);
  const gaps = r.stalls.map(({ from, to }) => ({ ms: to - from, disk: m.disk.between(from, to) }));
  m.invalidIf(() => gaps.length > 0 && gaps.every((g) => g.ms - stallOf(g.disk, GAP_DISK) < 300) ? gaps.map((g) => `in a gap of ${g.ms.toFixed(0)} ms ${inWords(g.disk)}`).join(", ") : undefined);
  assert.ok(r.worst < 300, "no blocking wait: worst gap " + r.worst.toFixed(0) + " ms");
  m.invalidIf(() => undefined);
  assert.ok(r.live >= 3, "a second live request made progress: " + r.live);
}));
