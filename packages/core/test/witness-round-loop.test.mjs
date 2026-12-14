// A witness round never blocks the event loop for seconds while another process holds the side file's lock (Astra
// 20261213T030938Z, the Q3b ruling): best-effort updates try once, required ones wait asynchronously, the creation's policy
// write is settled outside the history's writer lock. A heartbeat and a second live request run during the operation.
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
const { openHistoryStore } = await import("../src/store.ts");
const { witnessStatePathFor } = await import("../src/witness-state.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
let tick = Date.now();
const now = () => (tick = Math.max(tick + 1, Date.now()));
const place = () => { const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wloop-")))); const historyFile = join(directory, "history.jsonl"); return { directory, historyFile, statePath: witnessStatePathFor(historyFile) }; };
async function holder(h) {
  const go = join(h.directory, "go-" + Math.random().toString(16).slice(2));
  const spec = { id: "holder", dir: h.directory, module: MODULE, statePath: h.statePath, lockPath: h.statePath + ".lock", edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold: go };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", CHILD, JSON.stringify(spec)], { stdio: "ignore" });
  const ended = new Promise((resolve) => cp.on("exit", resolve));
  const end = Date.now() + 15000;
  while (!existsSync(join(h.directory, "holder.inside"))) { if (Date.now() > end) throw new Error("holder never got in"); await sleep(5); }
  return async () => { writeFileSync(go, ""); await ended; };
}
/** While `fn` runs: the largest event-loop gap (5 ms ticks; the final interval at completion counts too), every gap over
 * 100 ms with its time from the start, and how many of a second client's requests to the witness answered. */
async function watched(w, fn) {
  const t0 = performance.now(), startedAt = Date.now(), over = [];
  let last = t0, worst = 0, live = 0, stop = false;
  const gap = (t) => { const g = t - last; worst = Math.max(worst, g); if (g > 100) over.push({ atMs: Math.round(last - t0), gapMs: Math.round(g) }); last = t; };
  const beat = setInterval(() => gap(performance.now()), 5); beat.unref();
  const other = (async () => { while (!stop) { try { const r = await fetch(w.url + "/v1/witness"); await r.text(); if (r.ok) live += 1; } catch { /* counted as not answered */ } await sleep(50); } })();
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
const heads = (w) => w.state.requests.filter((r) => /^POST \/v1\/histories\/[^/]+\/heads$/.test(r)).length;

test("RL1 an owner write whose witness refuses the head while the side file's lock is held: the refusal is reported, the event loop never stalls, a second request makes progress", async (t) => {
  const w = await startFakeWitness({ name: "rl1", seed: 111 });
  t.after(() => w.close());
  const h = place();
  const owner = await ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now }));
  t.after(() => owner.close());
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const release = await holder(h);
  const before = heads(w);
  const r = await watched(w, () => owner.createAgent({ id: "agent:1" }));
  reading(t, r);
  await release();
  assert.equal(r.error?.code, "COMMITTED_WITH_FINDING", String(r.error));
  assert.equal(r.error.detail.finding.cause, "WITNESS_REJECTED", JSON.stringify(r.error.detail.finding));
  assert.equal(heads(w) - before, 1, "the head was submitted exactly once");
  assert.ok(r.worst < 300, "no blocking wait on the event loop: worst gap " + r.worst.toFixed(0) + " ms");
  assert.ok(r.live >= 3, "a second live request made progress during the wait: " + r.live);
});

test("RL2 (Q3b) a creation whose witness refuses the head while the side file's lock is held: the real receipt, both findings, one head POST, no stall", async (t) => {
  const w = await startFakeWitness({ name: "rl2", seed: 112 });
  t.after(() => w.close());
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const h = place();
  const release = await holder(h);
  const r = await watched(w, () => ownerApi.createLocalOwner(fmt({ historyFile: h.historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now,
    witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } })));
  reading(t, r);
  await release();
  r.value?.close();
  assert.equal(r.error?.code, "COMMITTED_WITH_FINDING", String(r.error));
  const state = openHistoryStore(h.historyFile, { inspect: true, witness: false }).state();
  assert.deepEqual({ eventId: r.error.detail.eventId, position: r.error.detail.position }, { eventId: state.events.at(-1).id, position: state.head.position }, "the real receipt");
  const steps = r.error.detail.findings.map((f) => f.step).join(" | ");
  assert.match(steps, /witness delivery/, steps);
  assert.match(steps, /witness policy into the side file/, steps);
  assert.equal(r.error.detail.findings.find((f) => /witness delivery/.test(f.step)).cause, "WITNESS_REJECTED");
  assert.equal(heads(w), 1, "the head was submitted exactly once");
  assert.ok(r.worst < 300, "no blocking wait on the event loop: worst gap " + r.worst.toFixed(0) + " ms");
  assert.ok(r.live >= 3, "a second live request made progress: " + r.live);
});
