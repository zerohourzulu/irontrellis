// Version set 2.4, design 02 §6 (Astra-Sec 20261110T061611Z, required evidence): every way a 2.0, 2.1, 2.2 or 2.3 history
// reaches 2.4 — hop by hop, directly, and every increasing path in between — written by the public owner API, then a
// storage recovery. For each path: replay ACCEPTED at 2.4 with the exact set after each hop; the prefix before the 2.4
// upgrade carries none of the 2.4 record kinds (so its root is computed over exactly the records an older release
// computes it over); the state rebuilt from records at every split point gives the prefix's root, then the full replay's
// root after the tail; and a store reopened from its checkpoint snapshot gives the same root as a full replay.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { rebuildReplayState } = await import("../src/state-rebuild.ts");
const { openHistoryStore } = await import("../src/store.ts");

const NEW_KINDS = ["storageGeneration", "storageSlot", "recordRetention"];
const records = (state) => core.stateRecordsOf(state).map((e) => ({ kind: e.kind, key: e.key, record: e.record }));
const accepted = (events, what) => { const r = core.replay(events); assert.equal(r.status, "ACCEPTED", `${what}: ${r.code} ${r.reason} @${r.position}`); return r; };

/** Every increasing sequence of upgrade targets from `start` that ends at 2.4 (2.1 is never an upgrade target). */
function paths(start) {
  const middle = ["2.2", "2.3"].filter((set) => set > start);
  const out = [];
  for (let mask = 0; mask < 1 << middle.length; mask += 1) out.push([...middle.filter((_s, i) => mask & (1 << i)), "2.4"]);
  return out;
}
const MATRIX = ["2.0", "2.1", "2.2", "2.3"].flatMap((start) => paths(start).map((hops) => ({ start, hops })));

test("the upgrade matrix covers hop by hop, direct and every path in between (11 paths)", () => {
  assert.deepEqual(MATRIX.map((m) => `${m.start}>${m.hops.join(">")}`), [
    "2.0>2.4", "2.0>2.2>2.4", "2.0>2.3>2.4", "2.0>2.2>2.3>2.4",
    "2.1>2.4", "2.1>2.2>2.4", "2.1>2.3>2.4", "2.1>2.2>2.3>2.4",
    "2.2>2.4", "2.2>2.3>2.4",
    "2.3>2.4",
  ]);
});

for (const { start, hops } of MATRIX) test(`upgrade ${start} → ${hops.join(" → ")}: exact sets, pre-2.4 records unchanged, rebuild and snapshot roots equal`, async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-f24-matrix-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 1000;
  const config = { historyFile: join(dir, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => (tick += 1), versionSet: start };
  const owner = await core.createLocalOwner(config);
  t.after(() => owner.close?.());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "desk" });
  await owner.checkpoint(); // a snapshot before any upgrade
  assert.equal(core.historyVersionSetOf(accepted(owner.exportHistory(), "genesis").state), start);
  let upgradeAt;
  for (const to of hops) {
    if (to === "2.4") upgradeAt = owner.exportHistory().length;
    await owner.upgradeHistoryVersion({ to, reason: `to ${to}` });
    const state = accepted(owner.exportHistory(), `after ${to}`).state;
    assert.equal(core.historyVersionSetOf(state), to, `the set after the upgrade to ${to}`);
    await owner.createAgent({ id: `agent-${to.replace(".", "-")}` }); // activity after each hop
  }
  await owner.advanceStorageGeneration({ slot: "attempts", storageId: `0x${"a".repeat(64)}`, reason: "first recovery" });
  await owner.checkpoint(); // a snapshot after the recovery
  await owner.advanceStorageGeneration({ slot: "attempts", storageId: `0x${"a".repeat(64)}`, reason: "second recovery" });
  const events = owner.exportHistory(), full = accepted(events, "full");
  assert.equal(core.historyVersionSetOf(full.state), "2.4");
  const upgrade = full.state.historyVersion;
  assert.equal(upgrade.to, "2.4");
  assert.equal(upgrade.from, hops.length > 1 ? hops.at(-2) : start, "the upgrade names the set it leaves");

  // Pre-2.4: no position before the 2.4 upgrade carries a 2.4 record kind.
  for (let k = 0; k < upgradeAt; k += 1) {
    const kinds = new Set(records(accepted(events.slice(0, k + 1), `prefix ${k}`).state).map((r) => r.kind));
    for (const kind of NEW_KINDS) assert.equal(kinds.has(kind), false, `prefix ${k} has ${kind}`);
  }
  // Rebuild at every split point: the prefix's root, then the full replay's root after the tail.
  for (let k = 0; k < events.length; k += 1) {
    const prefix = accepted(events.slice(0, k + 1), `prefix ${k}`);
    const state = rebuildReplayState(records(prefix.state), events);
    assert.deepEqual(core.stateRootOf(state), core.stateRootOf(prefix.state), `root at ${k}`);
    const tail = core.replayFrom(state, events.slice(k + 1));
    assert.equal(tail.status, "ACCEPTED", `tail from ${k}: ${tail.code} ${tail.reason}`);
    assert.equal(tail.stateRoot, full.stateRoot, `final root from ${k}`);
  }
  // A reopened store (checkpoint snapshot) gives the same root and set.
  owner.close?.();
  const store = openHistoryStore(config.historyFile, { trust: "CHECKPOINT_RESUME", witness: false });
  try {
    const resumed = store.state();
    assert.equal(core.stateRootOf(resumed).root, full.stateRoot, "snapshot resume root");
    assert.equal(core.historyVersionSetOf(resumed), "2.4");
    assert.deepEqual(records(resumed).filter((r) => NEW_KINDS.includes(r.kind)), records(full.state).filter((r) => NEW_KINDS.includes(r.kind)));
  } finally { store.close(); }
});
