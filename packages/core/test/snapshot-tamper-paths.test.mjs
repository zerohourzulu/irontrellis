// Astra-Sec 20261110T024621Z item 2: from a KNOWN-VALID snapshot, a flipped or rolled-back cache file (the base .state or
// the .state.journal) must be reported as SNAPSHOT_STALE, cost a full replay, and reach the correct state (the state root a
// fresh replay of the file's events gives). The cache is never trusted: tampered bytes may cost time, never a wrong answer.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";

const core = await import("../src/index.ts");
const { replay } = core;
const { snapshotPathFor, journalPathFor } = await import("../src/snapshot.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { storeCounters, resetStoreCountersForTests } = await import("#test-seams");
const histories = await import("./helpers/format2-histories.mjs");

// One hex digit inside the first "0x… string at or after `at`: valid JSON, wrong content.
function flipHex(file, at = 0) {
  const text = readFileSync(file, "latin1"); const m = /"0x[0-9a-f]{8}/g; m.lastIndex = at;
  const hit = m.exec(text); assert.ok(hit, `no hex string in ${file}`);
  const pos = hit.index + 5; writeFileSync(file, text.slice(0, pos) + (text[pos] === "0" ? "1" : "0") + text.slice(pos + 1), "latin1");
}

// The resume from a valid snapshot first, as the control: the cache IS used when nothing was altered.
async function validCase() {
  const dir = histories.tempDir("it-snapshot-paths-");
  const { config, events } = await histories.richHistory(dir);
  const path = config.historyFile;
  assert.ok(existsSync(snapshotPathFor(path)), "the rich history has a snapshot base");
  resetStoreCountersForTests();
  const control = openHistoryStore(path, { trust: "CHECKPOINT_RESUME", witness: false });
  assert.notEqual(control.loadedBy(), "FULL_REPLAY", "control: a valid snapshot is used (no full replay)");
  assert.equal(control.verify().snapshot, "USED", "control: verify reports the snapshot USED");
  control.close();
  return { dir, config, path, events };
}

// Append more events (so an earlier copy of a cache file is OLDER than the file), with the history's own owner.
let later = 500; // the extra events come after every event of the rich history (its last timestamps are about 128)
async function moreEvents(config, tag = "d") {
  const owner = await histories.openLocalOwner({ ...config, now: () => (later += 1), ids: () => `extra:${(later += 1)}` });
  for (const id of [`${tag}1`, `${tag}2`, `${tag}3`]) await owner.createAgent({ id });
  owner.close?.();
  const store = openHistoryStore(config.historyFile, { trust: "FULL_REPLAY", witness: false }); const events = store.readAll(); store.close();
  return events;
}

function assertStalePath(path, events, label) {
  resetStoreCountersForTests();
  const store = openHistoryStore(path, { trust: "CHECKPOINT_RESUME", witness: false });
  try {
    assert.equal(store.loadedBy(), "FULL_REPLAY", `${label}: loadedBy`);
    assert.ok(storeCounters.fullReplays >= 1, `${label}: a full replay (fullReplays ${storeCounters.fullReplays})`);
    assert.equal(core.stateRootOf(store.state()).root, replay(events).stateRoot, `${label}: the state is the replayed state`);
    const report = store.verify();
    assert.equal(report.ok, true, `${label}: ${report.failures.join("; ")}`);
    assert.equal(report.snapshot, "STALE", `${label}: verify snapshot`);
    assert.ok(report.notes.some((n) => n.startsWith("SNAPSHOT_STALE:")), `${label}: SNAPSHOT_STALE note (${report.notes.join("; ")})`);
  } finally { store.close(); }
}

test("snapshot base flipped (one digit in .state): SNAPSHOT_STALE, full replay, the correct state", async () => {
  const { path, events } = await validCase();
  flipHex(snapshotPathFor(path), Math.floor(readFileSync(snapshotPathFor(path)).length / 2));
  assertStalePath(path, events, "base flip");
});

// Two journal flips: inside a line's record content ("set"), and in a line's recordHash. Found 10 Nov: the content flip is
// caught (SNAPSHOT_STALE, full replay); the recordHash flip was not caught before this repair (the snapshot was reported USED).
function flipJournal(path, field) {
  const file = journalPathFor(path), text = readFileSync(file, "latin1");
  const lastStart = text.lastIndexOf("\n", text.length - 2) + 1;
  const at = field === "set" ? text.indexOf('"set":', lastStart) : text.indexOf('"recordHash":', lastStart);
  assert.ok(at > 0, `no ${field} in the last journal line`);
  flipHex(file, at);
}
test("snapshot journal flipped inside a line's record content: SNAPSHOT_STALE, full replay, the correct state", async () => {
  const { config, path } = await validCase();
  const events = await moreEvents(config); // the journal has lines only after writes past the base
  flipJournal(path, "set");
  assertStalePath(path, events, "journal content flip");
});

test("snapshot journal flipped in a line's recordHash: SNAPSHOT_STALE, full replay, the correct state", async () => {
  const { config, path } = await validCase();
  const events = await moreEvents(config);
  flipJournal(path, "recordHash");
  assertStalePath(path, events, "journal recordHash flip");
});

test("snapshot base rolled back (an older .state and its journal put back after more events): SNAPSHOT_STALE, full replay, the correct state", async () => {
  const { config, path } = await validCase();
  copyFileSync(snapshotPathFor(path), `${snapshotPathFor(path)}.old`);
  if (existsSync(journalPathFor(path))) copyFileSync(journalPathFor(path), `${journalPathFor(path)}.old`);
  const events = await moreEvents(config);
  copyFileSync(`${snapshotPathFor(path)}.old`, snapshotPathFor(path));
  if (existsSync(`${journalPathFor(path)}.old`)) copyFileSync(`${journalPathFor(path)}.old`, journalPathFor(path));
  assertStalePath(path, events, "base rollback");
});

test("snapshot journal rolled back (an older .state.journal put back after more events): SNAPSHOT_STALE, full replay, the correct state", async () => {
  const { config, path } = await validCase();
  const first = await moreEvents(config);
  assert.ok(first.length > 0);
  copyFileSync(journalPathFor(path), `${journalPathFor(path)}.old`);
  const events = await moreEvents(config, "f");
  copyFileSync(`${journalPathFor(path)}.old`, journalPathFor(path));
  assertStalePath(path, events, "journal rollback");
});
