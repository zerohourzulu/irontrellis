import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";

const { retainSnapshotPlanJournal } = await import("../src/store.ts");
const { SNAPSHOT_JOURNAL_LIMIT } = await import("../src/snapshot.ts");

test("snapshot rebuild retains the full usable journal and only one overflow sentinel", () => {
  const plan = { baseAt: 0, journal: [] };
  const lines = Array.from({ length: SNAPSHOT_JOURNAL_LIMIT + 1000 }, (_, i) => ({
    position: i + 1, type: "TEST", recordHash: `hash-${i}`, changes: []
  }));
  for (const line of lines.slice(0, SNAPSHOT_JOURNAL_LIMIT)) retainSnapshotPlanJournal(plan, line);
  assert.deepEqual(plan.journal, lines.slice(0, SNAPSHOT_JOURNAL_LIMIT));
  retainSnapshotPlanJournal(plan, lines[SNAPSHOT_JOURNAL_LIMIT]);
  assert.equal(plan.journal.length, SNAPSHOT_JOURNAL_LIMIT + 1);
  for (const line of lines.slice(SNAPSHOT_JOURNAL_LIMIT + 1)) retainSnapshotPlanJournal(plan, line);
  assert.deepEqual(plan.journal, lines.slice(0, SNAPSHOT_JOURNAL_LIMIT + 1));
});
