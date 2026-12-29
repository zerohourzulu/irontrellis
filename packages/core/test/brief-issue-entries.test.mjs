// K2. The saved list is advisory. Both generations must give the same answer for every remembered issue.
import "../../../scripts/test-runner-only.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { knownIssueStatuses, knownIssuesCompact } from "../dist/briefing.js";
import { LINE_LIMIT } from "../dist/operator-records.js";

const ordered = text => [...knownIssueStatuses(text)].sort(([a], [b]) => a - b);
test("briefing entries, old pairs and compact status runs agree", () => {
  const issues = { entries: [
    { id: 8, status: "partly-resolved" }, { id: 4, status: "open" }, { id: 3, status: "open" },
    { id: 7, status: "partly-resolved" }, { id: 11, status: "resolved" }, { id: 2, status: "open" },
    { id: 5, status: "by-design" }, { id: 10, status: "open" },
  ] };
  const old = "8:p,4:o,3:o,7:p,2:o,10:o";
  const compact = knownIssuesCompact(issues);
  assert.equal(compact, "o=2-4,10|p=7-8");
  assert.deepEqual(ordered(compact), ordered(old));
  assert.deepEqual(ordered(compact), [[2, "open"], [3, "open"], [4, "open"], [7, "partly-resolved"], [8, "partly-resolved"], [10, "open"]]);
  assert.deepEqual(ordered("1:b,2:r"), [[1, "by-design"], [2, "resolved"]]);
  assert.equal(knownIssuesCompact(undefined), "");
  assert.deepEqual(ordered(""), []);
  assert.deepEqual(ordered("p=7"), [[7, "partly-resolved"]]);
});

test("briefing entries, one total budget and no partial knowledge outside the grammar", () => {
  assert.equal(knownIssueStatuses("o=1-" + LINE_LIMIT).size, LINE_LIMIT);
  for (const text of ["o=1-" + LINE_LIMIT + "|p=" + (LINE_LIMIT + 1),
    "o=1,0", "o=2-1", "o=2-2", "o=1,3|p=3", "o=1|o=2", "o=1,", "1:o,2", "1:o,2:x", "o=01", "1:o|p=2"]) {
    assert.deepEqual(ordered(text), [], text);
  }
});
