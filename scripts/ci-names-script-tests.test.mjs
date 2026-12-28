// Workflow steps name the tests of this folder one by one, so a new test here runs nowhere until a step names it. This test
// fails for a scripts/*.test.mjs that no workflow runs and that is not in LEFT_OUT, and for an entry of LEFT_OUT that is out of
// date. LEFT_OUT is a list of open work, not of approved exceptions: "pnpm test:scripts" runs every test of this
// folder, but no workflow calls it. To take one off the list, name it in a step and delete its line.
//   node --test scripts/ci-names-script-tests.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const SCRIPTS = new URL("./", import.meta.url), WORKFLOWS = new URL("../.github/workflows/", import.meta.url);

/** Each test that GitHub does not run: what it checks, and what it needs. Empty since every one of them was named. */
const LEFT_OUT = {};

/** The commands of a workflow text: what stands in its run fields, without comments. */
function runFields(text) {
  const lines = [];
  let key = -1; // the column of the run key whose value is being read
  for (const line of text.split("\n")) {
    const indent = line.search(/\S/);
    if (indent < 0) continue;
    if (key >= 0 && indent > key) { lines.push(line); continue; }
    const run = /^(\s*(?:- )?)run:(.*)$/.exec(line);
    key = run === null ? -1 : run[1].length;
    if (run !== null) lines.push(run[2]);
  }
  return lines.map((l) => l.replace(/(^|\s)#.*$/, "")).join("\n");
}
/** The script tests that a command in this workflow text names. */
function named(text) {
  return [...runFields(text).matchAll(/(?<![\w./-])(?:\.\.\/)*scripts\/([\w.-]+\.test\.mjs)(?![\w.-])/g)].map((m) => m[1]);
}
/** What is wrong, one line for each finding. */
function problems(files, run, leftOut) {
  return [
    ...files.filter((f) => !run.has(f) && !Object.hasOwn(leftOut, f)).map((f) => "scripts/" + f + " runs in no workflow: name it in a step of .github/workflows/ci.yml"),
    ...Object.keys(leftOut).filter((f) => !files.includes(f)).map((f) => "LEFT_OUT names scripts/" + f + ", which does not exist"),
    ...Object.keys(leftOut).filter((f) => run.has(f)).map((f) => "LEFT_OUT names scripts/" + f + ", which a workflow runs: delete its line"),
    ...[...run].filter((f) => !files.includes(f)).map((f) => "a workflow runs scripts/" + f + ", which does not exist"),
  ];
}

test("every test in scripts/ is named in a command of a workflow or is on the list of those left out", () => {
  const files = readdirSync(SCRIPTS).filter((f) => f.endsWith(".test.mjs"));
  const workflows = readdirSync(WORKFLOWS).filter((f) => /\.ya?ml$/.test(f));
  assert.ok(files.length > 30 && workflows.includes("ci.yml"), "the two folders were read");
  const run = new Set(workflows.flatMap((f) => named(readFileSync(new URL(f, WORKFLOWS), "utf8"))));
  assert.ok(run.has("ci-names-script-tests.test.mjs"), "a workflow runs this test itself");
  assert.deepEqual(problems(files, run, LEFT_OUT), []);
});

test("the check reports a test that no command names, and a list that is out of date", () => {
  const text = [
    "      # node --test scripts/a.test.mjs", "      - name: scripts/b.test.mjs", "        if: hashFiles('scripts/g.test.mjs') != ''", "        env:", "          X: scripts/h.test.mjs",
    "        run: node --test scripts/c.test.mjs # scripts/i.test.mjs", "      - run: >-", "          node --test", "", "          ../../scripts/d.test.mjs", "          # scripts/j.test.mjs",
    "        # scripts/k.test.mjs", "        with:", "          path: scripts/l.test.mjs", "",
  ].join("\n");
  assert.deepEqual(named(text), ["c.test.mjs", "d.test.mjs"]);
  assert.deepEqual(problems(["a.test.mjs", "c.test.mjs", "e.test.mjs"], new Set(named(text)), { "c.test.mjs": "x", "e.test.mjs": "x", "f.test.mjs": "x" }), [
    "scripts/a.test.mjs runs in no workflow: name it in a step of .github/workflows/ci.yml",
    "LEFT_OUT names scripts/f.test.mjs, which does not exist",
    "LEFT_OUT names scripts/c.test.mjs, which a workflow runs: delete its line",
    "a workflow runs scripts/d.test.mjs, which does not exist",
  ]);
});
