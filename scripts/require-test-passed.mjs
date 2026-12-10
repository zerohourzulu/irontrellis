#!/usr/bin/env node
/**
 * Requires one named test to have run and passed, read from the TAP file of a `node --test` run (Astra 20261210T031537Z item 1):
 *   node scripts/require-test-passed.mjs <tap file> <exit status of the run> <exact test title>
 * Exit 0 only when: the run's exit status is 0; the TAP has exactly one result line for that exact title, "ok" with no SKIP
 * or TODO directive; no result line anywhere is "not ok"; and the run's totals are tests 1, pass 1, fail 0, cancelled 0,
 * skipped 0, todo 0. Counts alone are not enough: a --test-name-pattern that matches nothing still reports one passing
 * test (the file itself), so a renamed or missing case would pass a count check. Otherwise exit 1, naming what was missing.
 * Used by ci.yml's "core full scale" job and by the generated release gate, which runs that job's step as written.
 */
import { readFileSync } from "node:fs";

const [tapFile, status, title] = process.argv.slice(2);
if (tapFile === undefined || status === undefined || title === undefined || title === "") {
  console.error("usage: require-test-passed.mjs <tap file> <exit status> <exact test title>");
  process.exit(2);
}
const problems = [];
let lines = [];
try { lines = readFileSync(tapFile, "utf8").split(/\r?\n/); } catch (error) { problems.push(`the TAP file cannot be read (${error.code ?? error.message})`); }
if (status !== "0") problems.push(`the test run exited ${status}`);
// A result line at any depth: "ok 1 - title", "not ok 2 - title # SKIP reason". Node escapes "\\" and "#" in titles.
const results = lines.map((line) => /^\s*(not ok|ok) \d+ - (.*?)(?: # (SKIP|TODO)\b.*)?$/i.exec(line)).filter(Boolean)
  .map(([, verdict, name, directive]) => ({ verdict, name: name.replace(/\\#/g, "#").replace(/\\\\/g, "\\"), directive: directive?.toUpperCase() }));
const named = results.filter((r) => r.name === title);
if (named.length !== 1) problems.push(`${named.length} result lines for the test "${title}" (one is required)`);
else if (named[0].verdict !== "ok" || named[0].directive !== undefined) problems.push(`the test "${title}" is "${named[0].verdict}${named[0].directive ? " # " + named[0].directive : ""}", not a pass`);
for (const r of results) if (r.verdict !== "ok") problems.push(`a failed result: "${r.name}"`);
const totals = {};
for (const line of lines) { const m = /^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$/.exec(line); if (m) totals[m[1]] = Number(m[2]); }
for (const [name, want] of [["tests", 1], ["pass", 1], ["fail", 0], ["cancelled", 0], ["skipped", 0], ["todo", 0]]) {
  if (totals[name] !== want) problems.push(`total "${name}" is ${totals[name] ?? "missing"} (${want} is required)`);
}
if (problems.length > 0) {
  console.error(`REQUIRED TEST NOT PASSED: "${title}"\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`required test passed: "${title}" (exit 0; tests 1, pass 1, fail 0, cancelled 0, skipped 0, todo 0)`);
