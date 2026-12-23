// Syntax fixtures only. Never evaluate the input strings.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { resolve } from "node:path";
import { exitStreamFindings } from "./check-exit-streams.mjs";

const root = process.cwd();
const file = resolve(root, "example.mjs");
const exit = "assert.equal(r.status, 2); ";
const exact = "assert.strictEqual(r.stderr, expected);";
const afterExit = [
  ["exact stderr", exact, 0],
  ["exact trimmed stderr", "assert.equal(r.stderr.trim(), 'the reason');", 0],
  ["decoded trimmed stderr", "assert.equal(r.stderr.toString('utf8').trimEnd(), expected);", 0],
  ["parsed stdout", "assert.deepEqual(JSON.parse(r.stdout), {reason: 'DENIED'});", 0],
  ["parsed object in reverse", "assert.deepStrictEqual({reason: msg}, JSON.parse(r.stdout.trim()));", 0],
  ["parsed array", "assert.deepEqual(JSON.parse(r.stdout), [expected]);", 0],
  ["content code", "assert.ok(r.stderr.includes('HOOK_NO_ANSWER'));", 0],
  ["text anchored", "assert.match(r.stderr, /^IronTrellis/);", 0],
  ["positive alternatives", "assert.match(r.stderr, /DENY|REFUSE/);", 0],
  ["positive regex test", "assert.ok(/HOOK_NO_ANSWER/.test(r.stderr));", 0],
  ["missing", "", 1],
  ["other result", "assert.equal(s.stderr.trim(), 'reason');", 1],
  ["other block", "{ " + exact + " }", 1],
  ["redundant equality", "assert.equal(r.stderr.trim(), r.stderr.trim());", 1],
  ["comment", "// "+exact, 1],
  ["empty stdout", "assert.equal(r.stdout, '');", 1],
  ["empty shape", "assert.deepEqual(JSON.parse(r.stdout), {});", 1],
  ["length", "assert.equal(r.stderr.length, 15);", 1],
  ["truthiness", "assert.ok(r.stderr);", 1],
  ["negative comparison", "assert.notEqual(r.stderr,'');", 1],
  ["wildcard", "assert.match(r.stderr, /.*/);", 1],
  ["class", "assert.match(r.stderr, /[A-Za-z_]+/);", 1],
  ["counts", "assert.match(r.stderr, /\\w{12}/);", 1],
  ["whitespace", "assert.match(r.stderr, /\\s+/);", 1],
  ["empty alternative", "assert.match(r.stderr, /DENY|/);", 1],
  ["wildcard alternative", "assert.match(r.stderr, /DENY|.*/);", 1],
  ["negative lookahead", "assert.match(r.stderr, /^(?!DENY)/);", 1],
  ["optional", "assert.match(r.stderr, /(?:DENY)?/);", 1],
  ["optional count", "assert.match(r.stderr, /(DENY){0,3}/);", 1],
];
const examples = [
  ...afterExit.map(([name, body, count]) => [name, exit+body, count]),
  ["helper", "function check(r) { "+exit+exact+" }", 0],
  ["helper with no bytes", "function check(r) { "+exit+" }", 1],
  ["other helper", "function check(r) { "+exit+" } function reason(r) { "+exact+" }", 1],
  ["table", "for (const [r, expected] of rows) { "+exit+exact+" }", 0],
  ["table misses bytes", "for (const [r] of rows) { "+exit+" }", 1],
  ["table callback", "rows.forEach(r => { "+exit+"assert.match(r.stderr, /reason/); });", 0],
  ["table callback, length only", "rows.forEach(r => { "+exit+"assert.ok(r.stderr.length); });", 1],
  ["message only", "assert.equal(r.exitCode, 2, r.stderr);", 1],
  ["array", "assert.deepEqual([r.exit,r.stdout],[2,expected]);", 0],
  ["record", "assert.deepEqual(r,{exitCode:2,stderr:expected});", 0],
  ["missing output in record", "assert.deepEqual(r,{code:2});", 1],
  ["unrelated number", "assert.equal(r.count, 2);", 0],
  ["binary exit", "assert.ok(r.status === 2);", 1],
  ["independent results", exit+exact+"assert.equal(s.status,2);", 1],
];
for (const [name, source, count] of examples) {
  test(name, () => {
    const findings = exitStreamFindings(root, file, source);
    assert.equal(findings.length, count);
    for (const id of findings) assert.match(id, /^example\.mjs:\d+:\d+:[a-f0-9]{64} exit 2 /);
  });
}
