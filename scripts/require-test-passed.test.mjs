// require-test-passed.mjs (Astra 20261210T031537Z item 1): the "core full scale" job's check passes only a completed pass of
// the named case. Each case runs a real `node --test` through with-test-seams.mjs with the job's own reporters and name
// pattern, then the check: a pass is accepted; the case absent (renamed), skipped or failing is refused, with the reason.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SEAMS = fileURLToPath(new URL("./with-test-seams.mjs", import.meta.url));
const CHECK = fileURLToPath(new URL("./require-test-passed.mjs", import.meta.url));
const TITLE = "AT024(b,c) full scale:16000 real signed chains";
const FIXTURE = `import test from "node:test";
const mode = process.env.FIXTURE_MODE;
test("AT024(b,c) construction control:48 real mixed chains", () => {});
test(mode === "absent" ? "AT024(b,c) renamed scale case" : ${JSON.stringify(TITLE)}, { skip: mode === "skip" ? "not enabled" : false }, () => {
  if (mode === "fail") throw new Error("controlled failure");
});
`;

// NODE_TEST_CONTEXT (set by this outer `node --test`) would make the inner run report to this one instead of its reporters.
const { NODE_TEST_CONTEXT: _outer, ...outer } = process.env;
function job(mode) {
  const dir = mkdtempSync(join(tmpdir(), "require-test-passed-"));
  try {
    writeFileSync(join(dir, "scale.test.mjs"), FIXTURE);
    const tap = join(dir, "run.tap");
    const run = spawnSync(process.execPath, [SEAMS, "--test", "--test-reporter=spec", "--test-reporter-destination=stdout", "--test-reporter=tap",
      `--test-reporter-destination=${tap}`, "--test-name-pattern=full scale:16000", "scale.test.mjs"],
      { cwd: dir, encoding: "utf8", env: { ...outer, FIXTURE_MODE: mode }, timeout: 60_000 });
    const check = spawnSync(process.execPath, [CHECK, tap, String(run.status), TITLE], { encoding: "utf8", timeout: 60_000 });
    return { runStatus: run.status, status: check.status, output: check.stdout + check.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("a completed pass of the named case is accepted", { timeout: 120_000 }, () => {
  const r = job("pass");
  assert.equal(r.runStatus, 0); assert.equal(r.status, 0, r.output); assert.match(r.output, /required test passed/);
});
test("the case absent (renamed) is refused, though the run exits 0 with tests 1, pass 1, skipped 0", { timeout: 120_000 }, () => {
  const r = job("absent");
  assert.equal(r.runStatus, 0, "the run itself passes: a count check alone would accept it");
  assert.equal(r.status, 1, r.output); assert.match(r.output, /0 result lines for the test/);
});
test("the case skipped is refused", { timeout: 120_000 }, () => {
  const r = job("skip");
  assert.equal(r.status, 1, r.output); assert.match(r.output, /is "ok # SKIP", not a pass/);
});
test("the case failing is refused", { timeout: 120_000 }, () => {
  const r = job("fail");
  assert.notEqual(r.runStatus, 0); assert.equal(r.status, 1, r.output); assert.match(r.output, /the test run exited 1/); assert.match(r.output, /is "not ok", not a pass/);
});
test("a missing TAP file is refused", () => {
  const r = spawnSync(process.execPath, [CHECK, join(tmpdir(), "require-test-passed-no-such-file.tap"), "0", TITLE], { encoding: "utf8" });
  assert.equal(r.status, 1); assert.match(r.stderr, /the TAP file cannot be read/);
});
