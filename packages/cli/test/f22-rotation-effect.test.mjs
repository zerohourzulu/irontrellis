// f22 step 4, MR-182 (2) (the Coordinator's ruling 2026-11-29T14:29:51Z): the irontrellis command never says that nothing
// happened when something may have. Each case makes the side effect really happen (the owner rotation's own append, or the
// override's signed intent in the disposition log) and then refuses, and asserts the rendered sentence (MR-175: the TEXT the
// operator reads). LAYER-DESIGN-02 §3: owner rotation is a multi-step command, so its refusals are never "none".
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const { setRotationFaultForTests } = await import("@ramex-labs/irontrellis/test-seams");
const { main } = await import("../dist/cli.js");
const { OVERRIDE_PLAN } = await import("#test-seams");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
const POSSIBLE = "Some files may have been written; check irontrellis owner status.";

const run = async (args) => {
  let stdout = "", stderr = "";
  const code = await main(args, { stdout: (s) => { stdout += s; }, stderr: (s) => { stderr += s; } });
  return { code, stdout, stderr };
};
function fixture(t, name) {
  const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "f22-effect-" + name + "-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const history = join(root, "h.jsonl");
  const init = spawnSyncBounded(process.execPath, [BIN, "init", "--no-next-key", "--reason", "f22 effect fixture", "--history", history, "--json"], { encoding: "utf8", env }, 60_000);
  assert.equal(init.status, 0, init.stdout + init.stderr);
  return history;
}
const lineCount = (file) => readFileSync(file, "utf8").split("\n").filter(Boolean).length;

test("owner rotate-key: the rotation is appended, then the command fails: the text says files may have been written, never that nothing was", async (t) => {
  const history = fixture(t, "rotate");
  const before = lineCount(history);
  setRotationFaultForTests("after-append");
  t.after(() => setRotationFaultForTests(undefined));
  const r = await run(["owner", "rotate-key", "--history", history]);
  // The side effect happened: the rotation's event is in the history.
  assert.equal(lineCount(history), before + 1, "the rotation was appended before the failure");
  assert.equal(r.code, 1, r.stderr);
  assert.match(r.stderr, /^error: INTERNAL_ERROR — /m, r.stderr);
  assert.ok(r.stderr.includes(POSSIBLE), r.stderr);
  assert.doesNotMatch(r.stderr, /nothing (was|is) [a-z]+/i, "no sentence says nothing happened");
  assert.doesNotMatch(r.stderr, /simulated crash/, "the internal message does not leave");
  assert.match(r.stderr, /^ {2}Next: .*report this to the maintainers/m, r.stderr);
});

test("owner commit-next-key --json: the commitment is appended, then the command fails: error.outcome says files may have been written", async (t) => {
  const history = fixture(t, "commit");
  const before = lineCount(history);
  setRotationFaultForTests("after-append");
  t.after(() => setRotationFaultForTests(undefined));
  const r = await run(["owner", "commit-next-key", "--history", history, "--json"]);
  assert.equal(lineCount(history), before + 1, "the commitment was appended before the failure");
  assert.equal(r.code, 1, r.stdout);
  const error = JSON.parse(r.stdout).error;
  assert.equal(error.code, "INTERNAL_ERROR");
  assert.equal(error.outcome, POSSIBLE);
  assert.ok(error.message.endsWith(POSSIBLE), error.message);
  assert.doesNotMatch(r.stdout, /nothing (was|is) [a-z]+/i);
  assert.equal(typeof error.nextStep, "string");
  assert.doesNotMatch(r.stdout, /simulated crash/);
});

test("owner rotate-key --reset-policy: the override's signed intent is written, then the history moves and the rotation is refused: the text says files may have been written", async (t) => {
  const history = fixture(t, "moved");
  const log = history + ".dispositions.jsonl";
  const logBefore = existsSync(log) ? lineCount(log) : 0;
  OVERRIDE_PLAN.afterPlan = async () => {
    delete OVERRIDE_PLAN.afterPlan;
    const moved = spawnSyncBounded(process.execPath, [BIN, "agent", "create", "mover", "--history", history, "--json"], { encoding: "utf8", env }, 60_000);
    assert.equal(moved.status, 0, moved.stdout + moved.stderr);
  };
  t.after(() => { delete OVERRIDE_PLAN.afterPlan; });
  const r = await run(["owner", "rotate-key", "--reset-policy", "--reason", "f22: the history moves", "--history", history]);
  // The side effect happened: the override's intent (and its not-applied outcome) are in the disposition log.
  assert.ok(lineCount(log) > logBefore, "the disposition log gained the override's lines");
  assert.equal(r.code, 1, r.stderr);
  assert.match(r.stderr, /^error: OVERRIDE_HISTORY_MOVED — /m, r.stderr);
  assert.ok(r.stderr.includes(POSSIBLE), r.stderr);
  assert.doesNotMatch(r.stderr, /nothing (was|is) [a-z]+/i);
  assert.match(r.stderr, /^ {2}Next: /m);
});
