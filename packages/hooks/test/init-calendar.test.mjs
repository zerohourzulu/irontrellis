import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { expiryTime } from "../dist/argv.js";
import { hookHeapRaisePlan } from "../dist/start-plan.js";

const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));

test("init refuses a nonexistent calendar day before preparing a history", t => {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-date-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), state = join(root, "state"), project = join(root, "app");
  for (const dir of [home, state, project]) mkdirSync(dir, { mode: 0o700 });
  const env = withTestCondition({ HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, TMPDIR: root, TEMP: root, TMP: root });
  for (const value of ["2027-02-29", "2028-02-30T01:30:00-07:00", "2030-04-31", "2100-02-29T00:00:00Z"]) {
    const args = ["init", "--dir", project, "--allow", "write-file", "--expires", value, "--json"];
    assert.equal(Number.isNaN(expiryTime(value, 0)), true);
    assert.equal(hookHeapRaisePlan(args, env, root), undefined);
    const result = spawnSync(process.execPath, [bin, ...args], { cwd: root, env, encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /--expires needs a valid calendar date/);
    assert.deepEqual(readdirSync(state), []);
    assert.deepEqual(readdirSync(project), []);
  }
});

test("init keeps valid leap dates, midnight, offsets, epoch times and durations", () => {
  assert.equal(expiryTime("2000-02-29", 0), Date.UTC(2000, 1, 29));
  assert.equal(expiryTime("2030-04-30T23:30:00-07:00", 0), Date.UTC(2030, 4, 1, 6, 30));
  assert.equal(expiryTime("2030-01-01T00:30:00+09:00", 0), Date.UTC(2029, 11, 31, 15, 30));
  assert.equal(expiryTime("2032-02-29T24:00:00Z", 0), Date.UTC(2032, 2, 1));
  assert.equal(expiryTime("1936483200000", 0), 1936483200000);
  assert.equal(expiryTime("+7d", 42), 604800042);
});
