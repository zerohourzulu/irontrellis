// Setup and ordinary reads only. The runner gives this file its own process.
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { accountLocation } from "../dist/guard-account-reader.js";
import { SEAMS_LIVE } from "#test-seams";
import { homeEnv } from "./support/home-env.mjs";
import { macAccountEnvironment, macProjectHome, prepareMacProject } from "./support/step1-account.mjs";

test("an unbound checkout reader stops before resolving an account", {
  skip: process.platform !== "darwin" && process.platform !== "linux",
}, () => {
  assert.equal(SEAMS_LIVE, true);
  assert.throws(accountLocation, /No checkout account home is bound in this process\./);
});

test("Mac checkout setup and successive Node processes select the same private account", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, async t => {
  const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
  const check = fileURLToPath(new URL("./support/account-process-read.mjs", import.meta.url));
  for (const agent of ["claude-code", "codex", "cursor"]) {
    await t.test(agent, child => {
      const root = mkdtempSync(join(realpathSync.native(tmpdir()), "account child "));
      child.after(() => rmSync(root, { recursive: true, force: true }));
      const p = { agent, root, dir: join(root, "app"), ...macProjectHome(root) };
      assert.notEqual(p.user, userInfo().homedir);
      mkdirSync(p.dir, { mode: 0o700 });
      const history = prepareMacProject(p, bin, ["init", "--agent", agent, "--allow", "write-file", "--expires", "+1d"]);
      assert.equal(history, join(root, "history.jsonl"));
      const env = macAccountEnvironment(p, { ...process.env, ...homeEnv(p.user), IRONTRELLIS_HOME: p.home });
      const read = spawnSync(process.execPath, [check, agent], {
        cwd: p.dir, env, encoding: "utf8", timeout: 60_000,
      });
      assert.ifError(read.error);
      assert.equal(read.status, 0);
      assert.equal(read.stdout, "read account\nread account\n");
      assert.equal(read.stderr, "");
    });
  }
  assert.throws(accountLocation, /No checkout account home is bound in this process\./);
});
