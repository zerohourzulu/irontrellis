import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { hookHeapRaisePlan } from "../dist/start-plan.js";

const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));

for (const layout of ["default", "external", "nested"]) {
  test(`init checks the project directory before preparing a ${layout} history`, t => {
    const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-dir-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const home = join(root, "home"), state = join(root, "state");
    for (const dir of [home, state]) mkdirSync(dir, { mode: 0o700 });
    const env = withTestCondition({ HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, TMPDIR: root, TEMP: root, TMP: root });
    const history = layout === "default" ? [] : ["--history", layout === "external" ? join(state, "first.jsonl") : "local/first.jsonl"];
    for (const kind of ["missing", "file"]) {
      const project = join(root, kind);
      if (kind === "file") writeFileSync(project, "project name\n", { flag: "wx" });
      const args = ["init", "--agent", "claude-code", "--dir", project, "--allow", "write-file", ...history, "--json"];
      const plan = hookHeapRaisePlan(args, env, root);
      assert.equal(existsSync(plan.historyPath), false);
      const result = spawnSync(process.execPath, [bin, ...args], { env, cwd: root, encoding: "utf8" });
      assert.equal(result.status, 1);
      assert.equal(result.stdout, "");
      assert.match(result.stderr, /init needs an existing project directory\. Create the directory first or select one with --dir\./);
      assert.equal(existsSync(project), kind === "file");
      assert.equal(existsSync(plan.historyPath), false);
      assert.equal(existsSync(join(state, "projects")), false);
    }
  });
}
