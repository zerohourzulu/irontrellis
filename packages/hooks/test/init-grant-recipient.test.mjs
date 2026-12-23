import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { singleGrantResource } from "../dist/argv.js";

const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));

for (const [agent, recipient] of [
  ["--help", "--to=--help"],
  ["--team one", "'--to=--team one'"],
  ["team one", "--to 'team one'"],
]) {
  test(`init prints a grant for agent ${agent}`, t => {
    const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-g-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const project = join(root, "p"), home = join(root, "home"), state = join(root, "state");
    if (!singleGrantResource("repo:" + project)) return t.skip("The temporary directory cannot be named in a grant example");
    for (const path of [project, home, state]) mkdirSync(path, { mode: 0o700 });
    const result = spawnSync(process.execPath, [bin, "init", "--agent", "cursor", "--agent-id=" + agent], {
      cwd: project, encoding: "utf8",
      env: withTestCondition({ HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, TMPDIR: root, TEMP: root, TMP: root,
        ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : {}) }),
    });
    assert.equal(result.status, 0);
    const grants = result.stdout.split("\n").filter(line => line.includes(" grant <id> "));
    assert.equal(grants.length, 1);
    assert.ok(grants[0].includes(` grant <id> ${recipient} --actions write-file `));
  });
}
