import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { singleGrantResource } from "../dist/argv.js";

test("the suggested grant must name one complete project resource", () => {
  for (const project of ["My Project", "O'Brien", "東京", "東京，京都", " 🪴 garden"]) {
    assert.equal(singleGrantResource("repo:/work/" + project), true, project);
  }
  for (const project of ["Santa Cruz, CA", "Research ", "Studio\u00a0", "East,West/Design"]) {
    assert.equal(singleGrantResource("repo:/work/" + project), false, project);
  }
});

test("grant suggestions count the prefix, Unicode code points and UTF-8 bytes", () => {
  const prefix = "repo:/work/";
  const atChars = prefix.padEnd(127, "a") + "🪴";
  assert.equal(singleGrantResource(atChars), true);
  assert.equal(singleGrantResource(atChars + "b"), false);
  const atBoth = prefix.padEnd(64, "b") + "東".repeat(64);
  assert.equal([...atBoth].length, 128);
  assert.equal(Buffer.byteLength(atBoth), 256);
  assert.equal(singleGrantResource(atBoth), true);
  const overBytes = atBoth.slice(0, -1) + "🪴";
  assert.equal([...overBytes].length, 128);
  assert.equal(Buffer.byteLength(overBytes), 257);
  assert.equal(singleGrantResource(overBytes), false);
});

test("init leaves out a grant suggestion for a comma in the project name", t => {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-grant-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "Santa Cruz, CA"), home = join(root, "home"), state = join(root, "state");
  for (const dir of [project, home, state]) mkdirSync(dir, { mode: 0o700 });
  const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [bin, "init", "--agent", "cursor"], {
    cwd: project, encoding: "utf8",
    env: withTestCondition({ HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, TMPDIR: root, TEMP: root, TMP: root,
      ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : {}) }),
  });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /No grant command shown\./);
  assert.doesNotMatch(result.stdout, / grant <id> /);
  assert.match(result.stdout, /irontrellis-hook install cursor/);
});
