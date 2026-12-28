import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { claudeCode, init } from "../dist/index.js";

const skip = process.platform !== "darwin" && process.platform !== "linux";
function inputs(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-reserved-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project");
  mkdirSync(project, { mode: 0o700 });
  return {
    project, stateHome: join(root, "state"), protocol: claudeCode, force: false,
    allow: ["write-file"], expiresAt: Date.now() + 86_400_000, now: Date.now,
  };
}

function stopped(file) {
  return error => {
    assert.ok(error.message.includes(file), error.message);
    assert.match(error.message, /nothing was created/i);
    assert.match(error.message, /irontrellis doctor/);
    return true;
  };
}

for (const name of ["irontrellis-hook.json", "irontrellis-hook.claude-code.json", "irontrellis-hook.codex.json", "irontrellis-hook.cursor.json"]) {
  test(`init leaves an existing checkout with ${name} alone`, { skip }, async t => {
    const input = inputs(t), file = join(input.project, name);
    writeFileSync(file, "{}\n", { flag: "wx" });
    for (const force of name === "irontrellis-hook.json" ? [false] : [false, true]) {
      await assert.rejects(init({ ...input, force }), stopped(file));
      assert.equal(existsSync(input.stateHome), false);
      assert.deepEqual(readdirSync(input.project), [name]);
      assert.equal(readFileSync(file, "utf8"), "{}\n");
    }
  });
}

test("a second preparation checks reserved names before adding a grant", { skip }, async t => {
  const input = inputs(t);
  const first = await init({ ...input, allow: [] });
  const original = readFileSync(first.configFile), history = readFileSync(first.history);
  const file = join(input.project, "irontrellis-hook.codex.json");
  writeFileSync(file, "{}\n", { flag: "wx" });
  await assert.rejects(init({ ...input, force: true }), stopped(file));
  assert.deepEqual(readFileSync(first.configFile), original);
  assert.deepEqual(readFileSync(first.history), history);
  assert.equal(readFileSync(file, "utf8"), "{}\n");
});
