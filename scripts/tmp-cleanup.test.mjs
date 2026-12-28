// Every copy of the tests' temp folder helper keeps a registered folder until the last test of the file has run, also when the file has
// an `await` at its top level, then removes it, a read-only one too; and a folder it cannot remove makes the file red.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const packages = fileURLToPath(new URL("../packages/", import.meta.url));
const copies = readdirSync(packages).map((name) => join(packages, name, "test/support/tmp.mjs")).filter((path) => existsSync(path));

test("the temp folder helper keeps each folder to the end of its file, then removes it", () => {
  assert.ok(copies.length >= 10, "the copies are found");
  const root = realpathSync(mkdtempSync(join(tmpdir(), "it-tmp-cleanup-")));
  const { NODE_TEST_CONTEXT: _context, ...env } = process.env, runner = fileURLToPath(new URL("with-tmp-guard.mjs", import.meta.url));
  const run = (body, helper) => {
    writeFileSync(join(root, "one.test.mjs"), `import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { join } from "node:path";
import { tracked } from ${JSON.stringify(pathToFileURL(helper).href)};
const made = tracked(fs.mkdtempSync(${JSON.stringify(join(root, "made-"))}));
${body}`);
    const child = spawnSync(process.execPath, [runner, "--test", "--test-reporter=tap", join(root, "one.test.mjs")], { encoding: "utf8", timeout: 60_000, env });
    return { ...child, left: readdirSync(root).filter((name) => name.startsWith("made-")) };
  };
  try {
    for (const helper of copies) {
      const late = run(`test("early", () => {});
await new Promise((done) => setTimeout(done, 50));
test("late", () => { fs.mkdirSync(join(made, "in")); fs.writeFileSync(join(made, "in", "file"), "x"); fs.chmodSync(join(made, "in"), 0o500); });
`, helper);
      assert.equal(late.status, 0, `${helper}\n${late.stdout}`);
      assert.match(late.stdout, /^# pass 2$/m, helper);
      assert.deepEqual(late.left, [], helper);
    }
    const kept = run(`test("a folder that stays", () => { tracked("\\0"); });
`, copies[0]);
    assert.notEqual(kept.status, 0, "a folder that cannot be removed is reported");
  } finally { rmSync(root, { recursive: true, force: true }); }
});
