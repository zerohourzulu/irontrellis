// Builder rows beside init-reserved-policies.test.mjs: a reserved policy name that is a link, a folder or cannot be examined.
// Nothing at the name is ever read or followed: what stands there stops the setup, whatever it is, and nothing is created.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { claudeCode, init } from "../dist/index.js";
import { projectSiblingProblem } from "../dist/setup.js";

const skip = process.platform !== "darwin" && process.platform !== "linux" ? "the reserved names stop setup on macOS and Linux only" : false;
const NAMES = ["irontrellis-hook.claude-code.json", "irontrellis-hook.codex.json", "irontrellis-hook.cursor.json"];

function place(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-reserved-r-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project"), aside = join(root, "aside");
  mkdirSync(project, { mode: 0o700 }); mkdirSync(aside, { mode: 0o700 });
  const input = { project, stateHome: join(root, "state"), protocol: claudeCode, force: false, allow: ["write-file"], expiresAt: Date.now() + 86_400_000, now: Date.now };
  return { root, project, aside, input };
}
const names = (file) => (error) => { assert.ok(error.message.includes(JSON.stringify(file)), error.message); assert.match(error.message, /Nothing was created for this project[.]/); return true; };

for (const name of NAMES) for (const [what, put] of [
  ["a link to nothing", (p, file) => symlinkSync(join(p.aside, "absent"), file)],
  ["a link to a policy elsewhere", (p, file) => { writeFileSync(join(p.aside, "policy.json"), "{}\n"); symlinkSync(join(p.aside, "policy.json"), file); }],
  ["a link to itself", (p, file) => symlinkSync(name, file)],
  ["a folder", (p, file) => mkdirSync(file)],
  ["a file nobody may read", (p, file) => { writeFileSync(file, "{}\n"); chmodSync(file, 0o000); }],
]) {
  test("init stops at " + name + " when it is " + what + ", with and without --force", { skip }, async (t) => {
    const p = place(t), file = join(p.project, name);
    put(p, file);
    const before = lstatSync(file, { bigint: true }), aside = readdirSync(p.aside);
    for (const force of [false, true]) await assert.rejects(init({ ...p.input, force }), names(file));
    assert.equal(existsSync(p.input.stateHome), false, "no history and no key");
    assert.deepEqual(readdirSync(p.project), [name]);
    const now = lstatSync(file, { bigint: true });
    assert.deepEqual([now.ino, now.mode, now.mtimeNs], [before.ino, before.mode, before.mtimeNs], "what stood there is untouched");
    assert.deepEqual(readdirSync(p.aside), aside);
  });
}

test("a project folder whose names cannot be examined stops, and the first reserved name is named", { skip: skip || (process.getuid?.() === 0 ? "root examines every folder" : false) }, (t) => {
  const p = place(t);
  chmodSync(p.project, 0o600);
  try { assert.ok(projectSiblingProblem(p.project)?.startsWith(JSON.stringify(join(p.project, NAMES[0])) + " cannot be examined. Nothing was created")); }
  finally { chmodSync(p.project, 0o700); }
  assert.equal(projectSiblingProblem(p.project), undefined, "control: the same folder, examined");
});

test("names near the reserved ones do not stop init", { skip }, async (t) => {
  const p = place(t), near = ["irontrellis-hook.other.json", "irontrellis-hook.codex.json.bak", "irontrellis-hook-codex.json", "xirontrellis-hook.codex.json"];
  for (const name of near) writeFileSync(join(p.project, name), "{}\n");
  const made = await init(p.input);
  assert.equal(made.configFile, join(p.project, "irontrellis-hook.json"));
  for (const name of near) assert.equal(readFileSync(join(p.project, name), "utf8"), "{}\n");
});

test("a reserved name in a parent folder does not stop the setup of a project below it", { skip }, async (t) => {
  const p = place(t);
  writeFileSync(join(p.root, NAMES[1]), "{}\n");
  assert.equal((await init(p.input)).configFile, join(p.project, "irontrellis-hook.json"));
});
