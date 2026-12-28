// MR-485 item 3 (Astra at 2112a0b5): hooks route.ts choiceProtection (the unconfigured route, file tools) compared lexical
// spellings when where a path leads was unknown (realpathLoose and physicalPath give the path as written). An unknown resolution now
// refuses UNCHECKABLE_INPUT. Red at 2112a0b5: a Write whose path could not be resolved was allowed.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
const { tracked } = await import("./support/tmp.mjs");
const { choiceProtection } = await import("../dist/route.js");

function world(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr485-choice-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const state = join(dir, "state"), project = join(dir, "project");
  fs.mkdirSync(state, { recursive: true }); fs.mkdirSync(join(project, "a", "b"), { recursive: true });
  return { dir, state, project, env: { IRONTRELLIS_HOME: state } };
}
/** Every look at `at` and below fails (`code`): where a path through it leads is unknown. */
function looksFail(t, at, code) {
  const realS = fs.statSync, realL = fs.lstatSync, a = resolve(at);
  const hit = (p) => typeof p === "string" && (resolve(p) === a || resolve(p).startsWith(a + sep));
  const fail = (p, sc) => Object.assign(new Error(code + ": stand-in, " + sc + " '" + p + "'"), { code, syscall: sc, path: p });
  fs.statSync = function (p, ...rest) { if (hit(p)) throw fail(p, "stat"); return realS.call(this, p, ...rest); };
  fs.lstatSync = function (p, ...rest) { if (hit(p)) throw fail(p, "lstat"); return realL.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.statSync = realS; fs.lstatSync = realL; syncBuiltinESMExports(); });
}

for (const code of ["EACCES", "EPERM"]) {
  test(`MR-485 item 3, ${code}: a file-tool path whose resolution is unknown is refused UNCHECKABLE_INPUT, never compared lexically`, (t) => {
    const w = world(t);
    looksFail(t, join(w.project, "a"), code);
    const why = choiceProtection(w.env, "Write", { file_path: join(w.project, "a", "b", "x.json"), content: "{}" }, w.project);
    assert.match(why ?? "", /could not be resolved on this computer.*\(UNCHECKABLE_INPUT\)$/, "refused (2112a0b5: allowed: " + why + ")");
  });
}

test("MR-485 item 3 controls: an ordinary path is not refused; the route choice file itself is refused as before", (t) => {
  const w = world(t);
  assert.equal(choiceProtection(w.env, "Write", { file_path: join(w.project, "a", "b", "x.json"), content: "{}" }, w.project), undefined);
  assert.match(choiceProtection(w.env, "Write", { file_path: join(w.state, "route-choices.json"), content: "{}" }, w.project) ?? "", /route choice is the user's/);
});
