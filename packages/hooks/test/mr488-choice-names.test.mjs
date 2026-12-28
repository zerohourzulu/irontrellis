// MR-488 item 2 (Astra at 4a5722c1): hooks route.ts choiceProtection (the unconfigured route). The protected names' (the route choice
// file's and the plugin runtime pin's) spellings now come from the SAME checked results the decision uses, and a protected name whose
// resolution is refused refuses in BOTH branches. Red at 4a5722c1: the shell branch compared command text with fallback spellings
// and never checked that the names resolved (the call went through). The file-tool branch already refused there (MR-485 item 3):
// its arm is a guard, green at 4a5722c1, named.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
const { tracked } = await import("./support/tmp.mjs");
const { choiceProtection } = await import("../dist/route.js");

function world(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr488-names-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const state = join(dir, "state"), project = join(dir, "project");
  fs.mkdirSync(state, { recursive: true }); fs.mkdirSync(project, { recursive: true });
  return { dir, state, project, env: { IRONTRELLIS_HOME: state } };
}
/** Every look at `at` and below fails (`code`): where the protected names lead is unknown. */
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
  test(`MR-488 item 2, ${code}, the SHELL branch: the protected names cannot be resolved: the command is refused UNCHECKABLE_INPUT`, (t) => {
    const w = world(t);
    looksFail(t, w.state, code);
    const why = choiceProtection(w.env, "Bash", { command: "ls -la" }, w.project);
    assert.match(why ?? "", /route choice and setup files could not be resolved on this computer.*\(UNCHECKABLE_INPUT\)$/, "refused (4a5722c1: " + why + ")");
  });
  test(`MR-488 item 2, ${code}, the FILE-TOOL branch (a guard, green at 4a5722c1): the protected names cannot be resolved: refused UNCHECKABLE_INPUT`, (t) => {
    const w = world(t);
    looksFail(t, w.state, code);
    assert.match(choiceProtection(w.env, "Write", { file_path: join(w.project, "x.txt"), content: "x" }, w.project) ?? "", /\(UNCHECKABLE_INPUT\)$/);
  });
}

test("MR-488 item 2 controls: an ordinary shell command and file write are not refused; the route choice file is refused by name and by path in both branches", (t) => {
  const w = world(t);
  assert.equal(choiceProtection(w.env, "Bash", { command: "ls -la" }, w.project), undefined);
  assert.equal(choiceProtection(w.env, "Write", { file_path: join(w.project, "x.txt"), content: "x" }, w.project), undefined);
  assert.match(choiceProtection(w.env, "Bash", { command: "cat > " + join(w.state, "route-choices.json") }, w.project) ?? "", /route choice is the user's/);
  assert.match(choiceProtection(w.env, "Write", { file_path: join(w.state, "route-choices.json"), content: "{}" }, w.project) ?? "", /route choice is the user's/);
});
