// Builder row for MR-580 addendum 2 and MR-581 M4 (addenda 47 and 64): Hooks refuses a configuration whose owner, controller,
// agent, role or connector agent has a name with a prefix reserved for generated IDs (grant-sha256: or tenure-sha256:), with
// its reason. Five kinds times two prefixes, ten cases, each a test of its own. The history is clean: a project made by
// irontrellis-hook init with ordinary names; only the one field of irontrellis-hook.json is changed.
// Each case is refused at three places, with the same reason:
//   - the file loader every hook entry uses (src/config.ts loadConfigFile): HookConfigError, code CONFIG_INVALID, the exact text;
//   - the validator on the parsed document (validateConfig), the exact text;
//   - an operator command through the bin that loads the project's configuration (irontrellis-hook check): exit 1, the reason
//     on stderr with its code, nothing on stdout, and the configured name is not printed.
// The history is byte for byte as before. The refused command leaves one operator record of the refusal in the state folder
// (as any refused operator command does); nothing else is added there, and no file there carries the configured name. The contrast in each case: the same
// document with the prefix taken off the one name loads, and the same command gives a decision.
// Astra's init-identifiers.test.mjs holds the ordinary row (one test, a pattern match on the validator); doctor's side of this
// row is packages/cli/test/m5-builder-doctor.test.mjs. Build first: the rows import dist/.
import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { HookConfigError, loadConfigFile, validateConfig } from "../dist/config.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
const REASON = "reserved identifier prefix in a hook identity";
const KINDS = [
  ["owner", (raw, value) => ({ ...raw, owner: value }), (config) => config.owner],
  ["controller", (raw, value) => ({ ...raw, controller: value }), (config) => config.controller],
  ["agent", (raw, value) => ({ ...raw, agentId: value }), (config) => config.agentId],
  ["role", (raw, value) => ({ ...raw, roleId: value }), (config) => config.roleId],
  ["connector agent", (raw, value) => ({ ...raw, connector: { agentId: value } }), (config) => config.connector?.agentId],
];
const PREFIXES = ["grant-sha256:", "tenure-sha256:"];

/** A project made by init (ordinary names, a clean history), in folders of this test's own. */
function project(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "m5-config-names-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "app"), state = join(root, "state");
  mkdirSync(dir); mkdirSync(state);
  const env = withTestCondition({ PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(root), NO_COLOR: "1", IRONTRELLIS_HOME: state });
  const run = (words) => spawnSync(process.execPath, [BIN, ...words], { cwd: dir, env, encoding: "utf8", timeout: 60_000 });
  const made = run(["init", "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"]);
  assert.equal(made.status, 0, made.stderr);
  const file = join(dir, "irontrellis-hook.json");
  const raw = JSON.parse(readFileSync(file, "utf8"));
  const history = resolve(dir, raw.history);
  const tree = (folder) => readdirSync(folder, { recursive: true }).map(String).sort().map((name) => { const s = statSync(join(folder, name)); return [name, s.isFile() ? readFileSync(join(folder, name)).toString("base64") : "dir"]; });
  return { dir, state, file, raw, history, run, tree };
}

for (const [kind, put, read] of KINDS) {
  for (const prefix of PREFIXES) {
    test("Hooks refuses a configuration whose " + kind + " name starts with " + prefix + " (MR-580 addendum 2, MR-581 M4): the loader, the validator and an operator command each give the reason, and nothing is written", (t) => {
      const p = project(t);
      const ordinary = "m5name-" + kind.replace(" ", "-"), reserved = prefix + ordinary;
      assert.doesNotMatch(readFileSync(p.history, "utf8"), /grant-sha256:|tenure-sha256:/, "the premise: a clean history, no reserved-prefix name in it");
      // The contrast first: the ordinary name in this field loads and the command decides.
      writeFileSync(p.file, JSON.stringify(put(p.raw, ordinary), null, 2) + "\n");
      assert.equal(read(loadConfigFile(p.file)), ordinary, "contrast: the same document with the ordinary name loads, and the field is read");
      const stateBefore = p.tree(p.state), historyBefore = readFileSync(p.history);
      // The reserved name.
      const document = put(p.raw, reserved);
      writeFileSync(p.file, JSON.stringify(document, null, 2) + "\n");
      assert.throws(() => loadConfigFile(p.file), (error) => {
        assert.ok(error instanceof HookConfigError, "a HookConfigError: " + String(error));
        assert.equal(error.code, "CONFIG_INVALID");
        assert.equal(error.message, p.file + ": " + REASON, "the loader's reason, whole");
        assert.ok(!error.message.includes(reserved), "the reason does not carry the name");
        return true;
      });
      assert.throws(() => validateConfig(document, p.file), (error) => {
        assert.ok(error instanceof HookConfigError);
        assert.equal(error.message, REASON, "the validator's reason, whole");
        return true;
      });
      const refused = p.run(["check", "claude-code", "Bash", "--input", JSON.stringify({ command: "ls" })]);
      assert.deepEqual([refused.status, refused.stdout], [1, ""], "the operator command is refused: exit 1 and no decision on stdout: " + refused.stderr);
      assert.ok(refused.stderr.startsWith("irontrellis-hook: " + p.file + ": " + REASON + ". [CONFIG_INVALID] Nothing was changed."), "the command gives the reason and its code: " + refused.stderr);
      assert.ok(!refused.stderr.includes(reserved) && !/grant-sha256:[a-z0-9]|tenure-sha256:[a-z0-9]/.test(refused.stderr), "the command does not print the configured name: " + refused.stderr);
      assert.ok(readFileSync(p.history).equals(historyBefore), "the history is byte for byte as before");
      const stateAfter = p.tree(p.state);
      const added = stateAfter.filter(([name]) => !stateBefore.some(([had]) => had === name)).map(([name]) => name);
      assert.ok(added.every((name) => name === "operator-records" || name.startsWith("operator-records/") || name.startsWith("operator-records\\")), "the only additions to the state folder are the operator records of the refusal: " + JSON.stringify(added));
      for (const [name, bytes] of stateBefore) if (!name.startsWith("operator-records")) assert.deepEqual(stateAfter.find(([had]) => had === name), [name, bytes], "the state file " + name + " is as before");
      for (const [name, bytes] of stateAfter) if (bytes !== "dir") assert.ok(!Buffer.from(bytes, "base64").includes(reserved), "the state file " + name + " does not carry the configured name");
    });
  }
}
