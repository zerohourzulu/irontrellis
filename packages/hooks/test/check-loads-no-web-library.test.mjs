// An ordinary check asks no witness and no Vault, so it does not load Node's web library (node:http, node:https). Loading it took
// 22 to 29 ms of each call. Core's witness client and Vault signer fetch it when they send a request; their own tests cover that
// they answer and refuse as before (core test/witness-transport-retry, witness-client and custody-vault).
import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const WEB = ["NativeModule http", "NativeModule https"];

test("an ordinary check answers without loading node:http or node:https", (t) => {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-noweb-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), project = join(root, "project"), report = join(root, "loaded.json");
  for (const p of [home, project]) mkdirSync(p, { mode: 0o700 });
  // At its end the process writes which of the two it has loaded. The control loads both itself, which shows that the names are right.
  const noted = (name, imports) => { writeFileSync(join(root, name), `${imports}import { writeFileSync } from "node:fs";
process.once("exit", () => writeFileSync(${JSON.stringify(report)}, JSON.stringify(process.moduleLoadList.filter((m) => ${JSON.stringify(WEB)}.includes(m)).sort())));
`); return join(root, name); };
  const env = withTestCondition({ HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: join(root, "state"), TMPDIR: root, TEMP: root, TMP: root });
  const run = (options, args) => {
    const child = spawnSync(process.execPath, [...options, bin, ...args], { cwd: project, env, encoding: "utf8" });
    assert.ifError(child.error);
    return child;
  };
  assert.equal(run([], ["init", "--dir", project, "--agent", "claude-code", "--json"]).status, 0);
  for (const [name, imports, loaded] of [["note.mjs", "", []], ["control.mjs", 'import "node:http"; import "node:https"; ', WEB]]) {
    const check = run(["--import", pathToFileURL(noted(name, imports)).href], ["check", "claude-code", "Write", "--dir", project, "--json"]);
    assert.equal(JSON.parse(check.stdout).verdict, "deny", "the check read the history and decided");
    assert.deepEqual(JSON.parse(readFileSync(report, "utf8")), loaded, name);
  }
});
