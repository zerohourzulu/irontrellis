// On a Node below the floor the evidence server's commands say so in one sentence and end with 2, before anything loads that such
// a Node cannot load; on this Node they work as before. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ownHomeEnv } from "./support/home.mjs";
import { tracked } from "./support/tmp.mjs";

const PACKAGE = fileURLToPath(new URL("..", import.meta.url));
const bins = JSON.parse(readFileSync(join(PACKAGE, "package.json"), "utf8")).bin;
/** A Node that says it is another version: what the check reads. The rest of this Node is as it is. */
const as = (version) => ["--import", new URL("data:text/javascript," + encodeURIComponent(`Object.defineProperty(process, "versions", { value: { ...process.versions, node: ${JSON.stringify(version)} } })`)).href];

test("a Node below the floor: every command of the evidence server says which Node is needed and writes nothing", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "ite-floor-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = ownHomeEnv(), target = join(dir, "case");
  const run = (version, name, args) => spawnSync(process.execPath, [...as(version), join(PACKAGE, bins[name]), ...args], { encoding: "utf8", timeout: 60_000, input: "", env });
  assert.deepEqual(Object.keys(bins).sort(), ["irontrellis-evidence", "irontrellis-evidence-demo", "irontrellis-evidence-setup", "irontrellis-mcp"]);
  for (const version of ["18.20.8", "22.17.1"]) for (const name of Object.keys(bins)) {
    const r = run(version, name, [target]);
    assert.deepEqual([r.status, r.stdout, r.stderr], [2, "", `IronTrellis requires Node 22.18.0 or later. This is Node ${version}.\n`], name);
  }
  assert.equal(existsSync(target), false); assert.equal(existsSync(env.IRONTRELLIS_HOME), false);
  const now = process.versions.node, setup = run(now, "irontrellis-evidence-setup", [target]);
  assert.equal(setup.status, 0, setup.stderr); assert.equal(existsSync(join(target, "gateway.json")), true);
  const demo = run(now, "irontrellis-evidence-demo", [join(target, "gateway.json")]);
  assert.equal(demo.status, 0, demo.stderr); assert.match(demo.stdout, /RECORDED[\s\S]*RECONCILIATION_ONLY/);
  for (const name of ["irontrellis-evidence", "irontrellis-mcp"]) {
    const version = run(now, name, ["--version"]); assert.equal(version.status, 0, version.stderr); assert.match(version.stdout, /^irontrellis-evidence \d/);
    const refused = run(now, name, ["--config", join(dir, "none.json")]); assert.equal(refused.status, 2); assert.equal(JSON.parse(refused.stderr).status, "REFUSED"); assert.match(refused.stderr, /"reason":"GATEWAY_CONFIGURATION_UNAVAILABLE"/, name); assert.equal(refused.stdout, "");
  }
});

test("the entries link nothing before the check: no static import, and the command loads after it", () => {
  for (const file of new Set(Object.values(bins))) {
    const text = readFileSync(join(PACKAGE, file), "utf8");
    assert.deepEqual([...text.matchAll(/^\s*import\s.*$/gm)], [], file);
    const load = text.indexOf("await import("); assert.ok(text.indexOf("process.exit(2)") > 0 && load > text.indexOf("process.exit(2)"), file);
  }
});
