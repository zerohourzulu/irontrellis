// On a Node below the floor the gateway's two commands say so in one sentence and end with 2, before anything loads that such a
// Node cannot load. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const PACKAGE = fileURLToPath(new URL("..", import.meta.url));
const bins = JSON.parse(readFileSync(join(PACKAGE, "package.json"), "utf8")).bin;
/** A Node that says it is another version: what the check reads. The rest of this Node is as it is. */
const as = (version) => ["--import", new URL("data:text/javascript," + encodeURIComponent(`Object.defineProperty(process, "versions", { value: { ...process.versions, node: ${JSON.stringify(version)} } })`)).href];

test("a Node below the floor: the gateway and its operator command say which Node is needed and write nothing", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-floor-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = { ...process.env, ...homeEnv(dir) }, target = join(dir, "case");
  const run = (version, name, args) => spawnSync(process.execPath, [...as(version), join(PACKAGE, bins[name]), ...args], { encoding: "utf8", timeout: 60_000, input: "", env });
  for (const version of ["18.20.8", "20.19.0", "22.17.1"]) for (const [name, args] of [["irontrellis-mcp-gateway", ["setup", target]], ["irontrellis-mcp-gateway", ["--version"]], ["irontrellis-mcp-ops", ["verify", target]]]) {
    const r = run(version, name, args);
    assert.deepEqual([r.status, r.stdout, r.stderr], [2, "", `IronTrellis requires Node 22.18.0 or later. This is Node ${version}.\n`], name + " " + args[0]);
  }
  assert.equal(existsSync(target), false);
  const now = run(process.versions.node, "irontrellis-mcp-gateway", ["setup", target]);
  assert.equal(now.status, 0, now.stderr); assert.equal(existsSync(join(target, "gateway.json")), true);
});

test("the gateway's entry links nothing before the check: no static import, and the command loads after it", () => {
  const text = readFileSync(join(PACKAGE, bins["irontrellis-mcp-gateway"]), "utf8");
  assert.deepEqual([...text.matchAll(/^\s*import\s.*$/gm)], []);
  const load = text.indexOf('await import("../dist/cli.js")');
  assert.ok(text.indexOf("process.exit(2)") > 0 && load > text.indexOf("process.exit(2)"));
});
