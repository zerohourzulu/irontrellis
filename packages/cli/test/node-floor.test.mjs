// On a Node below the floor the command says so in one sentence and ends, before anything loads that such a Node cannot load; it
// used to end in a stack trace about node:crypto. The floor is one number everywhere. Build first (pnpm -r build).
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as start from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";
isolateHome();

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const packages = (path) => readFileSync(new URL("../../" + path, import.meta.url), "utf8");
/** A Node that says it is another version: what the check reads. The rest of this Node is as it is. */
const as = (version) => ["--import", new URL("data:text/javascript," + encodeURIComponent(`Object.defineProperty(process, "versions", { value: { ...process.versions, node: ${JSON.stringify(version)} } })`)).href];

test("a Node below the floor: demo, init and --version say which Node is needed, exit 1, and write nothing", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-floor-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const version of ["18.20.8", "20.19.0", "22.17.1"]) for (const args of [["demo"], ["init", "--history", join(dir, "h.jsonl")], ["--version"]]) {
    const r = spawnSyncBounded(process.execPath, [...as(version), BIN, ...args], { encoding: "utf8", cwd: dir }, 60_000);
    assert.deepEqual([r.status, r.stdout, r.stderr], [1, "", `IronTrellis requires Node 22.18.0 or later. This is Node ${version}.\n`], args[0]);
  }
  assert.equal(existsSync(join(dir, "h.jsonl")), false);
  for (const version of ["22.18.0", "24.0.0"]) assert.equal(spawnSyncBounded(process.execPath, [...as(version), BIN, "--version"], { encoding: "utf8", cwd: dir }, 60_000).status, 0, version);
});

test("the floor is the same number in the check, in the hook's, the gateway's and the evidence server's entries and in every package's engines", () => {
  const { NODE_FLOOR, nodeTooOld } = start;
  assert.equal(NODE_FLOOR, "22.18.0");
  assert.deepEqual(["21.9.9", "22.17.9", "22.18.0", "23.0.0"].map((v) => nodeTooOld(v) === undefined), [false, false, true, true]);
  for (const entry of ["hooks/bin/irontrellis-hook.mjs", "hooks/bin/irontrellis-hook-client.mjs", "mcp-gateway/bin/irontrellis-mcp-gateway.mjs",
    "mcp-evidence/bin/irontrellis-evidence.mjs", "mcp-evidence/bin/irontrellis-evidence-setup.mjs", "mcp-evidence/bin/irontrellis-evidence-demo.mjs"]) assert.ok(packages(entry).includes(`IronTrellis requires Node ${NODE_FLOOR} or later.`), entry);
  for (const name of ["cli", "core", "hooks", "mcp-gateway", "mcp-evidence"]) assert.equal(JSON.parse(packages(name + "/package.json")).engines.node, ">=" + NODE_FLOOR, name);
});
