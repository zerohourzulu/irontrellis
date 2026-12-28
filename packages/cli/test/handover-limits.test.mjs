// `succeed` and `handover` say that a budget or a grant limit that names the old agent does not limit its successor, and only when there is one.
// Build first (pnpm -r build).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { createLocalDomain, createLocalOwner } from "../../core/dist/index.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv, isolateHome } from "./support/home-env.mjs";
isolateHome();
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), SAID = "A budget or grant limit that names the old agent does not limit a successor that it does not name: set it again before the successor starts work.";
/** bea holds the role; `limit` is a further command, or none. */
async function place(...limit) {
  const dir = tracked(fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "it-limits-")))), historyFile = join(dir, "h.jsonl"), env = { ...process.env, ...homeEnv(join(dir, "home")), NO_COLOR: "1" };
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now });
  for (const id of ["bea", "alex"]) await owner.createAgent({ id }); await owner.createRole({ id: "reviewer" }); await owner.declareSuccession({ id: "rule", from: "bea", to: "alex", role: "reviewer" }); await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 }); owner.close();
  const run = (...args) => { const r = spawnSync(process.execPath, [BIN, "--history", historyFile, ...args], { encoding: "utf8", env, timeout: 120_000 }); assert.equal(r.status, 0, r.stdout + r.stderr); return r.stdout; };
  if (limit.length !== 0) run(...limit);
  return run;
}
const SUCCEED = ["succeed", "h1", "--rule", "rule", "--from", "bea", "--from-tenure", "shift:1", "--to", "alex", "--to-tenure", "shift:2", "--role", "reviewer", "--number", "2"], BY_NAME = ["budget", "declare", "b", "--count-cap", "1", "--actors"];

test("succeed says it, in text and with --json, when a budget names the old agent; not for one that names both agents or the role", { timeout: 300_000 }, async () => {
  assert.ok((await place(...BY_NAME, "bea"))(...SUCCEED).includes(SAID)); assert.equal(JSON.parse((await place(...BY_NAME, "bea"))(...SUCCEED, "--json")).limitNote, SAID);
  for (const other of [[...BY_NAME, "bea,alex"], ["budget", "declare", "b", "--count-cap", "1", "--roles", "reviewer"]]) { const said = JSON.parse((await place(...other))(...SUCCEED, "--json")); assert.equal(said.status, "HANDOVER_RECORDED"); assert.ok(!("limitNote" in said)); }
});
test("the handover report says it, in text and with --json, when a budget or the limit of a live grant names the agent; else not", { timeout: 300_000 }, async () => {
  const grant = ["grant", "g", "--to", "bea", "--actions", "read", "--resources", "desk:read", "--expires", "+7d"];
  for (const limit of [[...BY_NAME, "bea"], [...grant, "--max-transactions", "3"]]) { const run = await place(...limit); assert.ok(run("handover", "bea").includes(SAID), limit.join(" ")); assert.equal(JSON.parse(run("handover", "bea", "--json")).limitNote, SAID); assert.ok(!run("handover", "alex").includes(SAID)); }
  assert.ok((await place(...BY_NAME, "bea,alex"))("handover", "bea").includes(SAID), "true for a budget that names both: the report knows no successor");
  const plain = await place(...grant); assert.ok(!plain("handover", "bea").includes(SAID)); assert.ok(!("limitNote" in JSON.parse(plain("handover", "bea", "--json"))));
});
