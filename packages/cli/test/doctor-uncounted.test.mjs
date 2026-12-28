// The doctor names a limit on the number of calls that the coding-agent hook never uses up. A warning: exit status 0.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createLocalDomain, createLocalOwner } from "@ramex-labs/irontrellis";
import { scratchDir } from "../../core/test/helpers/ssh-agent.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));

test("doctor warns about a grant with a number of uses that reaches the hook's agent, and is silent without one", async (t) => {
  const dir = scratchDir(t, "itdoc-"), project = join(dir, "project"), home = join(dir, "home"), history = join(dir, "h.jsonl"), config = join(project, "irontrellis-hook.json");
  for (const d of [project, home]) mkdirSync(d, { mode: 0o700 });
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "ops", controller: "operator", now: Date.now, witness: false });
  await owner.createAgent({ id: "bot" });
  const grant = (id, more) => owner.grant({ id, to: "bot", actions: ["write-file"], resources: ["repo:x"], expiresAt: Date.now() + 3_600_000, ...more });
  await grant("grant:plain", {});
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history, agentId: "bot", policy: { sideEffecting: [{ tool: "Write", action: "write-file", resource: "repo:x" }], readOnly: [] } }));
  const doctor = () => {
    const r = spawnSync(process.execPath, [BIN, "doctor", history, "--json", "--offline", "--hook-config", config], { cwd: project, encoding: "utf8", timeout: 120_000, env: { ...process.env, HOME: home, IRONTRELLIS_HOME: join(home, "state"), IRONTRELLIS_HOOK_CONFIG: "", NO_COLOR: "1" } });
    const report = JSON.parse(r.stdout);
    return { code: r.status, fails: report.findings.filter((f) => f.level === "FAIL"), hit: report.findings.filter((f) => f.code === "HOOKS_LIMIT_NOT_COUNTED") };
  };
  const before = doctor();
  assert.deepEqual(before.hit, []);
  await grant("grant:once", { maxTransactions: 1 });
  owner.close();
  const after = doctor();
  assert.equal(after.hit.length, 1);
  assert.equal(after.hit[0].level, "WARN");
  assert.match(after.hit[0].message, /The hook doesn't count calls, so these limits count no hook call: grant grant:once \(max transactions 1\)\.$/);
  assert.match(after.hit[0].fix, /use the gateway, .* or give a grant that ends soon\. A grant with --max-amount never allows a tool call\./);
  assert.deepEqual([after.code, after.fails], [before.code, before.fails], "a warning alone does not change the exit status");
});
