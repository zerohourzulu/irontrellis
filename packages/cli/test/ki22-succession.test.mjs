// Known issue 22: `status` and `verify` show a succession in progress (its retire step written, its transfer not), in
// JSON (successionsInProgress) and as a line in the human output; nothing once it completes.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const core = await import("@ramex-labs/irontrellis");
const run = (args, json = true) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args, ...(json ? ["--json"] : [])], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } }, 60_000);
  return { code: r.status, value: json ? JSON.parse(r.stdout) : undefined, stdout: r.stdout, stderr: r.stderr };
};
const SUCC = { id: "h:1", rule: "rule:1", fromAgent: "bea", fromTenure: "shift:1", toAgent: "cal", toTenure: "shift:2", role: "reviewer", number: 2 };

test("KI 22: status and verify show a succession in progress (JSON and text), and nothing once succeed resumes and completes it", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-ki22-cli-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  // Two owner keys and a 2-of-2 policy (the authorizer is only called when one signature is not enough).
  const o1 = core.createOwnerKeyFile(core.ownerKeyPathFor(history), "owner:1");
  const o2 = core.createOwnerKeyFile(join(dir, "second.owner-key.json"), "owner:2");
  let tick = Date.now();
  const now = () => (tick = Math.max(tick + 1, Date.now()));
  const domain = core.createLocalDomain();
  const owner = await core.createLocalOwner({ historyFile: history, domain, owner: "operations", controller: "operator", now, signer: o1, reuseExistingKey: true, coOwnerKeys: [{ keyId: o2.keyId, scheme: o2.scheme, credential: o2.credential }] });
  await owner.createAgent({ id: "bea" });
  await owner.createAgent({ id: "cal" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await owner.declareSuccession({ id: "rule:1", from: "bea", to: "cal", role: "reviewer" });
  await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  const byO2 = async (p) => [await core.authorizeControlEvent(o2, p)];
  // Interrupted after step 1: the co-signer gives up on the transfer.
  await assert.rejects(owner.succeed(SUCC, { authorize: async (p) => { if (p.event.id.endsWith(":transfer")) throw new Error("away"); return byO2(p); } }), /away/);
  await owner.flush();

  const status = run(["status", "--history", history]);
  assert.equal(status.code, 0, status.stderr);
  assert.deepEqual(status.value.successionsInProgress.map((s) => [s.handoverId, s.step, s.steps]), [["h:1", 1, 2]]);
  assert.match(run(["status", "--history", history], false).stdout, /succession in progress: step 1 of 2 \(handover h:1\)/);
  const verify = run(["verify", "--history", history, "--no-remote", "--reason", "test: offline verify during a succession"]);
  assert.equal(verify.code, 0, verify.stderr);
  assert.deepEqual(verify.value.successionsInProgress.map((s) => s.handoverId), ["h:1"]);
  assert.match(run(["verify", "--history", history, "--no-remote", "--reason", "test: offline verify during a succession"], false).stdout, /succession in progress: step 1 of 2 \(handover h:1\)/);

  const done = await owner.succeed(SUCC, { authorize: byO2 });
  assert.deepEqual(done.eventIds, ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
  await owner.flush();
  owner.close();
  assert.equal(run(["status", "--history", history]).value.successionsInProgress, undefined);
  assert.equal(run(["verify", "--history", history, "--no-remote", "--reason", "test: offline verify after a succession"]).value.successionsInProgress, undefined);
  assert.doesNotMatch(run(["status", "--history", history], false).stdout, /succession in progress/);
});
