// ROTATED-RESUME-01 through the CLI: owner rotate-key reports the checkpoint it wrote under the new key; a key change
// recorded without one (a process that died before settling its key files) shows ROTATION_CHECKPOINT_MISSING in status and
// verify, with the command to run; irontrellis checkpoint create clears it, and status and verify no longer show it.
// Build first: pnpm -r build.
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
const CLI = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(CLI), `build first (pnpm -r build): ${CLI}`);
const core = await import("@ramex-labs/irontrellis");

const run = (args, env) => {
  const r = spawnSyncBounded(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", ...env } }, 60_000);
  let json;
  try { json = JSON.parse(r.stdout); } catch { json = undefined; }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, json };
};
const ok = (r, what) => { assert.equal(r.code, 0, `${what ?? "expected exit 0"}\n${r.stdout}\n${r.stderr}`); return r; };

function setup(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-rotated-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(run(["init", "--owner", "operations", "--json"], env));
  ok(run(["agent", "create", "bea", "--json"], env));
  return { dir, history, env };
}

test("ROTATED-RESUME-01 CLI: owner rotate-key reports its checkpoint under the new key; status and verify show no ROTATION_CHECKPOINT_MISSING", (t) => {
  const h = setup(t);
  const rotated = ok(run(["owner", "rotate-key", "--reason", "scheduled", "--json"], h.env));
  assert.equal(typeof rotated.json.checkpointEventId, "string", rotated.stdout);
  assert.equal(rotated.json.rotationCheckpointMissing, null);
  const text = ok(run(["owner", "rotate-key", "--reason", "again"], h.env));
  assert.match(text.stdout, /checkpoint\s+event:\S+ \(an open holding a key that signed it resumes from it\)/);
  assert.match(text.stdout, /\(the rotation is at position \d+; its checkpoint follows\)/, "the head note names what follows the rotation");
  const status = ok(run(["status", "--json"], h.env));
  assert.equal(status.json.rotationCheckpointMissing, undefined);
  assert.doesNotMatch(ok(run(["status"], h.env)).stdout, /ROTATION_CHECKPOINT_MISSING/);
});

test("ROTATED-RESUME-01 CLI: a key change with no checkpoint under the new key: status and verify say ROTATION_CHECKPOINT_MISSING with the command; checkpoint create clears it", async (t) => {
  const h = setup(t);
  // A rotation recorded by a process that died before it settled its key files (crash window 3): the next open settles
  // them and writes nothing more, so nothing is signed under the new key yet.
  const state = core.openHistoryStore(h.history, { inspect: true, witness: false }).state();
  const owner = core.openLocalOwner({ historyFile: h.history, domain: state.genesis.domain, owner: "operations", controller: "operator", now: () => Date.now(), witness: false });
  const p = await owner.prepareOwnerKeyRotation();
  {
    const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
    owner.close();
    const store = core.openHistoryStore(h.history, { signer });
    store.append(JSON.parse(JSON.stringify(p.event)));
    store.close();
    const status = ok(run(["status", "--json"], h.env));
    assert.equal(status.json.rotationCheckpointMissing?.code, "ROTATION_CHECKPOINT_MISSING", status.stdout);
    assert.equal(status.json.rotationCheckpointMissing.keyChangeAt, p.head.position);
    const statusText = ok(run(["status"], h.env)).stdout;
    assert.match(statusText, /ROTATION_CHECKPOINT_MISSING: .*Run: irontrellis checkpoint create/);
    const verify = run(["verify", "--allow-unpinned", "--reason", "test: an unpinned scratch history", "--json"], h.env);
    assert.equal(verify.json?.rotationCheckpointMissing?.code, "ROTATION_CHECKPOINT_MISSING", verify.stdout + verify.stderr);
    assert.match(run(["verify", "--allow-unpinned", "--reason", "test: an unpinned scratch history"], h.env).stdout, /ROTATION_CHECKPOINT_MISSING: .*irontrellis checkpoint create/);
    // The remedy, then nothing to report.
    ok(run(["checkpoint", "create", "--json"], h.env));
    const after = ok(run(["status", "--json"], h.env));
    assert.equal(after.json.rotationCheckpointMissing, undefined, after.stdout);
    assert.doesNotMatch(ok(run(["status"], h.env)).stdout, /ROTATION_CHECKPOINT_MISSING/);
    const verified = run(["verify", "--allow-unpinned", "--reason", "test: an unpinned scratch history", "--json"], h.env);
    assert.equal(verified.json?.rotationCheckpointMissing, undefined, verified.stdout);
    assert.equal(verify.code, verified.code, "the notice never changes verify's exit code");
  }
});
