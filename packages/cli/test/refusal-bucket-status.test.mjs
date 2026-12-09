// The Coordinator's ruling 20261122T170927Z G2 (iii) (on Astra-Sec 20261122T163650Z section 2): the hooks' shared refusal
// rate limit, <history>.refusals.bucket, failing custody is the fail-closed state (every refusal a hook decides is
// rate-limited: counted, not recorded). doctor and status report it, so the suppressed evidence is visible; nothing is
// reported for an absent or usable bucket.
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { chmodSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const BIN = resolve(fileURLToPath(new URL(".", import.meta.url)), "../bin/irontrellis.mjs");
const core = await import("@ramex-labs/irontrellis");
// MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
const cli = (args, env = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } })
  .then(({ code, stdout, stderr }) => { let value; try { value = JSON.parse(stdout); } catch { value = undefined; } return { code, stdout, stderr, value }; });

test("G2 (iii): doctor WARNs REFUSAL_BUCKET_REFUSED and status shows the refused hooks' rate limit when <history>.refusals.bucket fails custody (0644, a symbolic link); nothing for an absent one", async (t) => {
  // f22 step 6 (INVENTORY §5 #14): a skip, reported as one, not a return that reads as a pass.
  if (process.platform === "win32") { t.skip("Windows: synthetic modes and no O_NOFOLLOW; the directory's ACL (docs/PLATFORMS.md §3)"); return; }
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "itbucket-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "h.jsonl"), bucket = history + ".refusals.bucket";
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
  await owner.createAgent({ id: "bea" });
  owner.close();
  const check = async (label, refused) => {
    const d = await cli(["doctor", history, "--json", "--offline"]);
    assert.ok(d.value !== undefined, label + ": doctor printed JSON\n" + d.stdout + d.stderr);
    const finding = d.value.findings.find((f) => f.code === "REFUSAL_BUCKET_REFUSED");
    const s = await cli(["status", "--json"], { IRONTRELLIS_HISTORY: history });
    assert.equal(s.code, 0, label + ": status\n" + s.stderr);
    const human = await cli(["status"], { IRONTRELLIS_HISTORY: history });
    if (!refused) {
      assert.equal(finding, undefined, label + ": no finding");
      assert.equal(s.value.rateLimitedRefusals.refusalBucket, undefined, label + ": no status field");
      assert.doesNotMatch(human.stdout, /refusal rate limit REFUSED/, label);
      return;
    }
    assert.equal(finding?.level, "WARN", label + ": " + JSON.stringify(d.value.findings.map((f) => f.code)));
    assert.match(finding.message, /every refusal a hook decides is rate-limited \(counted, not recorded\) until it is removed/);
    assert.match(finding.fix, /remove .*refusals\.bucket/);
    assert.equal(s.value.rateLimitedRefusals.refusalBucket.state, "CUSTODY_REFUSED", label);
    assert.match(human.stdout, /hooks' refusal rate limit REFUSED: .*refusals\.bucket/, label);
  };
  await check("absent", false);
  writeFileSync(bucket, JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: {} }));
  chmodSync(bucket, 0o644);
  await check("0644", true);
  rmSync(bucket);
  writeFileSync(bucket + ".target", JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: {} }), { mode: 0o600 });
  symlinkSync(bucket + ".target", bucket);
  await check("symbolic link", true);
  rmSync(bucket);
  writeFileSync(bucket, JSON.stringify({ version: "irontrellis-refusal-bucket/1", actors: {} }), { mode: 0o600 });
  await check("private, usable", false);
});
