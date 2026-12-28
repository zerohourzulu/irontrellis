import "../../../scripts/test-runner-only.mjs"; // witness status: key, commitment-only and policy rotations are counted apart, "recorded by
// every bound witness" is said only when it is established, and the advice names the key that a delivery needs.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { setRotationFaultForTests } from "@ramex-labs/irontrellis/test-seams";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { runBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";
import { approveHelperForTest, helperApprovedEnv } from "./support/windows-helper.mjs";

isolateHome();
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const POLICY = { ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }, reason: "recovery on" };
let seed = 640;

/** A history bound to `count` stand-in witnesses that hold its head, one owner handle, and the CLI on it. */
async function scene(t, { count = 1, quorum = 1, nextKey } = {}) {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-status-kinds-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  approveHelperForTest(t);
  const history = join(dir, "history.jsonl"), witnesses = [];
  for (let i = 0; i < count; i++) {
    const w = await startFakeWitness({ name: "status-kinds-" + i, seed: seed++ });
    t.after(() => w.close());
    witnesses.push(w);
  }
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now,
    ...(nextKey === undefined ? {} : { nextKey }), witness: { mode: "sync", quorum, witnesses: witnesses.map((w) => ({ url: w.url, verifierKey: w.verifierKey })) } });
  t.after(() => owner.close());
  await owner.flush();
  const run = (...args) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, ...helperApprovedEnv(), NO_COLOR: "1", IRONTRELLIS_HISTORY: history } });
  const status = async (...args) => {
    const text = await run("witness", "status", ...args), json = await run("witness", "status", ...args, "--json");
    return { code: text.code, text: text.stdout, value: JSON.parse(json.stdout) };
  };
  /** A change made while the first witness is away: it stands in the file and that witness lacks it. */
  const away = async (change) => { witnesses[0].down = true; try { await change(); } finally { witnesses[0].down = false; } };
  return { dir, history, owner, witnesses, run, status, away };
}
const line = (text, name) => text.split("\n").filter((l) => l.trimStart().startsWith(name + " ")).map((l) => l.trim());
const pendingOf = ({ value }, i = 0) => (value.witnesses[i].pendingRotationDetails ?? []).map(({ kind, retired, signer }) => [kind, retired.length, signer]);

test("witness status, a policy change the witness lacks: counted as one, not called recorded, no word of a retired key; recorded after witness sync", async (t) => {
  const { owner, run, status, away } = await scene(t);
  await away(() => owner.rotateOwnerPolicy(POLICY));
  const s = await status();
  assert.deepEqual([s.value.keyRotations, s.value.commitmentRotations, s.value.policyRotations, s.value.rotationIncomplete, s.value.witnesses[0].pendingRotations], [0, 0, 1, true, 1]);
  const [total = "", each = ""] = line(s.text, "rotations");
  assert.match(total, /0 key rotations · 0 commitment-only rotations · 1 policy rotation in the history · ROTATION INCOMPLETE/);
  assert.match(each, /PENDING: 1 of 1 not recorded yet.*still goes by the earlier approval policy.*An owner key in force signs the delivery/);
  assert.doesNotMatch(s.text, /each recorded by every|still accept|retired key file|leaked/);
  assert.deepEqual(pendingOf(s), [["POLICY", 0, "IN_FORCE"]]);
  const verified = await run("verify");
  assert.match(verified.stdout, /ROTATION INCOMPLETE/);
  assert.doesNotMatch(verified.stdout, /still accepts? head(s| statements) signed by the retired key[^;]*irontrellis witness sync/);
  assert.equal((await run("witness", "sync")).code, 0);
  const after = await status();
  assert.match(line(after.text, "rotations")[0], /1 policy rotation in the history · each recorded by every bound witness$/);
  assert.deepEqual([after.code, after.value.witnesses[0].pendingRotations, pendingOf(after)], [0, 0, []]);
});

test("witness status, a next-key commitment the witness lacks: no key was retired, and the text does not speak of one", async (t) => {
  const { owner, status, away } = await scene(t, { nextKey: false });
  await away(() => owner.commitNextKey({ emergency: true }));
  const s = await status();
  assert.doesNotMatch(s.text, /still accept|retired key file|leaked|old key/);
  assert.match(line(s.text, "rotations")[1], /does not know the next-key commitment/);
  assert.deepEqual([[s.value.keyRotations, s.value.commitmentRotations, s.value.policyRotations], pendingOf(s)], [[0, 1, 0], [["COMMITMENT", 0, "IN_FORCE"]]]);
});

test("witness status, a policy change and then a key change the witness lacks: two of two, and both need the retired key", async (t) => {
  const { owner, status, away } = await scene(t);
  await away(async () => { await owner.rotateOwnerPolicy(POLICY); await owner.rotateOwnerKey({ emergency: true, reason: "scheduled", ownerPolicy: POLICY.ownerPolicy }); });
  const s = await status();
  assert.match(line(s.text, "rotations")[1], /PENDING: 2 of 2 .*still accepts heads signed by the retired key.*and still goes by the earlier approval policy.*The retired key file\(s\) are still needed.*policy rotation at position \d+, key rotation at position \d+/);
  assert.deepEqual([[s.value.keyRotations, s.value.commitmentRotations, s.value.policyRotations], pendingOf(s)], [[1, 0, 1], [["POLICY", 0, "RETIRED"], ["KEY", 1, "RETIRED"]]]);
});

test("witness status, a key change that is recorded and a later policy change that is not: only the policy is pending, and the key in force delivers it", async (t) => {
  const { owner, status, away } = await scene(t);
  await owner.rotateOwnerKey({ reason: "scheduled" });
  await away(() => owner.rotateOwnerPolicy(POLICY));
  const s = await status();
  assert.match(line(s.text, "rotations")[1], /PENDING: 1 of 2 .*no retired key is needed for it/);
  assert.deepEqual([s.value.witnesses[0].pendingRotations, pendingOf(s)], [1, [["POLICY", 0, "IN_FORCE"]]]);
});

test("witness status, one of two bound witnesses is silent, or none was asked: it does not say that every witness recorded the change", async (t) => {
  const { owner, witnesses, status } = await scene(t, { count: 2, quorum: 2 });
  await owner.rotateOwnerPolicy(POLICY);
  assert.match(line((await status()).text, "rotations")[0] ?? "", /each recorded by every bound witness$/);
  witnesses[1].down = true;
  const silent = await status();
  assert.deepEqual([silent.code, silent.value.remoteStatus, silent.value.rotationIncomplete], [0, "OK", false]);
  assert.match(line(silent.text, "rotations")[0], /not established here whether every bound witness recorded each one$/);
  const local = await status("--no-remote");
  assert.equal(local.code, 0);
  assert.match(line(local.text, "remote check")[0], /no witness was asked; an incomplete rotation batch was not looked for either/);
  assert.match(line(local.text, "rotations")[0], /not established here/);
  assert.doesNotMatch(local.text, /each recorded by every/);
});

/** A change stopped after the witness took it and before it was written here: of the owner key, or (`batch`) a next-key commitment with its signed record. */
async function prepared(t, { batch = false } = {}) {
  const s = await scene(t, batch ? { nextKey: false } : {});
  const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
    noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64), intentAt: Date.now(), operator: { osUser: "ops", uid: 501, host: "fixture" } };
  try {
    setRotationFaultForTests("after-delivery");
    const change = batch ? () => s.owner.withDisposition(disposition, () => s.owner.commitNextKey({ resetPolicy: true })) : () => s.owner.rotateOwnerKey({ reason: "scheduled" });
    await assert.rejects(change, /after-delivery/);
  } finally { setRotationFaultForTests(undefined); s.owner.close(); }
  return s;
}

test("witness status, a prepared key change: with its new key file in order the step is witness sync; damaged or gone, the step is that file; exit 0 each time", async (t) => {
  const { status, history } = await prepared(t), staged = history + ".owner-key.pending.json";
  assert.ok(existsSync(staged));
  const row = async () => { const s = await status(); assert.deepEqual([s.code, s.value.ok], [0, true], s.text); return line(s.text, "prepared rotation")[0]; };
  assert.match(await row(), /writes wait.*Run irontrellis witness sync when the witnesses answer, and check its result\.$/);
  writeFileSync(staged, "{}\n", { mode: 0o600 });
  assert.match(await row(), /new key file that belongs to it is gone or cannot be used now\. Put ".*owner-key\.pending\.json" right/);
  unlinkSync(staged);
  assert.match(await row(), /new key file that belongs to it is gone or cannot be used now\. Put ".*owner-key\.pending\.json" back/);
});

test("witness status, an incomplete rotation batch: its finding comes first, and no line advises a delivery", async (t) => {
  const { history, status } = await prepared(t, { batch: true });
  core.quarantineRotationBatch(history);
  const { code, text } = await status();
  assert.equal(code, 1);
  assert.match(text, /^ROTATION_BATCH_INCOMPLETE {2}\S.*\n {2}ROTATION_BATCH_INCOMPLETE {2}.*No witness was asked\./m, "right after the headline");
  assert.match(line(text, "remote check")[0], /no witness was asked$/);
  assert.doesNotMatch(text, /witness sync/);
});
