import "../../../scripts/test-runner-only.mjs"; // witness sync where no owner key is: it can sign nothing. With open events it says NOT SENT and ends with 1;
// it says SYNCED only when the witness holds the head, whoever sent it.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, realpathSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { runBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";
import { approveHelperForTest, helperApprovedEnv } from "./support/windows-helper.mjs";

isolateHome();
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const STEP = "No owner key is held here, so no head statement can be signed; run this where the owner key is.";
let seed = 720;

/** A witnessed history; `open(owner)` makes changes while the witness is away; then the owner's key files leave this folder (`key: false`). */
async function scene(t, { open = async () => {}, key = false, nextKey } = {}) {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-sync-key-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  approveHelperForTest(t);
  const history = join(dir, "history.jsonl"), w = await startFakeWitness({ name: "sync-key", seed: seed++ });
  t.after(() => w.close());
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now,
    ...(nextKey === undefined ? {} : { nextKey }), witness: { mode: "sync", witnesses: [{ url: w.url, verifierKey: w.verifierKey }] } });
  try {
    await owner.flush();
    w.down = true;
    await open(owner);
  } finally { w.down = false; owner.close(); }
  const away = join(dir, "..", dir.split(/[\\/]/).at(-1) + "-keys");
  const keys = readdirSync(dir).filter((name) => /^history\.jsonl\.owner-(next-)?key\./.test(name));
  assert.ok(keys.includes("history.jsonl.owner-key.json"), keys.join(" "));
  if (!key) for (const name of keys) renameSync(join(dir, name), away + "-" + name);
  t.after(() => { for (const name of keys) rmSync(away + "-" + name, { force: true }); });
  const run = (...args) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, ...helperApprovedEnv(), NO_COLOR: "1", IRONTRELLIS_HISTORY: history } });
  return { history, w, run };
}
const bea = (owner) => owner.createAgent({ id: "bea" });
/** The text form and the JSON form of `witness sync`, in that order. */
async function sync(run) {
  const text = await run("witness", "sync"), json = await run("witness", "sync", "--json");
  return { text: text.stdout, codes: [text.code, json.code], value: JSON.parse(json.stdout) };
}
async function notSent(run) {
  const { text, codes, value } = await sync(run);
  assert.match(text, /^NOT SENT {2}\S.*history\.jsonl$/m);
  assert.doesNotMatch(text, /SYNCED|QUEUED/);
  assert.equal(text.split(STEP).length, 2, "the step, once\n" + text);
  assert.deepEqual([codes, value.synced, value.error?.code], [[1, 1], false, "KEY_UNAVAILABLE"], JSON.stringify(value.error));
  assert.ok(value.error.message.includes(STEP), value.error.message);
  return { text, value };
}
async function synced(run) {
  const { text, codes, value } = await sync(run);
  assert.match(text, /^SYNCED {2}\S.*history\.jsonl$/m);
  assert.deepEqual([codes, value.synced, value.error, value.status.unwitnessedEvents], [[0, 0], true, undefined, 0]);
  return value;
}

test("witness sync without an owner key and with an event the witness lacks: NOT SENT, KEY_UNAVAILABLE, exit 1", async (t) => {
  const { run } = await scene(t, { open: bea });
  const { text, value } = await notSent(run);
  assert.match(text, /^ {2}KEY_UNAVAILABLE {2}1 event is not yet witnessed\./m);
  assert.equal(value.status.unwitnessedEvents, 1);
});

test("witness sync without an owner key, the witness being down: NOT SENT, and it says that the witnesses gave no answer", async (t) => {
  const { w, run } = await scene(t, { open: bea });
  w.down = true;
  const { value } = await notSent(run);
  assert.match(value.error.message, /The witnesses gave no usable answer either \(WITNESS_UNAVAILABLE\)\.$/);
});

test("witness sync without an owner key, nothing open: SYNCED, exit 0", async (t) => {
  const { run } = await scene(t);
  await synced(run);
});

test("witness sync without an owner key, the state file of the witnesses being lost while the witness holds the head: it asks and says SYNCED, exit 0", async (t) => {
  const { history, run } = await scene(t);
  rmSync(history + ".witness.json");
  await synced(run);
});

test("witness sync with the owner key: the open event is sent, SYNCED, exit 0", async (t) => {
  const { run } = await scene(t, { open: bea, key: true });
  assert.equal((await synced(run)).status.ownerKeyed, true);
});

test("witness sync without an owner key, all statements signed before the keys left: they are sent, SYNCED, exit 0; with one more event after them NOT SENT", async (t) => {
  const commit = (owner) => owner.commitNextKey({ emergency: true });
  const signed = await scene(t, { open: commit, nextKey: false });
  await synced(signed.run);
  const more = await scene(t, { open: async (owner) => { await commit(owner); await bea(owner); }, nextKey: false });
  const { value } = await notSent(more.run);
  assert.deepEqual([value.status.unwitnessedEvents, value.status.witnesses[0].pendingRotations], [1, 0], "what was signed is sent, the rest is open");
});
