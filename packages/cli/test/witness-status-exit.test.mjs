import "../../../scripts/test-runner-only.mjs"; // witness status: exit code and `ok`, one row for each state.
// Too few answers end with 1, as in verify: an older copy can't be ruled out. Asking nobody (--no-remote) isn't a failure.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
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

/** A history bound to `count` stand-in witnesses, and what `witness status` says about it as text and as JSON. */
async function scene(t, { count = 1, token, quorum, bind = true } = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-status-exit-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl"), witnesses = [];
  const run = (...args) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HISTORY: history } });
  const ok = async (...args) => { const r = await run(...args); assert.equal(r.code, 0, args.join(" ") + "\n" + r.stdout + r.stderr); };
  for (let i = 0; i < count; i++) {
    const w = await startFakeWitness({ name: "status-exit-" + i, seed: 90 + i, ...(token === undefined ? {} : { token }) });
    t.after(() => w.close());
    witnesses.push(w);
  }
  await ok("init", "--owner", "ops");
  const add = (w, ...more) => ok("witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync", ...more);
  if (bind) for (const [i, w] of witnesses.entries()) await add(w, ...(quorum !== undefined && i === count - 1 ? ["--quorum", String(quorum)] : []));
  const says = async (args, { word, code, remoteStatus }) => {
    const text = await run("witness", "status", ...args), json = await run("witness", "status", ...args, "--json"), value = JSON.parse(json.stdout);
    assert.equal(/^([A-Z_]+) {2}\S.*history\.jsonl$/m.exec(text.stdout)?.[1], word, text.stdout + text.stderr);
    assert.deepEqual({ text: text.code, json: json.code, ok: value.ok, remoteStatus: value.remoteStatus }, { text: code, json: code, ok: code === 0, remoteStatus }, json.stdout);
    return value;
  };
  return { history, witnesses, w: witnesses[0], run, ok, add, says };
}

test("witness status, WITNESSED: exit 0, ok true", async (t) => {
  const { says } = await scene(t);
  await says([], { word: "WITNESSED", code: 0, remoteStatus: "OK" });
});

test("witness status, NOT_WITNESSED (the witness answers, but holds no event yet): exit 0, ok true", async (t) => {
  const { w, history, ok, says } = await scene(t, { bind: false });
  w.dropRequests(/^POST .*\/heads$/, Infinity);
  await ok("witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync");
  assert.ok(existsSync(history + ".witness.json"));
  await says([], { word: "NOT_WITNESSED", code: 0, remoteStatus: "OK" });
});

test("witness status, too few answers: exit 1, ok false, as verify; after the outage exit 0 again", async (t) => {
  const { w, run, says } = await scene(t);
  w.down = true;
  await says([], { word: "REMOTE_WITNESS_UNREACHABLE", code: 1, remoteStatus: "UNREACHABLE" });
  assert.equal((await run("verify")).code, 1);
  w.down = false;
  await says([], { word: "WITNESSED", code: 0, remoteStatus: "OK" });
});

test("witness status --no-remote, the witness being down or not: exit 0, ok true, it asked nobody", async (t) => {
  const { w, says } = await scene(t);
  for (const down of [false, true]) {
    w.down = down;
    const asked = w.state.requests.length;
    await says(["--no-remote"], { word: "WITNESSES_NOT_ASKED", code: 0, remoteStatus: null });
    assert.equal(w.state.requests.length, asked, "no request reached the witness");
  }
});

test("witness status, one of two witnesses down: exit 0 while the answers suffice (quorum 2), exit 1 when they don't (quorum 1)", async (t) => {
  for (const [quorum, expected] of [[2, { word: "WITNESSED", code: 0, remoteStatus: "OK" }], [1, { word: "REMOTE_WITNESS_UNREACHABLE", code: 1, remoteStatus: "UNREACHABLE" }]]) {
    const { witnesses, says } = await scene(t, { count: 2, quorum });
    witnesses[1].down = true;
    const value = await says([], expected);
    assert.deepEqual([value.policy.quorum, value.remote.map((r) => r.status)], [quorum, ["OK", "UNREACHABLE"]]);
  }
});

test("witness status, ROLLBACK: exit 1, ok false", async (t) => {
  const { history, ok, says } = await scene(t);
  const files = ["", ".head", ".anchors", ".witness.json"].map((x) => history + x);
  const old = files.map((path) => (existsSync(path) ? readFileSync(path) : undefined));
  await ok("agent", "create", "agent:a");
  files.forEach((path, i) => { if (old[i] === undefined) rmSync(path, { force: true }); else writeFileSync(path, old[i], { mode: 0o600 }); });
  await says([], { word: "REMOTE_WITNESS_ROLLBACK", code: 1, remoteStatus: "ROLLBACK" });
});

test("witness status, INVALID: exit 1, ok false", async (t) => {
  const { w, says } = await scene(t);
  w.tamper = "entry";
  await says([], { word: "REMOTE_WITNESS_INVALID", code: 1, remoteStatus: "INVALID" });
});

test("witness status, SPLIT_VIEW: exit 1, ok false; once an owner write has recorded it, --no-remote ends with 1 too", async (t) => {
  const { w, run, says } = await scene(t);
  w.splitView();
  await says([], { word: "WITNESS_SPLIT_VIEW", code: 1, remoteStatus: "SPLIT_VIEW" });
  await says(["--no-remote"], { word: "WITNESSES_NOT_ASKED", code: 0, remoteStatus: null }); // the status recorded nothing
  assert.notEqual((await run("agent", "create", "agent:a")).code, 0);
  await says(["--no-remote"], { word: "WITNESS_SPLIT_VIEW", code: 1, remoteStatus: null });
});

test("witness status, WITNESS_REJECTED (the witness refuses the registration): exit 1, ok false, also with --no-remote", async (t) => {
  const { w, run, add, says } = await scene(t, { token: "fixture-registration-token", bind: false });
  w.down = true;
  await add(w, "--allow-offline", "--reason", "test: bind a witness that is down");
  w.down = false;
  assert.notEqual((await run("agent", "create", "agent:a")).code, 0);
  const { rejected } = await says(["--no-remote"], { word: "WITNESS_REJECTED", code: 1, remoteStatus: null });
  assert.equal(rejected.url, w.url);
});

/** A key change stopped at `fault`: prepared and accepted by the witness ("after-delivery"), or written here ("after-append"). */
async function interrupted(t, fault) {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-status-rotation-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl"), w = await startFakeWitness({ name: "status-rotation", seed: 97 });
  t.after(() => w.close());
  approveHelperForTest(t);
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops",
    now: Date.now, nextKey: false, witness: { mode: "sync", witnesses: [{ url: w.url, verifierKey: w.verifierKey }] } });
  let pin;
  try {
    await owner.flush();
    pin = readFileSync(history + ".head");
    setRotationFaultForTests(fault);
    const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
      noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64), intentAt: Date.now(), operator: { osUser: "ops", uid: 501, host: "fixture" } };
    await assert.rejects(owner.withDisposition(disposition, () => owner.commitNextKey({ resetPolicy: true })), new RegExp(fault));
  } finally { setRotationFaultForTests(undefined); owner.close(); }
  const run = async (...args) => {
    const before = w.state.requests.length;
    const r = await runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, ...helperApprovedEnv(), NO_COLOR: "1", IRONTRELLIS_HISTORY: history } });
    return { ...r, asked: w.state.requests.length > before };
  };
  return { history, pin, run };
}
async function notAskedAndFailed(run) {
  const text = await run("witness", "status"), json = await run("witness", "status", "--json"), value = JSON.parse(json.stdout);
  assert.match(text.stdout, /^ROTATION_BATCH_INCOMPLETE {2}\S.*history\.jsonl$/m);
  assert.match(text.stdout, /^ {2}ROTATION_BATCH_INCOMPLETE {2}.*No witness was asked\./m);
  assert.deepEqual([text.code, json.code, value.ok, value.remoteStatus, text.asked, json.asked], [1, 1, false, null, false, false], json.stdout);
  assert.equal(value.failures.length, 1);
  assert.match(value.failures[0], /^ROTATION_BATCH_INCOMPLETE: /);
  const verified = await run("verify", "--json");
  assert.equal(verified.code, 1);
  assert.deepEqual(JSON.parse(verified.stdout).failures.filter((f) => f.startsWith("ROTATION_BATCH_INCOMPLETE:")), value.failures, "the finding of verify");
}

test("witness status, a prepared key change that waits: the witness is asked, exit 0, ok true, as verify", async (t) => {
  const { run } = await interrupted(t, "after-delivery");
  const text = await run("witness", "status"), json = await run("witness", "status", "--json"), value = JSON.parse(json.stdout);
  assert.deepEqual([text.code, json.code, value.ok, value.remoteStatus, json.asked, value.failures], [0, 0, true, "OK", true, undefined], json.stdout);
  assert.notEqual(value.rotationPending, undefined);
  assert.equal((await run("verify")).code, 0);
});

test("witness status, an interrupted key change under quarantine: exit 1, ok false, it says that no witness was asked; --no-remote as before", async (t) => {
  const { history, run } = await interrupted(t, "after-delivery");
  core.quarantineRotationBatch(history);
  await notAskedAndFailed(run);
  const local = await run("witness", "status", "--no-remote", "--json"), value = JSON.parse(local.stdout);
  assert.deepEqual([local.code, value.ok, value.failures], [0, true, undefined], local.stdout);
});

test("witness status, a key change of which only a part is in the file: exit 1, ok false, it says that no witness was asked", async (t) => {
  const { history, pin, run } = await interrupted(t, "after-append");
  writeFileSync(history, readFileSync(history, "utf8").trimEnd().split("\n").slice(0, -1).join("\n") + "\n");
  writeFileSync(history + ".head", pin);
  await notAskedAndFailed(run);
});
