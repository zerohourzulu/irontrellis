// Remote witnesses through the CLI (docs/WITNESS.md §5): witness add / status / sync / remove, verify asking the
// witnesses (--no-remote, --allow-unreachable-witness), and the rc.1 residual attack refused by verify, readers and
// writers. The witness is the core's in-test fake (packages/core/test/helpers/fake-witness.mjs); the CLI runs as a
// child process, asynchronously, so the fake in this process can answer it. Build first (`pnpm build`).
import test from "node:test";
import assert from "node:assert/strict";
import { killTree, runBounded, spawnBounded } from "./support/bounded-child.mjs";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");

// MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
const run = (args, env = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", ...env } })
  .then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
const json = async (args, env) => {
  const r = await run([...args, "--json"], env);
  let value;
  try { value = JSON.parse(r.stdout); } catch (error) { assert.fail(`not one JSON document (${error.message}):\n${r.stdout}\n${r.stderr}`); }
  return { ...r, value };
};
const ok = (r, message) => assert.equal(r.code, 0, `${message ?? "expected exit 0"}\n${r.stdout}\n${r.stderr}`);
const SUFFIXES = ["", ".head", ".anchors", ".witness.json"];
const snapshot = (h) => Object.fromEntries(SUFFIXES.map((x) => [x, existsSync(h + x) ? readFileSync(h + x) : undefined]));
const restore = (h, snap) => { for (const [x, bytes] of Object.entries(snap)) { if (bytes === undefined) rmSync(h + x, { force: true }); else writeFileSync(h + x, bytes, { mode: 0o600 }); } };

test("witness add, status, sync and remove omit registration credentials from all JSON fields", async t => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-output-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  const removedToken = "fixture-removed-witness-credential", retainedToken = "fixture-retained-witness-credential";
  const first = await startFakeWitness({ name: "first", seed: 781, token: removedToken });
  t.after(() => first.close());
  const second = await startFakeWitness({ name: "second", seed: 782, token: retainedToken });
  t.after(() => second.close());

  // Inspect decoded keys and string values, including credentials embedded in longer text.
  function containsCredential(value) {
    if (typeof value === "string") return value.includes(removedToken) || value.includes(retainedToken);
    return value !== null && typeof value === "object" &&
      Object.entries(value).some(([key, child]) => containsCredential(key) || containsCredential(child));
  }

  ok(await run(["init", "--owner", "ops"], env));
  const add = (witness, token) => json(["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--token", token, "--mode", "sync"], env);
  const firstAdd = await add(first, removedToken);
  const secondAdd = await add(second, retainedToken);
  assert.equal(firstAdd.code, 0);
  assert.equal(secondAdd.code, 0);
  const privatePolicy = () => JSON.parse(readFileSync(history + ".witness.json", "utf8")).policy;
  assert.ok(privatePolicy().witnesses.some(w => w.url === first.url && w.token === removedToken));
  assert.ok(privatePolicy().witnesses.some(w => w.url === second.url && w.token === retainedToken));
  assert.ok(containsCredential(privatePolicy()), "the check must detect the private configuration");

  const status = await json(["witness", "status"], env);
  const sync = await json(["witness", "sync"], env);
  const remove = await json(["witness", "remove", first.url], env);
  for (const [command, result] of [["add first", firstAdd], ["add second", secondAdd], ["status", status], ["sync", sync], ["remove", remove]]) {
    assert.equal(result.code, 0, command);
    assert.equal(containsCredential(result.value), false, command + " returned a credential in JSON");
    assert.equal(containsCredential(result.stderr), false, command + " printed a credential on stderr");
  }
  assert.equal(remove.value.witness.url, first.url);
  assert.deepEqual(remove.value.removed.map(w => w.url), [first.url]);
  assert.deepEqual(remove.value.status.policy.witnesses.map(w => w.url), [second.url]);
  assert.ok(privatePolicy().witnesses.some(w => w.url === second.url && w.token === retainedToken));
});

test("witness add / status / sync / remove, and verify asking the witness", async (t) => {
  const w = await startFakeWitness({ name: "cli-witness" });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  assert.equal((await json(["witness", "status"], env)).value.error.code, "NO_WITNESS");

  const added = await json(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"], env);
  ok(added);
  assert.equal(added.value.submitted, true);
  assert.ok(added.value.eventId);
  const human = await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--help"], env);
  assert.deepEqual([human.code, human.stdout], [2, ""]);
  assert.match(human.stderr, /--verifier-key <key>/); assert.match(human.stderr, /\nnothing was done: /);

  ok(await run(["agent", "create", "agent:a"], env));
  const status = await json(["witness", "status"], env);
  ok(status);
  assert.equal(status.value.remoteStatus, "OK");
  assert.equal(status.value.unwitnessedEvents, 0);
  assert.equal(status.value.witnesses[0].bound, true);
  assert.equal(status.value.remote[0].receiptVerified, true);
  const text = await run(["witness", "status"], env);
  ok(text);
  assert.match(text.stdout, /WITNESSED/);
  assert.match(text.stdout, /bound in the history/);
  assert.match(text.stdout, /verified with the configured key/);

  const verified = await json(["verify"], env);
  ok(verified);
  assert.equal(verified.value.report.remoteWitnessStatus, "OK");
  const offline = await json(["verify", "--no-remote", "--reason", "test: offline verify without asking the witness"], env);
  ok(offline);
  assert.equal(offline.value.report.remoteWitnessStatus, "NOT_CONSULTED");

  // Witness down: the write is recorded and queued, verify fails closed unless allowed, sync submits once it is back.
  w.down = true;
  ok(await run(["agent", "create", "agent:b"], env));
  const down = await json(["verify"], env);
  assert.equal(down.code, 1);
  assert.ok(down.value.failures.some((f) => f.startsWith("REMOTE_WITNESS_UNREACHABLE")));
  ok(await run(["verify", "--allow-unreachable-witness", "--reason", "test: verify while the fake witness is down"], env));
  const queued = await json(["witness", "sync"], env);
  assert.equal(queued.code, 1);
  assert.equal(queued.value.synced, false);
  w.down = false;
  const synced = await json(["witness", "sync"], env);
  ok(synced);
  assert.equal(synced.value.status.unwitnessedEvents, 0);

  const removed = await json(["witness", "remove", w.url], env);
  ok(removed);
  assert.ok(removed.value.eventId);
  assert.equal((await json(["witness", "status", "--no-remote"], env)).value.error.code, "NO_WITNESS");
});

test("the rc.1 residual attack through the CLI: verify, readers with --require-on-open and the next write refuse the restored copy", async (t) => {
  const w = await startFakeWitness({ name: "cli-attack" });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync", "--require-on-open", "--cache-ms", "0"], env));
  ok(await run(["agent", "create", "agent:a"], env));
  ok(await run(["anchor"], env));
  const old = snapshot(history);
  for (const id of ["agent:b", "agent:c", "agent:d"]) ok(await run(["agent", "create", id], env));
  restore(history, old);

  const offline = await run(["verify", "--no-remote", "--reason", "test: offline verify of the restored copy"], env);
  ok(offline, "the copy is flawless on its own");
  const verdict = await json(["verify"], env);
  assert.equal(verdict.code, 1);
  assert.equal(verdict.value.error.code, "ROLLBACK_DETECTED");
  assert.ok(verdict.value.failures.some((f) => f.startsWith("REMOTE_WITNESS_ROLLBACK")));
  const reader = await json(["status"], env);
  assert.equal(reader.value.error.code, "ROLLBACK_DETECTED");
  assert.equal(reader.value.error.context.reason, "WITNESS_AHEAD");
  const statements = w.state.statements.length;
  const writer = await run(["agent", "create", "agent:on-old-branch"], env);
  assert.equal(writer.code, 1);
  assert.match(writer.stderr, /ROLLBACK_DETECTED/);
  assert.match(writer.stderr, /past the end of this history file/);
  assert.equal(w.state.statements.length, statements, "no statement for the rolled-back copy");
  const status = await json(["witness", "status"], env);
  assert.equal(status.code, 1);
  assert.equal(status.value.remoteStatus, "ROLLBACK");
});

test("witness status: headline, exit code and JSON for each answer; an older copy, a second log or a false receipt is never called WITNESSED", async (t) => {
  const w = await startFakeWitness({ name: "cli-headline" });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"], env));
  const old = snapshot(history);
  ok(await run(["agent", "create", "agent:a"], env));
  const expect = async (args, word, code, remoteStatus) => {
    const text = await run(["witness", "status", ...args], env), value = await json(["witness", "status", ...args], env);
    assert.equal(/^([A-Z_]+) {2}\S.*history\.jsonl$/m.exec(text.stdout)?.[1], word, text.stdout);
    assert.deepEqual([text.code, value.code, value.value.ok, value.value.remoteStatus], [code, code, code === 0, remoteStatus], value.stdout);
  };
  await expect([], "WITNESSED", 0, "OK");
  await expect(["--no-remote"], "WITNESSES_NOT_ASKED", 0, null);
  // Too few answers fail, as in verify (the Coordinator's order of 25 December 2026; this was exit 0).
  w.down = true;
  await expect([], "REMOTE_WITNESS_UNREACHABLE", 1, "UNREACHABLE");
  assert.equal((await run(["verify"], env)).code, 1);
  w.down = false;
  w.state.tamper = "entry";
  await expect([], "REMOTE_WITNESS_INVALID", 1, "INVALID");
  w.state.tamper = undefined;
  const current = snapshot(history);
  restore(history, old);
  await expect([], "REMOTE_WITNESS_ROLLBACK", 1, "ROLLBACK");
  await expect(["--no-remote"], "WITNESSES_NOT_ASKED", 0, null);
  restore(history, current);
  await expect([], "WITNESSED", 0, "OK");
  w.splitView();
  await expect([], "WITNESS_SPLIT_VIEW", 1, "SPLIT_VIEW"); // this process's own alarm names it
});

test("a recorded equivocation (§9.1) is a warning in verify and witness status, not a failure: the owner key signed a conflicting head", async (t) => {
  const { loadOwnerKeyFile, ownerKeyPathFor, openHistoryStore } = await import("@ramex-labs/irontrellis");
  const { signHeadStatement, HEAD_STATEMENT_VERSION } = await import("@ramex-labs/irontrellis/transparency");
  const w = await startFakeWitness({ name: "cli-equivocation" });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"], env));
  for (const id of ["agent:a", "agent:b"]) ok(await run(["agent", "create", id], env));
  // Someone holding the owner key states another head at a position the witness holds, with a stale previous.
  const state = openHistoryStore(history, { witness: false, inspect: true }).state();
  const held = state.head.position - 1;
  const signer = loadOwnerKeyFile(ownerKeyPathFor(history));
  const conflicting = await signHeadStatement(signer, {
    version: HEAD_STATEMENT_VERSION, historyId: state.eventHistoryHashes[0], domain: state.genesis.domain,
    head: { hash: `0x${"5a".repeat(32)}`, position: held, canonicalTime: state.events[held].timestamp },
    previous: { hash: state.eventHistoryHashes[1], position: 1 },
  });
  const answer = await fetch(`${w.url}/v1/histories/${state.eventHistoryHashes[0]}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(conflicting) });
  assert.equal(answer.status, 409);
  assert.equal((await answer.json()).error.code, "EQUIVOCATION");

  const verified = await json(["verify"], env);
  ok(verified, "the file is on the witness chain: verify passes");
  assert.equal(verified.value.report.remoteWitnessStatus, "OK");
  assert.ok(verified.value.notes.some((n) => n.startsWith("REMOTE_WITNESS_EQUIVOCATION_RECORDED 1:")));
  assert.equal(verified.value.warnings.length, 1);
  const [warning] = verified.value.warnings;
  assert.equal(warning.code, "REMOTE_WITNESS_EQUIVOCATION_RECORDED");
  assert.equal(warning.witness, w.url);
  assert.equal(warning.equivocations, 1);
  assert.equal(warning.lastEquivocation.position, held);
  assert.match(warning.message, /the owner key signed a conflicting head; if you did not restore or roll back this history, treat the owner key as compromised and rotate it/);
  const text = await run(["verify"], env);
  ok(text);
  assert.match(text.stdout, /^VERIFIED/m);
  assert.match(text.stdout, /^WARNING {2}remote witness .* recorded 1 conflicting owner-signed head statement for this history/m);
  assert.match(text.stdout, /If you did not restore or roll back this history, treat the owner key as compromised and rotate it: irontrellis owner rotate-key\./);

  const status = await json(["witness", "status"], env);
  ok(status);
  assert.equal(status.value.ok, true);
  assert.equal(status.value.remote[0].equivocations, 1);
  assert.equal(status.value.warnings[0].code, "REMOTE_WITNESS_EQUIVOCATION_RECORDED");
  const statusText = await run(["witness", "status"], env);
  ok(statusText);
  assert.match(statusText.stdout, /equivocations +1 recorded/);
  assert.match(statusText.stdout, /^WARNING {2}/m);
  // The owner writes on: the history is not frozen.
  ok(await run(["agent", "create", "agent:c"], env));
  assert.equal(w.latest(state.eventHistoryHashes[0]).position, state.head.position + 1);
  // Clean histories carry no warnings.
  const clean = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(clean, { recursive: true, force: true, maxRetries: 10 }));
  const cleanEnv = { IRONTRELLIS_HISTORY: join(clean, "history.jsonl") };
  ok(await run(["init", "--owner", "ops"], cleanEnv));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"], cleanEnv));
  const cleanVerify = await json(["verify"], cleanEnv);
  ok(cleanVerify);
  assert.deepEqual(cleanVerify.value.warnings, []);
  assert.doesNotMatch((await run(["verify"], cleanEnv)).stdout, /WARNING/);
});

// verify-install (9 Nov 2026, first run in the full run): `init --witness ... --no-next-key --reason` failed with
// WITNESS_UNAVAILABLE (NOT_CHECKED). With an override, init collected the disposition ids through the new owner handle,
// whose reads stay closed under requireOnOpen until the witnesses are checked. Init with an override must work exactly as
// init without one, every override init offers with a witness. The default (async) mode, as verify-install runs it: in
// sync mode the creation itself asks the witness first, which hid the bug.
for (const override of [["--no-next-key"], ["--reuse-existing-key"]]) {
  test(`init --witness with an override (${override[0]}): the history is created, the witness holds the head, the disposition is recorded`, async (t) => {
    const w = await startFakeWitness({ name: `cli-init-override-${override[0].slice(2)}`, seed: 53 + override[0].length });
    t.after(() => w.close());
    const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
    t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
    const history = join(dir, "history.jsonl");
    const env = { IRONTRELLIS_HISTORY: history };
    if (override[0] === "--reuse-existing-key") {
      // A key left at the path, as after a removed history.
      ok(await run(["init", "--owner", "ops"], { IRONTRELLIS_HISTORY: join(dir, "first.jsonl") }));
      writeFileSync(`${history}.owner-key.json`, readFileSync(join(dir, "first.jsonl.owner-key.json")), { mode: 0o600 });
    }
    const created = await json(["init", "--owner", "ops", "--witness", w.url, "--verifier-key", w.verifierKey, ...override, "--reason", "install check: witnessed history with an override"], env);
    ok(created, `init with ${override[0]}`);
    assert.equal(created.value.witnesses.length, 1);
    const status = (await json(["witness", "status"], env)).value;
    assert.equal(status.policy.requireOnOpen, true);
    const { openHistoryStore } = await import("@ramex-labs/irontrellis");
    const events = openHistoryStore(history, { inspect: true, witness: false }).state().events;
    assert.ok(events.some((e) => e.type === "OVERRIDE_DISPOSITION_RECORDED"), "the override's disposition is in the history");
    ok(await run(["verify"], env), "the new history verifies with its witness");
  });
}

test("init --witness with one witness warns that losing it can lock the history; without requireOnOpen it does not", async (t) => {
  const w = await startFakeWitness({ name: "cli-one-witness", seed: 52 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-one-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const init = (name, more = []) => json(["init", "--owner", "ops", ...more], { IRONTRELLIS_HISTORY: join(dir, name) });
  const witness = ["--witness", w.url, "--verifier-key", w.verifierKey];
  const warned = await init("one.jsonl", witness);
  ok(warned);
  assert.match(warned.stderr, /WARNING  This history has one witness\. .*not even to stop an agent; if it is gone for good, the history can stay locked\./);
  assert.match(warned.stderr, /irontrellis witness add <url> --verifier-key <key> --quorum 2\), or create the history with --no-require-on-open\./);
  for (const [name, more] of [["lax.jsonl", [...witness, "--no-require-on-open", "--reason", "an outage must not stop the owner"]], ["none.jsonl", []]]) {
    const quiet = await init(name, more);
    ok(quiet);
    assert.doesNotMatch(quiet.stderr, /one witness/, name);
  }
});

test("checkpoint verify: a newer copy is not compared, also when the witnesses are asked at the open; the answer then says that theirs can be a cached one", async (t) => {
  const w = await startFakeWitness({ name: "cli-not-compared", seed: 57 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  for (const [name, more, cached] of [["asked", [], " A required witness check can use a cached answer. This result does not rule out a newer copy."], ["not-asked", ["--no-require-on-open", "--reason", "an outage must not stop the owner"], ""]]) {
    const env = { IRONTRELLIS_HISTORY: join(dir, `${name}.jsonl`) };
    ok(await run(["init", "--owner", "ops", "--witness", w.url, "--verifier-key", w.verifierKey, "--mode", "sync", ...more], env));
    const checked = await json(["checkpoint", "verify"], env);
    ok(checked);
    const list = ["the published history id", "the published first owner keys", "a newer copy"];
    assert.deepEqual(checked.value.notCompared, list, name);
    const human = await run(["checkpoint", "verify"], env);
    assert.ok(human.stdout.trimEnd().endsWith(`\nNot compared with: ${list.join(", ")}.${cached}`), human.stdout);
  }
});

test("owner rotate-key with a witness down: the output says to keep the retired key until every witness has recorded the rotation (never to destroy it); witness status shows the rotation pending, then recorded", async (t) => {
  const w = await startFakeWitness({ name: "cli-rotation-witness", seed: 51 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops", "--witness", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"], env));
  // A-39.3: init --witness turns requireOnOpen on unless --no-require-on-open.
  assert.equal((await json(["witness", "status"], env)).value.policy.requireOnOpen, true);
  w.down = true;
  // WITNESS-DESIGN §11.2: the default two-phase rotation needs every bound witness; it aborts and writes nothing.
  const aborted = await json(["owner", "rotate-key", "--reason", "scheduled"], env);
  assert.equal(aborted.value.error.code, "WITNESS_UNAVAILABLE");
  assert.match(aborted.value.error.message, /rotation needs every bound witness; retry, or rotate with --emergency/);
  assert.equal(existsSync(`${history}.rotation.pending.json`), false);
  const rotated = await run(["owner", "rotate-key", "--reason", "scheduled", "--emergency"], env);
  ok(rotated);
  assert.match(rotated.stdout, /ROTATION INCOMPLETE/);
  assert.match(rotated.stdout, /bundle\s+.*key-event-\d+\.bundle\.json/);
  assert.doesNotMatch(rotated.stdout, /destroy it[,.]/i);
  assert.match(rotated.stdout, /Do not destroy it yet/);
  assert.match(rotated.stdout, /offline and backed up until every witness bound to the history has recorded the rotation \(irontrellis witness status shows it per witness\)/);
  w.down = false;
  const pending = await json(["witness", "status"], env);
  assert.deepEqual([pending.value.keyRotations, pending.value.commitmentRotations], [1, 0]);
  assert.equal(pending.value.witnesses[0].pendingRotations, 1, JSON.stringify(pending.value.witnesses[0]));
  const text = await run(["witness", "status"], env);
  assert.match(text.stdout, /rotations\s+PENDING: 1 of 1 not recorded yet: until it records them this witness still accepts heads signed by the retired key \(a leaked key can still fork it\); run irontrellis witness sync\. The retired key file\(s\) are still needed/);
  assert.match(text.stdout, /signed minimum\s+quorum 1 of the 1 bound witness/);
  assert.match(text.stdout, /in the history · ROTATION INCOMPLETE: rotation confirmation pending/);
  assert.doesNotMatch(text.stdout, /each recorded by every witness/, "not in the same report");
  assert.match(text.stdout, /Keep each retired owner key file/);
  ok(await run(["witness", "sync"], env));
  const recorded = await json(["witness", "status"], env);
  ok(recorded);
  assert.equal(recorded.value.witnesses[0].pendingRotations, 0);
  assert.match((await run(["witness", "status"], env)).stdout, /rotations\s+recorded \(every key, commitment-only and policy rotation\)/);
  const offline = await json(["witness", "status", "--no-remote"], env);
  assert.equal(offline.value.witnesses[0].pendingRotations, null, "not asked: unknown");
});

test("owner commit-next-key --emergency with a witness down: the text says that the witness does not have it yet and names the bundle; without a bound witness it says neither", async (t) => {
  const w = await startFakeWitness({ name: "cli-commitment-witness", seed: 52 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const bare = ["--owner", "ops", "--no-next-key", "--reason", "test: the commitment comes later"];
  const env = { IRONTRELLIS_HISTORY: join(dir, "history.jsonl") }, alone = { IRONTRELLIS_HISTORY: join(dir, "alone.jsonl") };
  ok(await run(["init", ...bare, "--witness", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"], env));
  ok(await run(["init", ...bare], alone));
  w.down = true;
  const commit = ["owner", "commit-next-key", "--emergency", "--reason", "the witness is down"];
  const done = await run(commit, env);
  ok(done);
  assert.match(done.stdout, /COMMITMENT INCOMPLETE: a bound witness has not recorded this commitment yet\. The bundle above hands it over offline\. When the witness answers, deliver it with irontrellis witness sync\n/);
  assert.match(done.stdout, /bundle\s+.*key-event-\d+\.bundle\.json/);
  const none = await run(commit, alone);
  ok(none);
  assert.doesNotMatch(none.stdout, /INCOMPLETE/);
});

// The 31 Oct 2026 security review (verify --accept-rollback): verify re-pinned at open without the witness guard repin
// applies. Both commands now write an accepted rollback through the same store path, so a history whose bound witness
// holds a later head than the copy is refused the same way by both, and nothing is re-pinned.
test("verify --accept-rollback and repin --accept-rollback both refuse a copy whose witness holds a later head, with the same code; the pin is untouched", async (t) => {
  const w = await startFakeWitness({ name: "cli-accept-rollback-guard" });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "sync", "--cache-ms", "0"], env));
  ok(await run(["agent", "create", "agent:a"], env));
  const older = readFileSync(history);
  for (const id of ["agent:b", "agent:c"]) ok(await run(["agent", "create", id], env));
  // Only the history file goes back: its pin and the witness side file still hold the later head.
  writeFileSync(history, older, { mode: 0o600 });
  const pinBefore = readFileSync(`${history}.head`), statements = w.state.statements.length;
  const repinned = await json(["repin", "--accept-rollback", "--reason", "test: accept the older copy (repin)"], env);
  const verified = await json(["verify", "--accept-rollback", "--reason", "test: accept the older copy (verify)"], env);
  assert.notEqual(repinned.code, 0, `repin refused: ${JSON.stringify(repinned.value)}`);
  assert.notEqual(verified.code, 0, `verify refused: ${JSON.stringify(verified.value)}`);
  assert.equal(verified.value.error.code, repinned.value.error.code, "the same refusal from both commands");
  assert.deepEqual(readFileSync(`${history}.head`), pinBefore, "nothing was re-pinned");
  assert.match((await run(["verify", "--accept-rollback", "--reason", "test: accept the older copy (text)"], env)).stdout, /--accept-rollback: nothing was re-pinned/);
  assert.equal(w.state.statements.length, statements, "no statement for the rolled-back copy");
});

// An async witness that is away for the check before a write and back for the submission after it: what it then shows comes
// after the append, so the answer is the committed outcome, never "nothing was changed".
for (const [finding, args] of [["ROLLBACK_DETECTED", ["agent", "create", "late"]], ["WITNESS_SPLIT_VIEW", ["budget", "declare", "late", "--count-cap", "5"]]]) {
  test(`${finding} found by the submission after a recorded write (${args.slice(0, 2).join(" ")}) is COMMITTED_WITH_FINDING, exit 4, with the event's id`, async (t) => {
    const w = await startFakeWitness({ name: "cli-late-evidence" });
    t.after(() => w.close());
    const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-")));
    t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
    const own = join(dir, "own"), history = join(own, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
    mkdirSync(own, { mode: 0o700 });
    ok(await run(["init", "--owner", "ops"], env));
    ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--mode", "async"], env));
    if (finding === "ROLLBACK_DETECTED") {
      // Another copy of the same history writes first.
      cpSync(own, join(dir, "copy"), { recursive: true });
      ok(await run(["agent", "create", "elsewhere"], { IRONTRELLIS_HISTORY: join(dir, "copy", "h.jsonl") }));
    } else w.splitView();
    const recorded = () => readFileSync(history, "utf8").trimEnd().split("\n").length;
    const before = recorded();
    Object.defineProperty(w.state, "down", { configurable: true, get: () => recorded() === before });
    const late = await json(args, env);
    assert.equal(recorded(), before + 1, "the event is in the history");
    assert.equal(late.code, 4, late.stdout + late.stderr);
    assert.equal(late.value.error.code, "COMMITTED_WITH_FINDING");
    assert.equal(late.value.error.context.finding.code, finding);
    assert.ok(readFileSync(history, "utf8").trimEnd().split("\n").at(-1).includes(late.value.error.context.eventId), "the id is the recorded event's");
    assert.doesNotMatch(late.stdout + late.stderr, /[Nn]othing was (changed|written)/);
    // Contrast: the next write meets the evidence before its append, and is refused with nothing recorded.
    const next = await json(["agent", "create", "after"], env);
    assert.equal(next.code, 1, next.stdout + next.stderr);
    assert.equal(next.value.error.code, finding);
    assert.equal(recorded(), before + 1);
  });
}

// ---------------------------------------------------------------- witness add on a pre-rotated history, token-gated witness
// Imports for the tests below (hoisted; kept here so the line numbers above stay as cited elsewhere).

const WITNESS_BIN = resolve(here, "../../witness/bin/irontrellis-witness.mjs");
/** The real witness server (packages/witness), started as scripts/verify-install.mjs starts it: init, token create, serve. */
async function startTokenWitness(t, dir) {
  assert.ok(existsSync(resolve(here, "../../witness/dist/cli.js")), "build packages/witness first: pnpm -r build");
  const data = join(dir, "witness-data");
  const witnessCli = async (args) => {
    const r = await runBounded(process.execPath, [WITNESS_BIN, ...args, "--json"], { env: { ...process.env, NO_COLOR: "1" } });
    assert.equal(r.code, 0, `irontrellis-witness ${args.join(" ")}\n${r.stdout}\n${r.stderr}`);
    return JSON.parse(r.stdout);
  };
  const { verifierKey } = await witnessCli(["init", "--data", data, "--name", "cli-prerotated.witness"]);
  const { token } = await witnessCli(["token", "create", "--data", data]);
  assert.match(token, /^itw_/);
  const child = spawnBounded(process.execPath, [WITNESS_BIN, "serve", "--data", data, "--listen", "127.0.0.1:0"],
    { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, NO_COLOR: "1" } }, { limitMs: 600_000, signal: t.signal });
  t.after(() => killTree(child));
  const url = await new Promise((resolveUrl, reject) => {
    let buffer = "";
    child.stderr.setEncoding("utf8").on("data", (chunk) => {
      buffer += chunk;
      for (let newline; (newline = buffer.indexOf("\n")) >= 0;) {
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        try { const entry = JSON.parse(line); if (entry.msg === "listening") resolveUrl(entry.url); } catch { /* not a log line */ }
      }
    });
    child.once("exit", (code) => reject(new Error(`irontrellis-witness serve exited (${code}) before it listened`)));
  });
  return { url, verifierKey, token };
}

// The verify-install row "witness add on an existing history, status, sync; rotate-key again": on test129 (10 Dec 2026) witness add,
// on a history whose owner key was rotated once with a pre-committed next key, to a token-gated witness that already holds another
// history, exited 1 with WITNESS_UNAVAILABLE after about 10 s; GitHub's packed-install runs passed it and 7 retries passed, so its
// cause is not determined. The same flow here, through the CLI against the real witness server: the binding receipt, sync, a
// second rotation recorded by the witness and verify, bounded by the test's timeout; witness add's latency is logged, not judged
// (it includes the CLI's start-up and scheduling).
test("witness add on a history rotated once (next key kept offline), to a token-gated witness that already holds another history: bound with its receipt; then sync, a second rotation recorded by the witness, verify ok", { timeout: 180_000 }, async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-witness-prerotated-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const w = await startTokenWitness(t, dir);

  // The witness already holds another history: one bound from its first write (verify-install's "init --witness" row).
  mkdirSync(join(dir, "other"), { mode: 0o700 });
  const otherEnv = { IRONTRELLIS_HISTORY: join(dir, "other", "history.jsonl") };
  ok(await run(["init", "--owner", "ops", "--witness", w.url, "--verifier-key", w.verifierKey, "--token", w.token, "--mode", "sync"], otherEnv));
  ok(await run(["agent", "create", "agent:other"], otherEnv));

  // The history: events made through the CLI, then one owner key rotation onto the next key kept in another folder.
  mkdirSync(join(dir, "main"), { mode: 0o700 });
  const history = join(dir, "main", "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["agent", "create", "bea"], env));
  ok(await run(["grant", "collect", "--to", "bea", "--actions", "read", "--resources", "incident:42", "--expires", "+12h"], env));
  mkdirSync(join(dir, "offline"), { mode: 0o700 });
  const nextKey = join(dir, "offline", "history.jsonl.owner-next-key.json");
  renameSync(`${history}.owner-next-key.json`, nextKey);
  ok(await run(["owner", "rotate-key", "--next-key", nextKey, "--reason", "test: scheduled rotation, next key kept offline"], env));

  const started = performance.now();
  const added = await json(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--token", w.token, "--quorum", "1", "--mode", "async"], env);
  const elapsedMs = performance.now() - started;
  ok(added);
  assert.equal(added.value.bound, true, JSON.stringify(added.value));
  assert.equal(added.value.registered, true, "the binding carries the registration receipt");
  t.diagnostic(`witness add took ${Math.round(elapsedMs)} ms (CLI start-up included; logged, not judged)`);

  ok(await run(["witness", "sync"], env));
  // The first rotation left a fresh next key beside the history; the second rotation uses it and must reach the witness first.
  ok(await run(["owner", "rotate-key", "--reason", "test: second rotation with a bound witness"], env));
  const status = await json(["witness", "status"], env);
  ok(status);
  assert.equal(status.value.keyRotations, 2);
  assert.equal(status.value.witnesses[0].pendingRotations, 0, JSON.stringify(status.value.witnesses[0]));
  const verified = await json(["verify"], env);
  ok(verified);
  assert.equal(verified.value.ok, true, JSON.stringify(verified.value.failures));
});
