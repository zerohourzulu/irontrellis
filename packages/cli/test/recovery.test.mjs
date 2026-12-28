// Owner recovery through the CLI, including local mixed quorums
// and a single-signature disposition after two revealed keys supply their proofs in separate processes.
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { runBounded, spawnBounded } from "./support/bounded-child.mjs";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { helperApprovedEnv } from "./support/windows-helper.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const core = await import("@ramex-labs/irontrellis");
// MR-469: this test process is the operator's own program (its API calls are compared with the irontrellis CLI's, which declares
// itself the operator's), so it may read a witness policy its account owns.
core.setWitnessPolicyReader("operator");
// MR-464: on Windows the recoveries here publish through the f24 helper, approved for the test (support/windows-helper.mjs).
const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...helperApprovedEnv() };
const run = (args) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", input: "", env }, 60_000);
  let value; try { value = JSON.parse(r.stdout); } catch { value = undefined; }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, value };
};
const state = (history) => core.openHistoryStore(history, { inspect: true, witness: false }).state();
/**
 * `run`, spawned asynchronously: needed whenever the CLI may reach a server this test process hosts (a fake witness).
 * spawnSync would block this process's event loop, so the fake could not answer and a request would time out, which can
 * make a test pass for the wrong reason (Astra's observation of run-139).
 */
// MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
const runAsync = (args, extraEnv = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...env, ...extraEnv }, stdio: ["ignore", "pipe", "pipe"] })
  .then(({ code, stdout, stderr }) => { let value; try { value = JSON.parse(stdout); } catch { value = undefined; } return { code, stdout, stderr, value }; });

import { recoverable } from "./support/recovery-fixture.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

/** Every 0x + 64-hex value in a key file that is not its public key: its private material. */
const secretsOf = (file, publicKey) => [...readFileSync(file, "utf8").matchAll(/0x[0-9a-f]{64}/g)].map((m) => m[0]).filter((v) => v !== publicKey);

for (const versionSet of ["2.0", "2.1", "2.2"]) {
  for (const threshold of [1, 2]) {
    test(`recovery below 2.3 refuses preview and write alike at ${versionSet} with threshold ${threshold}`, async (t) => {
      // Signed by the parent release before new recovery setup on these versions was refused.
      const fixture = JSON.parse(readFileSync(join(here, "fixtures", "pre23-recovery", versionSet + "-" + threshold + ".json"), "utf8"));
      const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-legacy-recovery-")));
      t.after(() => rmSync(dir, { recursive: true, force: true }));
      const history = join(dir, "history.jsonl");
      writeFileSync(history, fixture.history.map(row => JSON.stringify(row)).join("\n") + "\n");
      writeFileSync(history + ".head", JSON.stringify(fixture.pin) + "\n");
      const original = state(history);
      assert.equal(core.historyVersionSetOf(original), versionSet);
      assert.deepEqual(original.ownerKeyEpochs.at(-1).policy, {threshold, recovery:"COMMITTED_NEXT_KEYS"});
      const before = readFileSync(history);
      const args = ["owner", "recover", "--history", history, "--reveal-elsewhere", fixture.revealed.map(k => k.keyId + "=" + k.credential).join(","),
        "--new-next-public-key", core.generateKeyPair("ed25519", "next:new").credential, "--reason", "recovery rehearsal", "--json"];
      const dry = run([...args, "--dry-run"]);
      const live = run([...args, "--yes"]);
      assert.equal(dry.code, 1);
      assert.equal(live.code, 1);
      assert.equal(live.value.error.code, "OVERRIDE_NEEDS_VERSION_2_3");
      assert.equal(dry.value.error.code, live.value.error.code);
      assert.equal(dry.value.error.message, live.value.error.message);
      assert.deepEqual(dry.value.error.context, live.value.error.context);
      assert.match(live.value.error.message, /current owner keys/);
      assert.equal(dry.value.plan, undefined);
      assert.deepEqual(readFileSync(history), before);
      assert.equal(existsSync(`${history}.dispositions.jsonl`), false);
    });
  }
}

for (const directory of [false, true]) test(`local mixed quorum (directory ${directory}): dry run writes nothing; --yes required off a terminal; a mixed quorum (owner:1 here + next:1) keeps owner:1 and retires owner:2; owner status shows the recovery`, async (t) => {
  const r = await recoverable(t, { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" });
  const before = state(r.history).events.length;
  const args = ["owner", "recover", "--next-key", join(r.keys, "n1.json"), "--keep-owner-key", "owner:1", "--new-next-public-key", `${r.x1.credential},${r.x2.credential}`, "--history", r.history];
  const exchange = join(r.dir, "exchange");
  if (directory) {
    mkdirSync(exchange, { mode: 0o700 });
    args.push("--cosign-dir", exchange);
  }
  const dry = run([...args, "--dry-run", "--json"]);
  assert.equal(dry.code, 0, dry.stderr);
  assert.deepEqual(dry.value.plan.ownerKeys.map((k) => k.keyId), ["owner:1", "next:1"]);
  assert.deepEqual(dry.value.plan.retired, ["owner:2"]);
  assert.equal(dry.value.plan.droppedCommitments.length, 1, "next:2 committed, not revealed, not listed: dropped");
  assert.deepEqual(dry.value.plan.signHere, ["next:1", "owner:1"], "the revealed key first; the current key fills the quorum");
  const human = run([...args, "--dry-run"]);
  assert.match(human.stdout, /^DRY RUN {2}nothing was signed or written/m);
  assert.match(human.stdout, /new owner keys {4}owner:1 \(kept\), next:1 \(revealed committed next key\)/);
  assert.match(human.stdout, /dropped {11}0x[0-9a-f]{64} \(committed, not revealed, not committed again\)/);
  assert.equal(state(r.history).events.length, before);
  const unconfirmed = run([...args, "--reason", "test: recover with the committed next key", "--json"]);
  assert.equal(unconfirmed.value.error.code, "RECOVERY_CONFIRMATION_REQUIRED");
  assert.equal(state(r.history).events.length, before);
  const done = run([...args, "--yes", "--reason", "test: recover with the committed next key", "--json"]);
  assert.equal(done.code, 0, `${done.stdout}\n${done.stderr}`);
  assert.deepEqual([done.value.recovered, done.value.ownerKeys, done.value.revealed, done.value.kept, done.value.retired], [true, ["owner:1", "next:1"], ["next:1"], ["owner:1"], ["owner:2"]]);
  assert.equal(done.value.nextKeyDigests.length, 2);
  const record = state(r.history).events.find(event => event.id === done.value.dispositionEventIds[0]);
  assert.deepEqual(new Set([record.data.controlAuthorization.keyId, ...record.data.additionalControlAuthorizations.map(s => s.keyId)]), new Set(["owner:1", "next:1"]));
  if (directory) assert.deepEqual(readdirSync(exchange), []);
  const status = run(["owner", "status", "--history", r.history, "--json"]);
  assert.equal(status.value.lastRecovery.eventId, done.value.eventId);
  assert.match(run(["owner", "status", "--history", r.history]).stdout, /last recovery\s+position \d+ .* · revealed next:1 · dropped 1 committed key/);
  assert.equal(run(["verify", "--history", r.history, "--json"]).code, 0);
});

test("a local owner needed only by the recovered disposition signs without a directory exchange", async t => {
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS", byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } });
  const dir = join(r.dir, "approvals");
  mkdirSync(dir, { mode: 0o700 });
  const args = ["owner", "recover", "--history", r.history, "--next-key", join(r.keys, "n1.json"),
    "--keep-owner-key", "owner:1", "--new-next-public-key", r.x1.credential, "--reason", "local recovery",
    "--cosign-dir", dir, "--cosign-timeout", "5s", "--json"];
  const dry = run([...args, "--dry-run"]);
  assert.equal(dry.code, 0, dry.stdout);
  assert.deepEqual(dry.value.plan.signHere, ["next:1"]);
  assert.deepEqual(new Set(dry.value.plan.dispositionApprovals.local), new Set(["next:1", "owner:1"]));
  const live = run([...args, "--yes"]);
  assert.equal(live.code, 0, live.stdout);
  assert.deepEqual(readdirSync(dir), []);
  assert.equal(run(["verify", "--history", r.history, "--json"]).code, 0);
});

test("recovery preview and write give the same refusal for the recovered quorum and an absent local disposition signer", async (t) => {
  const r = await recoverable(t, {threshold:1, recovery:"COMMITTED_NEXT_KEYS"});
  const original = readFileSync(r.history);
  const policy = join(r.dir, "policy.json");
  writeFileSync(policy, JSON.stringify({threshold:2}));
  for (const [input, detail] of [
    [["--next-key", join(r.keys,"n1.json"), "--keep-owner-key", "owner:2", "--owner-policy", policy], /recovered owner policy needs 2/],
    [["--reveal-elsewhere", `next:1=${r.n1.credential}`], /No recovered owner key is available here/],
  ]) {
    const args = ["owner","recover","--history",r.history,"--new-next-public-key",r.x1.credential,...input,"--json"];
    const dry = run([...args,"--dry-run"]);
    const real = run([...args,"--yes","--reason","check disposition admission"]);
    assert.equal(dry.code,1,dry.stdout);
    assert.equal(real.code,1,real.stdout);
    assert.deepEqual(dry.value.error,real.value.error);
    assert.match(dry.value.error.message,detail);
    assert.deepEqual(readFileSync(r.history),original);
  }
});

test("recovery disposition signer follows the recovered policy across compound flags", async (t) => {
  for (const reset of [false, true]) {
    const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
    const policy = join(r.dir, "incoming.json");
    writeFileSync(policy, JSON.stringify({ threshold: 1, keyClasses: { "owner:1": "AGENT" } }));
    const args = ["owner", "recover", "--history", r.history, "--next-key", join(r.keys, "n1.json"),
      "--keep-owner-key", "owner:1", "--new-next-public-key", r.x1.credential, "--emergency",
      ...(reset ? ["--reset-policy"] : ["--owner-policy", policy]), "--reason", "test recovery signer selection"];
    const paths = ["owner recover", "owner recover --emergency", ...(reset ? ["owner recover --reset-policy"] : [])];
    const signer = reset ? "owner:1" : "next:1";
    const original = readFileSync(r.history);
    const dry = run([...args, "--dry-run", "--json"]);
    assert.equal(dry.code, 0, dry.stdout);
    assert.deepEqual(readFileSync(r.history), original);
    const live = run([...args, "--yes", "--json"]);
    assert.equal(live.code, 0, live.stdout + live.stderr);
    assert.equal(dry.value.plan.dispositionSigner, signer);
    assert.deepEqual(dry.value.dispositionPaths, paths);
    assert.deepEqual(dry.value.plan.signHere, ["next:1"]);
    assert.deepEqual(dry.value.plan.pendingProofs, []);
    for (const path of paths) assert.ok(live.stderr.includes(path + " will be signed by " + signer));
    const events = state(r.history).events;
    const index = events.findIndex(event => event.id === live.value.eventId);
    assert.ok(index >= 0);
    assert.deepEqual(events[index].data.nextKeyAuthorizations.map(entry => entry.keyId), ["next:1"]);
    const records = events.slice(index + 1, index + 1 + paths.length);
    assert.deepEqual(records.map(record => record.id), live.value.dispositionEventIds);
    assert.deepEqual(records.map(record => record.data.path), paths);
    for (const record of records) {
      assert.equal(record.type, "OVERRIDE_DISPOSITION_RECORDED");
      assert.equal(record.data.controlAuthorization.keyId, signer);
      assert.deepEqual(record.data.coveredEventIds, [live.value.eventId]);
    }
    assert.equal(run(["verify", "--history", r.history, "--json"]).code, 0);
  }
});

test("recovery disposition signer must be eligible before confirmation", async (t) => {
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  const policy = join(r.dir, "incoming.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1, keyClasses: { "next:1": "AGENT" } }));
  const args = ["owner", "recover", "--history", r.history, "--next-key", join(r.keys, "n1.json"),
    "--keep-owner-key", "owner:2", "--owner-policy", policy, "--new-next-public-key", r.x1.credential,
    "--reason", "test disposition signer eligibility", "--json"];
  const files = [r.history, r.history + ".head", core.ownerKeyPathFor(r.history), join(r.keys, "n1.json")];
  const original = files.map(file => readFileSync(file));
  const dry = run([...args, "--dry-run"]);
  assert.equal(dry.code, 1, dry.stdout);
  assert.equal(dry.value.error.context.reason, "DISPOSITION_SIGNATURE_REQUIRED");
  const live = run([...args, "--yes"]);
  assert.equal(live.code, 1, live.stdout);
  assert.deepEqual(live.value.error, dry.value.error);
  assert.doesNotMatch(live.stderr, /RECOVERY PLAN/);
  assert.deepEqual(files.map(file => readFileSync(file)), original);
  const log = core.readDispositionLog(r.history + ".dispositions.jsonl");
  assert.deepEqual(core.openIntents(log), []);
  assert.ok(log.lines.some(line => line.kind === "outcome" && line.result === "not-applied"));
});

test("an emergency rotation into a two-signature policy closes its intent and preserves the keys and history", async (t) => {
  const r = await recoverable(t, { threshold: 1 });
  const policy = join(r.dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 2 }));
  const paths = [r.history, core.ownerKeyPathFor(r.history), join(r.keys, "n1.json")];
  const before = paths.map(path => readFileSync(path));
  const result = run(["owner", "rotate-key", "--emergency", "--owner-policy", policy,
    "--next-key", paths[2], "--new-next-public-key", r.x1.credential,
    "--history", r.history, "--reason", "test incoming owner quorum", "--json"]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  // The CLI replaces all owner keys with one. That request is rejected while validating the proposed policy.
  assert.equal(result.value.error.context.code, "EVENT_DATA_INVALID", result.stdout);
  assert.match(result.value.error.message, /exceeds the 1 distinct owner credential/);
  // The API also supports retiring only owner:1. Keep owner:2 so the incoming threshold is valid and exercise
  // the post-rotation disposition check, using the CLI's real intent/outcome writer.
  const { withOverrides } = await import("../dist/overrides.js");
  const h = core.openLocalOwner({historyFile:r.history, domain:state(r.history).genesis.domain, owner:"operations", controller:"operator", now:Date.now});
  try {
    await assert.rejects(withOverrides({
      uses: [{path:"owner rotate-key --emergency", readOnly:false}], args:[], historyPath:r.history,
      history:{path:r.history, historyId:state(r.history).eventHistoryHashes[0]}, comment:{given:"test incoming owner quorum", isTTY:false}, show:()=>{},
    }, run => h.withDisposition(run.sameAppendAll(), () => h.rotateOwnerKey({
      nextKeyFile:paths[2], retire:["owner:1"], emergency:true, ownerPolicy:{threshold:2}, reason:"test incoming owner quorum",
    }))), error => error.code === "CONTROL_AUTHORIZATION_INVALID" && error.detail?.reason === "DISPOSITION_SIGNATURE_REQUIRED");
  } finally { h.close(); }
  assert.deepEqual(paths.map(path => readFileSync(path)), before);
  assert.equal(existsSync(core.pendingOwnerKeyPathFor(r.history)), false);
  assert.equal(existsSync(core.pendingNextOwnerKeyPathFor(r.history)), false);
  const log = core.readDispositionLog(`${r.history}.dispositions.jsonl`);
  assert.equal(core.openIntents(log).length, 0);
  assert.equal(log.lines.filter(line => line.kind === "outcome" && line.result === "not-applied").length, 2);
});

test("an anchor override checks the disposition quorum before creating publisher material", async (t) => {
  const r = await recoverable(t, { threshold: 2 });
  const logKey = join(r.dir, "log.pem"), publisher = join(r.dir, "publisher.pem");
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  writeFileSync(logKey, publicKey.export({ format: "pem", type: "spki" }));
  const before = readFileSync(r.history);
  const refused = run(["anchor", "--kind", "rekor", "--url", "http://127.0.0.1:1", "--log-key", logKey, "--log-origin", "test.local",
    "--allow-remote", "--reason", "verify disposition authority before submission", "--publisher-key", publisher,
    "--history", r.history, "--json"]);
  assert.equal(refused.value?.error?.code, "CONTROL_AUTHORIZATION_INVALID", refused.stdout + refused.stderr);
  assert.equal(existsSync(publisher), false);
  assert.deepEqual(readFileSync(r.history), before);
});

test("owner recover, two revealed keys across two processes under a single-signature disposition policy: next:1 signs here, the second committed key signs elsewhere (cosign --key <next-key file>) under the id the recovery gives it; no private key in any output or file", async (t) => {
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  // Every current key is gone from this host: a pure recovery.
  renameSync(core.ownerKeyPathFor(r.history), join(r.keys, "stolen-owner-1.json"));
  const cosignDir = join(r.dir, "cosign");
  mkdirSync(cosignDir, { mode: 0o700 });
  const args = ["owner", "recover", "--next-key", join(r.keys, "n1.json"), "--reveal-elsewhere", `recovered:2=${r.n2.credential}`, "--new-next-public-key", r.x1.credential,
    "--cosign-dir", cosignDir, "--cosign-timeout", "60s", "--yes", "--reason", "test: pure recovery signed in two processes", "--history", r.history, "--json"];
  // MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
  const child = spawnBounded(process.execPath, [BIN, ...args], { env, stdio: ["ignore", "pipe", "pipe"] }, { limitMs: 120_000 });
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; });
  const exited = child.ended.then(({ code }) => code);
  let prepared;
  for (let i = 0; i < 300 && prepared === undefined; i += 1) {
    prepared = readdirSync(cosignDir).find((n) => n.endsWith(".prepared.json"));
    if (prepared === undefined) await new Promise((done) => setTimeout(done, 100));
  }
  assert.ok(prepared, `no prepared file appeared; stdout: ${stdout}; stderr: ${stderr}`);
  const doc = JSON.parse(readFileSync(join(cosignDir, prepared), "utf8"));
  assert.deepEqual(doc.mustSign, ["recovered:2"]);
  assert.deepEqual(doc.signed, ["next:1"]);
  const signed = run(["cosign", join(cosignDir, prepared), "--key", join(r.keys, "n2.json"), "--yes", "--json"]);
  assert.equal(signed.code, 0, signed.stderr);
  assert.equal(signed.value.keyId, "recovered:2", "the next-key file signs under the id the recovery gave its key");
  const describe = run(["cosign", join(cosignDir, prepared), "--key", join(r.keys, "n2.json"), "--out", join(r.dir, "second.json"), "--yes"]);
  assert.match(describe.stdout, /RECOVERY {3}recovered:2: committed next key\(s\), not in force, revealed by this rotation/);
  const code = await exited;
  assert.equal(code, 0, `${stdout}\n${stderr}`);
  const value = JSON.parse(stdout);
  assert.deepEqual([value.ownerKeys, value.revealed, value.retired], [["next:1", "recovered:2"], ["next:1", "recovered:2"], ["owner:1", "owner:2"]]);
  const timeline = state(r.history).events;
  const position = timeline.findIndex(event => event.id === value.eventId);
  assert.ok(position >= 0);
  const rotation = timeline[position], disposition = timeline[position + 1];
  assert.equal(disposition.type, "OVERRIDE_DISPOSITION_RECORDED");
  assert.deepEqual(disposition.data.coveredEventIds, [rotation.id]);
  assert.deepEqual(rotation.data.nextKeyAuthorizations.map((p) => p.keyId), ["next:1", "recovered:2"], "the second key's one signature is its proof of possession too");
  assert.match(stderr, /recovered:2 \(revealed committed next keys: each must sign/);
  // No private key anywhere but in its own key file.
  const secrets = [...secretsOf(join(r.keys, "n1.json"), r.n1.credential), ...secretsOf(join(r.keys, "n2.json"), r.n2.credential)];
  assert.ok(secrets.length >= 2, "the scan found the key files' private material");
  const texts = [stdout, stderr, signed.stdout, signed.stderr, describe.stdout];
  const files = [r.dir, cosignDir].flatMap((d) => readdirSync(d).map((n) => join(d, n))).filter((f) => statSync(f).isFile());
  for (const secret of secrets) {
    assert.equal(texts.some((s) => s.includes(secret) || s.includes(secret.slice(2))), false, "a private key in the output");
    for (const f of files) assert.equal(readFileSync(f, "utf8").includes(secret.slice(2)), false, `a private key in ${f}`);
  }
  assert.equal(run(["verify", "--history", r.history, "--json"]).code, 0);
});

test("owner recover refusals, nothing signed or written: an uncommitted next key, no new commitment, recovery not enabled", async (t) => {
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  const before = state(r.history).events.length;
  const stray = core.createNextOwnerKeyFile(join(r.keys, "stray.json"), "stray:1");
  void stray;
  const bad = run(["owner", "recover", "--next-key", join(r.keys, "stray.json"), "--new-next-public-key", r.x1.credential, "--yes", "--reason", "test: reach the uncommitted-key refusal", "--history", r.history, "--json"]);
  assert.equal(bad.code !== 0, true);
  assert.match(JSON.stringify(bad.value?.error ?? {}), /KEY_NOT_COMMITTED|not one of the next keys/);
  const none = run(["owner", "recover", "--next-key", join(r.keys, "n1.json"), "--yes", "--reason", "test: reach the missing-commitment refusal", "--history", r.history, "--json"]);
  assert.equal(none.value.error.code, "USAGE");
  assert.equal(state(r.history).events.length, before);
  const plain = await recoverable(t, { threshold: 1 });
  const off = run(["owner", "recover", "--next-key", join(plain.keys, "n1.json"), "--new-next-public-key", plain.x1.credential, "--yes", "--reason", "test: reach the recovery-not-enabled refusal", "--history", plain.history, "--json"]);
  assert.match(JSON.stringify(off.value?.error ?? {}), /RECOVERY_NOT_ENABLED/);
});

test("owner recover --dry-run only inspects (Astra's block on 874a870): with a prepared recovery outstanding it refuses ROTATION_PENDING, sends nothing and changes no file; the real recover then reconciles it", async (t) => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const { createHash } = await import("node:crypto");
  const w = await startFakeWitness({ name: "cli-rec-dry", seed: 611 });
  t.after(() => w.close());
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-recover-dry-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl"), keys = join(dir, "keys");
  mkdirSync(keys, { mode: 0o700 });
  // The lost answer: the witness records the recovery's key event, the answer never arrives.
  let delivering = false, armed = false;
  const fetch = async (url, init) => {
    const u = new URL(url);
    if (armed && init?.method === "POST" && u.pathname.endsWith("/key-events")) { delivering = true; const r = await globalThis.fetch(url, init); await r.text(); throw new TypeError("fetch failed: connection reset (test)"); }
    if (delivering) throw new TypeError("fetch failed: connection refused (test)");
    return globalThis.fetch(url, init);
  };
  const witness = { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", fetch };
  const base = { historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() };
  const owner = await core.createLocalOwner({ ...base, witness, nextKey: false });
  await owner.createAgent({ id: "bea" });
  const n1 = core.createNextOwnerKeyFile(join(keys, "n1.json"), "next:1");
  const keyFile = core.loadOwnerKeyFile(core.ownerKeyPathFor(history));
  const prepared = await owner.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: owner.ownerKeyStatus().ownerKeys, nextKeyDigests: [core.ownerKeyDigest({ keyId: n1.keyId, scheme: n1.scheme, credential: n1.credential })], ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
  await owner.submitControlEvent(prepared, [await core.authorizeControlEvent(keyFile, prepared)]);
  await owner.flush();
  const x1 = core.generateKeyPair("ed25519", "x:1");
  armed = true; // only the recovery's own delivery loses its answer (the setup's policy rotation is a key event too)
  await assert.rejects(owner.recoverOwnerKeys({ revealed: [n1], nextPublicKeys: [x1.credential] }), (e) => e.detail?.reason === "ROTATION_OUTCOME_UNKNOWN");
  owner.close();
  const pending = `${history}.rotation.pending.json`;
  assert.ok(existsSync(pending), readdirSync(dir).join(", "));
  const snapshot = () => Object.fromEntries(readdirSync(dir).map((n) => join(dir, n)).filter((f) => statSync(f).isFile() && !f.includes(".dispositions.jsonl") && !f.endsWith(".dispositions-binding.json")).map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]));
  const files = snapshot(), requests = w.state.requests.length, before = state(history).head;
  const args = ["owner", "recover", "--next-key", join(keys, "n1.json"), "--new-next-public-key", x1.credential, "--history", history, "--json"];
  // Asynchronous, so the fake witness could answer if the dry run asked it anything (874a870's dry run reconciles through it,
  // appending the outstanding recovery: this test fails there for the right reason).
  const dry = await runAsync([...args, "--dry-run"]);
  assert.equal(state(history).head.position, before.position, "the dry run appended nothing (874a870's dry run appends the outstanding recovery here)");
  assert.notEqual(dry.code, 0);
  assert.equal(dry.value.error.code, "WITNESS_UNAVAILABLE");
  assert.match(dry.stdout, /ROTATION_PENDING|outstanding/);
  assert.deepEqual(snapshot(), files, "every file beside the history unchanged");
  assert.equal(w.state.requests.length, requests, "no witness request");
  assert.deepEqual(state(history).head, before);
  // The real recover finishes the earlier one (the witness holds it): appended, the record gone; and it ends there, exit 0, as
  // owner rotate-key does. It used to go on and end with ALREADY_IN_FORCE: "failed", to an owner whose recovery had just been recorded.
  // Spawned asynchronously: the fake witness answers from this process (spawnSync would block it; the dry run above,
  // run with spawnSync, needed no answer because it sends nothing).
  const preparedId = JSON.parse(readFileSync(pending, "utf8")).event.id;
  const real = await runAsync([...args, "--yes", "--reason", "test: real recover reconciles the outstanding recovery"]);
  assert.deepEqual([real.code, real.value?.recovered, real.value?.rotated, real.value?.finishedEarlierChange, real.value?.eventId, real.value?.keyId], [0, true, undefined, true, preparedId, "next:1"], real.stdout);
  assert.equal(state(history).events.filter((event) => event.id === preparedId).length, 1, "that recovery is on record, once");
  assert.equal(existsSync(pending), false);
  assert.equal(state(history).events.at(-1).type, "OWNER_KEYS_ROTATED");
  assert.equal(state(history).head.position, before.position + 1);
  // A third time: nothing is left to finish, and next:1 is in force. Refused, and nothing changes.
  const third = await runAsync([...args, "--yes", "--reason", "test: the same recovery a third time"]);
  assert.notEqual(third.code, 0, "next:1 is in force: this recovery is refused");
  assert.deepEqual([third.value?.error?.code, third.value?.error?.context?.reason, third.value?.error?.context?.eventId], ["INVALID_INPUT", "ALREADY_IN_FORCE", preparedId], third.stdout);
  assert.deepEqual([state(history).head.position, existsSync(pending)], [before.position + 1, false]);
});

// ---------------------------------------------------------------- the plan before the first signature (Astra's review of 874a870; the Coordinator's ruling)

/** A command signer for `pair` that, when asked to sign, writes `<dir>/marker` and waits for `<dir>/go` (the test reads the CLI's stderr in between). */
async function waitingSigner(dir, pair) {
  const { writeFileSync } = await import("node:fs");
  const script = join(dir, "waiting-signer.mjs");
  writeFileSync(script, `
import { createPrivateKey, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
const request = JSON.parse(readFileSync(0, "utf8"));
writeFileSync(process.env.MARKER, "signing\\n");
while (!existsSync(process.env.GO)) await new Promise((r) => setTimeout(r, 20));
const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(process.env.KEY.slice(2), "hex")]);
const signature = sign(null, Buffer.from(request.message, "base64"), createPrivateKey({ key: der, format: "der", type: "pkcs8" }));
process.stdout.write(JSON.stringify({ signature: signature.toString("base64") }));
`, { mode: 0o700 });
  const ref = core.keyReference({ keyId: pair.keyId, publicKey: pair.credential, next: true, signer: { kind: "command", argv: [process.execPath, script], env: { KEY: pair.privateKey, MARKER: join(dir, "marker"), GO: join(dir, "go") }, timeoutMs: 60000 } });
  const path = join(dir, "next-ref.json");
  core.writeKeyReferenceFile(path, ref);
  return path;
}
/** A history committed to `next` (recovery on, M = 1), the owner key file beside it. */
async function committedTo(t, next) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-recover-plan-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, nextKey: false });
  await owner.createAgent({ id: "bea" });
  const prepared = await owner.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: owner.ownerKeyStatus().ownerKeys, nextKeyDigests: [core.ownerKeyDigest({ keyId: next.keyId, scheme: next.scheme, credential: next.credential })], ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
  await owner.submitControlEvent(prepared, [await core.authorizeControlEvent(core.loadOwnerKeyFile(core.ownerKeyPathFor(history)), prepared)]);
  owner.close();
  return { dir, history };
}
/** Runs `argv` (spawned by `launch`), and when the signer's marker appears, returns the stderr received so far; then lets it sign. */
async function stderrAtFirstSignature(dir, launch, answer) {
  const child = launch();
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => { stdout += d; if (answer !== undefined && /Record this recovery\?/.test(stdout + stderr)) { child.stdin.write(answer); answer = undefined; } });
  child.stderr.on("data", (d) => { stderr += d; if (answer !== undefined && /Record this recovery\?/.test(stderr)) { child.stdin.write(answer); answer = undefined; } });
  const exited = child.ended.then(({ code }) => code); // MR-475 item 3: `launch` starts it bound (spawnBounded)
  for (let i = 0; i < 600 && !existsSync(join(dir, "marker")); i += 1) await new Promise((r) => setTimeout(r, 50));
  const atSignature = { stdout, stderr, marked: existsSync(join(dir, "marker")) };
  const { writeFileSync } = await import("node:fs");
  writeFileSync(join(dir, "go"), "go\n");
  const code = await exited;
  return { atSignature, code, stdout, stderr };
}

test("owner recover --yes: the exact plan is on stderr BEFORE the first signature (an instrumented command signer holds the signature until the test has read stderr)", async (t) => {
  const next = core.generateKeyPair("ed25519", "next:1");
  const { dir, history } = await committedTo(t, next);
  const ref = await waitingSigner(dir, next);
  const x1 = core.generateKeyPair("ed25519", "x:1");
  const out = await stderrAtFirstSignature(dir, () => spawnBounded(process.execPath, [BIN, "owner", "recover", "--next-key", ref, "--new-next-public-key", x1.credential, "--yes", "--reason", "test: plan shown before the first signature", "--history", history, "--json"], { env, stdio: ["pipe", "pipe", "pipe"] }));
  assert.ok(out.atSignature.marked, `the signer was never asked; stderr: ${out.stderr}; stdout: ${out.stdout}`);
  assert.match(out.atSignature.stderr, /RECOVERY PLAN {2}nothing is signed before this/);
  assert.match(out.atSignature.stderr, /new owner keys {4}next:1 \(revealed committed next key\)/);
  assert.match(out.atSignature.stderr, /retired {11}owner:1/);
  assert.match(out.atSignature.stderr, /new commitment {4}1 next key: 0x[0-9a-f]{64}/);
  assert.equal(out.code, 0, out.stderr);
  assert.equal(JSON.parse(out.stdout).recovered, true);
});

test("owner recover on a terminal (no --yes): the plan is on stderr before the prompt and before the first signature (Linux: a pseudo-terminal through script)", async (t) => {
  const script = spawnSync("script", ["--version"], { encoding: "utf8" });
  if (process.platform !== "linux" || script.status !== 0) { t.skip("needs util-linux script for a pseudo-terminal"); return; }
  const next = core.generateKeyPair("ed25519", "next:1");
  const { dir, history } = await committedTo(t, next);
  const ref = await waitingSigner(dir, next);
  const x1 = core.generateKeyPair("ed25519", "x:1");
  const command = [process.execPath, BIN, "owner", "recover", "--next-key", ref, "--new-next-public-key", x1.credential, "--reason", "test: plan shown before the prompt on a terminal", "--history", history].map((a) => `'${a.replace(/'/g, "'\\''")}'`).join(" ");
  const out = await stderrAtFirstSignature(dir, () => spawnBounded("script", ["-qefc", command, "/dev/null"], { env, stdio: ["pipe", "pipe", "pipe"] }), "y\n");
  assert.ok(out.atSignature.marked, `the signer was never asked; output: ${out.stdout}${out.stderr}`);
  const seen = out.atSignature.stdout + out.atSignature.stderr; // the pseudo-terminal merges the streams
  assert.ok(seen.indexOf("RECOVERY PLAN") >= 0 && seen.indexOf("RECOVERY PLAN") < seen.indexOf("Record this recovery?"), seen);
  assert.match(seen, /new owner keys {4}next:1 \(revealed committed next key\)/);
  assert.equal(out.code, 0, out.stdout + out.stderr);
});

test("owner recover --dry-run opens read only (Astra, the open path): a crashed rotation's leftover pending key file is not settled; every file byte-identical, for a preview and for refusals", async (t) => {
  const { createHash } = await import("node:crypto");
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  // A synthetic leftover: a pending owner key file no epoch declares (a writing open removes it).
  core.createOwnerKeyFile(core.pendingOwnerKeyPathFor(r.history), "owner:9");
  const snapshot = () => Object.fromEntries(readdirSync(r.dir).map((n) => join(r.dir, n)).filter((f) => statSync(f).isFile() && !f.includes(".dispositions.jsonl") && !f.endsWith(".dispositions-binding.json")).map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]));
  const files = snapshot();
  assert.ok(Object.keys(files).some((f) => f.endsWith(".owner-key.pending.json")));
  const base = ["owner", "recover", "--history", r.history, "--dry-run", "--json"];
  const ok = run([...base, "--next-key", join(r.keys, "n1.json"), "--keep-owner-key", "owner:1", "--new-next-public-key", r.x1.credential]);
  assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  assert.deepEqual(snapshot(), files, "a successful preview changed nothing");
  const stray = core.generateKeyPair("ed25519", "stray:1");
  for (const args of [["--reveal-elsewhere", `stray:1=${stray.credential}`, "--new-next-public-key", r.x1.credential], ["--next-key", join(r.keys, "n1.json"), "--keep-owner-key", "owner:7", "--new-next-public-key", r.x1.credential]]) {
    const refused = run([...base, ...args]);
    assert.notEqual(refused.code, 0, refused.stdout);
    assert.deepEqual(snapshot(), files, `a refused preview changed nothing (${args.join(" ")})`);
  }
  // The real (writing) open does settle it, as before.
  run(["owner", "status", "--history", r.history, "--json"]);
});

test("the operator's minimum witness policy in the environment (IRONTRELLIS_WITNESS_POLICY): a pure recovery's --dry-run and the real command refuse alike (RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES); nothing written, the dry run sends nothing", async (t) => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const { createHash } = await import("node:crypto");
  const { writeFileSync } = await import("node:fs");
  const w = await startFakeWitness({ name: "cli-rec-minimum", seed: 623 });
  t.after(() => w.close());
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  renameSync(core.ownerKeyPathFor(r.history), join(r.keys, "away-owner-1.json")); // a pure recovery
  const policy = join(r.keys, "minimum-witness.json");
  writeFileSync(policy, JSON.stringify({ witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", requireOnOpen: false }), { mode: 0o600 });
  const snapshot = () => Object.fromEntries(readdirSync(r.dir).map((n) => join(r.dir, n)).filter((f) => statSync(f).isFile() && !f.includes(".dispositions.jsonl") && !f.endsWith(".dispositions-binding.json")).map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]));
  const files = snapshot(), requests = w.state.requests.length;
  const args = ["owner", "recover", "--next-key", join(r.keys, "n1.json"), "--new-next-public-key", r.x1.credential, "--history", r.history, "--json"];
  const dry = await runAsync([...args, "--dry-run"], { IRONTRELLIS_WITNESS_POLICY: policy });
  assert.equal(dry.value?.error?.code, "TRANSITION_REJECTED", dry.stdout + dry.stderr);
  assert.match(dry.stdout, /RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES|minimum witness policy/);
  assert.equal(w.state.requests.length, requests, "the dry run sent nothing");
  const real = await runAsync([...args, "--yes", "--reason", "test: real recover refuses like the dry run"], { IRONTRELLIS_WITNESS_POLICY: policy });
  assert.equal(real.value?.error?.code, "TRANSITION_REJECTED", real.stdout + real.stderr);
  assert.deepEqual(snapshot(), files, "nothing written by either");
  // 4ge: the disposition log (excluded above) holds the refused real recovery's intent, closed as not-applied.
  { const log = `${r.history}.dispositions.jsonl`;
    if (existsSync(log)) {
      const lines = readFileSync(log, "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l));
      assert.deepEqual(lines.slice(-2).map((l) => [l.kind, l.path ?? l.result]), [["intent", "owner recover"], ["outcome", "not-applied"]]);
    } }
  // Astra's exact case (CLI minimum-policy reproduction 2260ca74, evidence c273f571): --reveal-elsewhere, no current key,
  // threshold 1: the dry run exited 0 with a plan on the run-139 build; it must refuse.
  const elsewhere = ["owner", "recover", "--reveal-elsewhere", `next:2=${r.n2.credential}`, "--new-next-public-key", r.x1.credential, "--history", r.history, "--dry-run", "--json"];
  const astra = await runAsync(elsewhere, { IRONTRELLIS_WITNESS_POLICY: policy });
  assert.notEqual(astra.code, 0, astra.stdout);
  assert.equal(astra.value?.error?.code, "TRANSITION_REJECTED", astra.stdout + astra.stderr);
  assert.equal(w.state.requests.length, requests, "no request");
  // Without the environment policy, the same dry run previews.
  const plain = await runAsync([...args, "--dry-run"]);
  assert.equal(plain.code, 0, plain.stdout + plain.stderr);
});

test("a malformed minimum witness policy in the environment (Astra's e834f815): a pure recovery's --dry-run and the real command both refuse with WITNESS_UNREADABLE (reason WITNESS_POLICY_UNREADABLE, naming the policy file); never a plan, nothing written", async (t) => {
  const { createHash } = await import("node:crypto");
  const { writeFileSync } = await import("node:fs");
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" });
  renameSync(core.ownerKeyPathFor(r.history), join(r.keys, "away-owner-1.json")); // a pure recovery
  const policy = join(r.keys, "minimum-witness.json");
  writeFileSync(policy, "{ not json", { mode: 0o600 });
  const snapshot = () => Object.fromEntries(readdirSync(r.dir).map((n) => join(r.dir, n)).filter((f) => statSync(f).isFile() && !f.includes(".dispositions.jsonl") && !f.endsWith(".dispositions-binding.json")).map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]));
  const files = snapshot();
  const args = ["owner", "recover", "--next-key", join(r.keys, "n1.json"), "--new-next-public-key", r.x1.credential, "--history", r.history, "--json"];
  // On the run-139 build the dry run gave exit 0 and a plan here.
  for (const extra of ["--dry-run", "--yes"]) {
    const m = await runAsync([...args, extra, ...(extra === "--yes" ? ["--reason", "test: real recover refuses like the dry run"] : [])], { IRONTRELLIS_WITNESS_POLICY: policy });
    const why = `${extra}: ${m.stdout}${m.stderr}`;
    assert.notEqual(m.code, 0, why);
    assert.notEqual(m.value?.dryRun, true, `never a plan under a malformed minimum policy (${why})`);
    assert.equal(m.value?.error?.code, "WITNESS_UNREADABLE", why);
    assert.equal(m.value?.error?.context?.reason, "WITNESS_POLICY_UNREADABLE", why);
    assert.equal(m.value?.error?.context?.policyPath, policy, `the policy file is the named cause (${why})`);
    assert.doesNotMatch(m.stderr, /RECOVERY PLAN/, `no plan on stderr (${why})`);
  }
  assert.deepEqual(snapshot(), files, "nothing written by either");
  // Positive control: the same commands without the malformed policy preview.
  const plain = await runAsync([...args, "--dry-run"]);
  assert.equal(plain.code, 0, plain.stdout + plain.stderr);
});

test("parity MATRIX, CLI: {no policy, valid minimum, malformed minimum, malformed side file, absent-but-expected side file} x {surviving current signer (the owner key file beside the history), none}: owner recover --dry-run gives the identical refusal (code, reason, context) or the identical plan as the API's normal preview; the real command refuses alike; the dry run sends and writes nothing", async (t) => {
  // The explicit-policy row is API only: no CLI option passes a witness policy to open (core recovery-witness.test.mjs covers it).
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const { createHash } = await import("node:crypto");
  const { writeFileSync, unlinkSync } = await import("node:fs");
  const { isDeepStrictEqual } = await import("node:util");
  const w = await startFakeWitness({ name: "cli-rec-matrix", seed: 631 });
  t.after(() => w.close());
  const rows = ["no policy", "valid minimum", "malformed minimum", "malformed side file", "absent-but-expected side file"];
  const expected = (row, who) => row === "malformed minimum" ? { code: "WITNESS_UNREADABLE", reason: "WITNESS_POLICY_UNREADABLE" }
    : row === "malformed side file" ? { code: "WITNESS_UNREADABLE", reason: "WITNESS_STATE_UNREADABLE" }
    : row === "no policy" || who === "surviving current signer" ? "PLAN" : { code: "TRANSITION_REJECTED", reason: "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES" };
  const mismatches = [];
  let cells = 0;
  for (const row of rows) {
    for (const who of ["surviving current signer", "none"]) {
      const cell = `${row} / ${who}`;
      const bound = row === "absent-but-expected side file";
      const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }, bound ? { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync" } : undefined);
      const extraEnv = {}, minimum = join(r.keys, "minimum-witness.json"), side = `${r.history}.witness.json`;
      if (row === "valid minimum") { writeFileSync(minimum, JSON.stringify({ witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", requireOnOpen: false }), { mode: 0o600 }); extraEnv.IRONTRELLIS_WITNESS_POLICY = minimum; }
      if (row === "malformed minimum") { writeFileSync(minimum, "{ not json", { mode: 0o600 }); extraEnv.IRONTRELLIS_WITNESS_POLICY = minimum; }
      if (row === "malformed side file") writeFileSync(side, "{ corrupt", { mode: 0o600 });
      if (bound) { assert.ok(existsSync(side), `${cell}: the bound history has its side file before it is removed`); unlinkSync(side); }
      if (who === "none") renameSync(core.ownerKeyPathFor(r.history), join(r.keys, "away-owner-1.json"));
      const snapshot = () => Object.fromEntries(readdirSync(r.dir).map((n) => join(r.dir, n)).filter((f) => statSync(f).isFile() && !f.includes(".dispositions.jsonl") && !f.endsWith(".dispositions-binding.json")).map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]));
      const files = snapshot(), requests = w.state.requests.length;
      const args = ["owner", "recover", "--next-key", join(r.keys, "n1.json"), "--new-next-public-key", r.x1.credential, "--history", r.history, "--json"];
      const dry = await runAsync([...args, "--dry-run"], extraEnv);
      if (!isDeepStrictEqual(snapshot(), files)) mismatches.push(`${cell}: the dry run wrote`);
      if (w.state.requests.length !== requests) mismatches.push(`${cell}: the dry run sent a request`);
      // The API's normal preview, opened as the real command opens (the key file beside the history signs when present).
      const saved = process.env.IRONTRELLIS_WITNESS_POLICY;
      if (extraEnv.IRONTRELLIS_WITNESS_POLICY === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY; else process.env.IRONTRELLIS_WITNESS_POLICY = extraEnv.IRONTRELLIS_WITNESS_POLICY;
      let normal;
      try {
        let h;
        try {
          h = core.openLocalOwner({ historyFile: r.history, domain: state(r.history).genesis.domain, owner: "operations", controller: "operator", now: () => Date.now() });
          normal = { plan: JSON.parse(JSON.stringify(await h.previewOwnerRecovery({ revealed: [core.loadNextOwnerKeyFile(join(r.keys, "n1.json"))], keepOwnerKeys: [], nextPublicKeys: [r.x1.credential] }))) };
        } catch (e) { normal = { code: e.code, reason: e.detail?.reason, context: JSON.parse(JSON.stringify(e.detail ?? null)) }; }
        finally { h?.close(); }
      } finally { if (saved === undefined) delete process.env.IRONTRELLIS_WITNESS_POLICY; else process.env.IRONTRELLIS_WITNESS_POLICY = saved; }
      const cli = dry.value?.dryRun === true ? { plan: dry.value.plan }
        : { code: dry.value?.error?.code, reason: dry.value?.error?.context?.reason, context: dry.value?.error?.context ?? null };
      const verdict = (o) => (o.plan !== undefined ? "PLAN" : { code: o.code, reason: o.reason });
      if (!isDeepStrictEqual(cli, normal)) mismatches.push(`${cell}: --dry-run ${JSON.stringify(cli).slice(0, 400)}, API normal ${JSON.stringify(normal).slice(0, 400)}`);
      else if (!isDeepStrictEqual(verdict(cli), expected(row, who))) mismatches.push(`${cell}: both ${JSON.stringify(verdict(cli))}, expected ${JSON.stringify(expected(row, who))}`);
      if (cli.plan === undefined) {
        // The real command refuses alike, before anything is written.
        const real = await runAsync([...args, "--yes", "--reason", "test: real recover refuses like the dry run"], extraEnv);
        if (real.value?.error?.code !== cli.code || real.value?.error?.context?.reason !== cli.reason) mismatches.push(`${cell}: --yes ${JSON.stringify(real.value?.error ?? real.stdout).slice(0, 400)}`);
        if (!isDeepStrictEqual(snapshot(), files)) mismatches.push(`${cell}: the refused real command wrote`);
      } else if (dry.code !== 0) mismatches.push(`${cell}: a plan with exit ${dry.code}`);
      cells += 1;
    }
  }
  assert.equal(cells, 10);
  assert.deepEqual(mismatches, [], "every cell: the dry run as the API's normal preview, the expected verdict");
});

for (const mode of ["mixed", "lost current key", "timeout", "moved head", "reset"]) {
  test("recovery directory dispositions after local rotation approval: " + mode, async t => {
    const threshold = mode === "mixed" || mode === "reset" ? 2 : 1;
    const r = await recoverable(t, { threshold, recovery: "COMMITTED_NEXT_KEYS", byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } }, undefined, "2.3", true);
    const dir = join(r.dir, "approvals"); mkdirSync(dir, { mode: 0o700 });
    const ownerPath = core.ownerKeyPathFor(r.history);
    if (mode === "lost current key") renameSync(ownerPath, join(r.dir, "old-owner.json"));
    const trusted = join(r.dir, "trusted.jsonl"), before = readFileSync(r.history);
    writeFileSync(trusted, before);
    const args = ["owner", "recover", "--history", r.history, "--next-key", join(r.keys, "n1.json"), "--keep-owner-key", "owner:2",
      "--new-next-public-key", r.x1.credential, "--reason", "Recover the owner keys under the new policy", "--emergency",
      ...(mode === "reset" ? ["--reset-policy"] : []), "--cosign-dir", dir, "--cosign-timeout", mode === "timeout" ? "2s" : "15s", "--json"];
    const dry = run([...args, "--dry-run"]);
    assert.equal(dry.code, 0, dry.stdout + dry.stderr);
    assert.deepEqual(dry.value.plan.dispositionApprovals, { required: mode === "reset" ? 1 : 2, local: ["next:1"], additional: mode === "reset" ? 0 : 1, needsHuman: false });
    assert.deepEqual(readdirSync(dir), []);
    assert.deepEqual(readFileSync(r.history), before);
    let result;
    const writing = runAsync([...args, "--yes"]).then(value => (result = value));
    let moved;
    if (mode !== "reset") {
      let first;
      for (let i = 0; i < 200 && !result && !first; i++) {
        first = readdirSync(dir).find(n => n.endsWith(".prepared.json"));
        if (!first) await new Promise(done => setTimeout(done, 30));
      }
      assert.ok(first, JSON.stringify(result));
      const request = JSON.parse(readFileSync(join(dir, first)));
      assert.equal(request.version, "irontrellis-cosign-prepared/2");
      assert.equal(request.commandId, "irontrellis owner recover");
      assert.equal(request.operation.requesterKeyId, "next:1");
      assert.equal(request.operation.ordinal, 2);
      assert.equal(request.operation.signedPrefix[0].data.nextKeyAuthorizations[0].keyId, "next:1");
      assert.deepEqual(readFileSync(r.history), before);
      if (mode === "moved head") {
        const advance = run(["agent", "create", "independent", "--history", r.history, "--json"]);
        assert.equal(advance.code, 0, advance.stdout);
        moved = readFileSync(r.history);
      }
      if (mode !== "timeout") {
        const signed = runAsync(["cosign", join(dir, first), "--key", join(r.keys, "co.json"), "--trusted-history", trusted, "--yes", "--json"]);
        if (!moved) {
          const approval = await signed;
          assert.equal(approval.code, 0, approval.stdout + approval.stderr);
          assert.deepEqual(approval.value.signedRounds.map(r => r.ordinal), [2, 3]);
        } else {
          // The signer waits for round three only until the same absolute deadline.
          t.after(async () => { await signed; });
        }
      }
    }
    const live = await writing;
    if (mode === "timeout" || moved) {
      assert.equal(live.value?.error?.code, moved ? "HISTORY_CONFLICT" : "COSIGN_TIMEOUT", live.stdout + live.stderr);
      assert.deepEqual(readFileSync(r.history), moved ?? before);
      assert.equal(core.openIntents(core.readDispositionLog(r.history + ".dispositions.jsonl")).length, 0);
      return;
    }
    assert.equal(live.code, 0, live.stdout + live.stderr);
    const history = state(r.history), start = history.events.findIndex(event => event.id === live.value.eventId);
    const records = history.events.slice(start + 1, start + 1 + dry.value.dispositionPaths.length);
    assert.deepEqual(records.map(e => e.data.path), dry.value.dispositionPaths);
    assert.deepEqual(records.map(e => e.id), live.value.dispositionEventIds);
    for (const record of records) {
      assert.deepEqual(record.data.coveredEventIds, [live.value.eventId]);
      assert.equal(record.data.controlAuthorization.keyId, "next:1");
      assert.deepEqual((record.data.additionalControlAuthorizations ?? []).map(k => k.keyId), mode === "reset" ? [] : ["owner:2"]);
    }
    assert.equal(core.replay(history.events).status, "ACCEPTED");
    assert.equal(run(["verify", "--history", r.history, "--json"]).code, 0);
  });
}


for (const mode of ["mixed", "offsite only", "offsite single rotation", "proof after quorum", "proof timeout", "with witness"]) {
  test("version 2 remote recovery proofs: " + mode, async t => {
    let witness;
    if (mode === "with witness") {
      const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
      witness = await startFakeWitness({ name: "v2-recovery-proof", seed: 689 });
      t.after(() => witness.close());
    }
    const policy = (mode.startsWith("proof ") || mode === "offsite single rotation") ? { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } } : { threshold: 2 };
    const r = await recoverable(t, { ...policy, recovery: "COMMITTED_NEXT_KEYS" },
      witness && { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], mode: "sync" });
    if (mode !== "with witness") renameSync(core.ownerKeyPathFor(r.history), join(r.keys, "away-owner.json"));
    const dir = join(r.dir, "approvals"); mkdirSync(dir, { mode: 0o700 });
    const before = readFileSync(r.history), trusted = join(r.keys, "original-history.jsonl");
    writeFileSync(trusted, before);
    const only = mode.startsWith("offsite"), keyEvents = witness?.state.keyEventsReceived.length;
    const args = ["owner", "recover", "--history", r.history, "--new-next-public-key", r.x1.credential,
      ...(only ? ["--reveal-elsewhere", "remote:1=" + r.n1.credential + ",remote:2=" + r.n2.credential] :
        ["--next-key", join(r.keys, "n1.json"), "--reveal-elsewhere", "remote:2=" + r.n2.credential]),
      "--cosign-dir", dir, "--cosign-timeout", mode === "proof timeout" ? "2s" : "15s", "--reason", "Recover with offsite proofs", "--json"];
    const preview = await runAsync([...args, "--dry-run"]);
    assert.equal(preview.code, 0, preview.stdout + preview.stderr);
    const pending = only ? ["remote:1", "remote:2"] : ["remote:2"];
    assert.deepEqual(preview.value.plan.pendingProofs, pending);
    assert.deepEqual(readdirSync(dir), []);
    let result;
    const writer = runAsync([...args, "--yes"]).then(value => (result = value));
    t.after(() => writer);
    let request;
    for (let i = 0; i < 150 && !result && !request; i++) {
      request = readdirSync(dir).find(name => name.endsWith(".prepared.json"));
      if (!request) await new Promise(done => setTimeout(done, 25));
    }
    assert.ok(request, JSON.stringify(result));
    const first = join(dir, request), doc = JSON.parse(readFileSync(first));
    assert.equal(doc.version, "irontrellis-cosign-prepared/2");
    assert.deepEqual(doc.operation.remoteProofs, pending);
    assert.equal(doc.operation.ordinal, 1);
    assert.deepEqual(readFileSync(r.history), before);
    assert.equal(witness?.state.keyEventsReceived.length, keyEvents);
    if (mode === "proof timeout") {
      const stopped = await writer;
      assert.equal(stopped.value?.error?.code, "COSIGN_TIMEOUT", stopped.stdout);
      assert.deepEqual(readFileSync(r.history), before);
      assert.equal(core.openIntents(core.readDispositionLog(r.history + ".dispositions.jsonl")).length, 0);
      return;
    }
    const sign = key => runAsync(["cosign", first, "--key", join(r.keys, key), "--trusted-history", trusted, "--yes", "--json"]);
    const signers = await Promise.all(only ? [sign("n1.json"), sign("n2.json")] : [sign("n2.json")]);
    for (const signed of signers) {
      assert.equal(signed.code, 0, signed.stdout + signed.stderr);
      assert.deepEqual(signed.value.signedRounds.map(round => round.ordinal), [1, 2]);
    }
    const written = await writer;
    assert.equal(written.code, 0, written.stdout + written.stderr);
    const events = state(r.history).events;
    const index = events.findIndex(event => event.id === written.value.eventId);
    const [rotation, disposition] = events.slice(index, index + 2);
    const ids = only ? pending : ["next:1", "remote:2"];
    assert.deepEqual(rotation.data.nextKeyAuthorizations.map(key => key.keyId), ids);
    assert.deepEqual(disposition.data.coveredEventIds, [rotation.id]);
    assert.deepEqual([disposition.data.controlAuthorization, ...disposition.data.additionalControlAuthorizations].map(key => key.keyId).sort(), ids.slice().sort());
    assert.equal(core.replay(events).status, "ACCEPTED");
    if (witness) assert.equal(witness.state.keyEventsReceived.length, keyEvents + 1);
  });
}

for (const mode of ["retained signer", "retiring signer", "different signers", "rotation timeout", "disposition timeout", "moved base"]) {
  test("recovery rotation quorum across processes: " + mode, async t => {
    const r = await recoverable(t, { recovery: "COMMITTED_NEXT_KEYS", ...(mode === "moved base" ? { threshold: 1, byType: { OWNER_KEYS_ROTATED: 2 } } : { threshold: 2 }) }, undefined, "2.3", true);
    const offline = join(r.keys, "first.json");
    renameSync(core.ownerKeyPathFor(r.history), offline);
    const dir = join(r.dir, "approvals"); mkdirSync(dir, { mode: 0o700 });
    const reset = mode === "retiring signer" || mode === "moved base";
    const trusted = join(r.dir, "trusted.jsonl"), before = readFileSync(r.history);
    writeFileSync(trusted, before);
    const args = ["owner", "recover", "--history", r.history, "--next-key", join(r.keys, "n1.json"),
      "--new-next-public-key", r.x1.credential, "--emergency", "--reason", "Approve recovery with an offline current owner",
      ...(reset ? ["--reset-policy"] : ["--keep-owner-key", "owner:2"]), "--cosign-dir", dir,
      // Astra's ruling on candidate 03 rt24: the disposition timeout case gets the 15 s allowance the other cases here already
      // use, so its round 2 is published while the command is live; the rotation timeout case keeps 3 s.
      "--cosign-timeout", mode === "rotation timeout" ? "3s" : "15s", "--json"];
    const dry = run([...args, "--dry-run"]);
    assert.equal(dry.code, 0, dry.stdout + dry.stderr);
    assert.equal(dry.value.plan.additionalRotationApprovals, 1);
    assert.deepEqual(readFileSync(r.history), before);
    let result;
    const started = performance.now(); // the one monotonic origin of the disposition timeout case's phase evidence
    const job = runAsync([...args, "--yes"]).then(value => (result = value));
    const requestFile = async ordinal => {
      for (let i = 0; i < 250 && !result; i++) {
        const name = readdirSync(dir).find(n => n.endsWith(".prepared.json") && n.split(".")[2] === String(ordinal));
        if (name) return join(dir, name);
        await new Promise(done => setTimeout(done, 35));
      }
      assert.fail("Expected recovery request " + ordinal + ": " + JSON.stringify(result));
    };
    const first = await requestFile(1);
    const request = JSON.parse(readFileSync(first));
    assert.equal(request.commandId, "irontrellis owner recover");
    assert.deepEqual(request.operation.signedPrefix, []);
    assert.equal(request.operation.initialRecovery.data.controlAuthorization.keyId, "next:1");
    assert.equal(request.operation.initialRecovery.data.nextKeyAuthorizations[0].keyId, "next:1");
    assert.deepEqual(readFileSync(r.history), before);
    const sign = (file, key) => runAsync(["cosign", file, "--key", key, "--trusted-history", trusted, "--yes", "--json"]);
    if (mode === "disposition timeout") {
      // The retiring owner approves the rotation (round 1) in another process. Round 2, the first disposition, must then be
      // published for the same operation while the command is live. Nobody signs it, so the command's one deadline refuses
      // with COSIGN_TIMEOUT and writes nothing. On any failure the phase evidence says which step was reached.
      const since = () => Math.round(performance.now() - started), marks = { round1Seen: since() };
      const ended = job.then(() => (marks.commandEnded = since()));
      let signed;
      const evidence = async () => {
        const live = await job.then(value => value, error => ({ error: String(error?.message ?? error) }));
        await ended.catch(() => {});
        const requests = readdirSync(dir).filter(name => !name.startsWith(".tmp-")).sort().map(name => {
          let doc; try { doc = name.endsWith(".json") ? JSON.parse(readFileSync(join(dir, name))) : undefined; } catch { doc = undefined; }
          return { name, round: doc?.operation?.ordinal, operationId: doc?.operation?.operationId };
        });
        let openIntents;
        try { openIntents = core.openIntents(core.readDispositionLog(r.history + ".dispositions.jsonl")).length; } catch (error) { openIntents = String(error?.message ?? error); }
        return JSON.stringify({ msSinceCommandStart: { ...marks, inspected: since() }, requests,
          cosigner: signed && { code: signed.code, signedRounds: signed.value?.signedRounds?.map(round => round.ordinal), error: signed.value?.error?.code },
          command: { code: live.code, error: live.value?.error?.code ?? live.error, message: live.value?.error?.message, stderr: live.stderr?.slice(-400) },
          openIntents });
      };
      // The fields a request file carries that name its operation; every round of one operation repeats them.
      const operationOf = doc => ({ commandId: doc.commandId, historyId: doc.historyId, domain: doc.domain, operationId: doc.operation.operationId,
        requesterKeyId: doc.operation.requesterKeyId, totalRounds: doc.operation.totalRounds, deadline: doc.operation.deadline, baseHead: doc.operation.baseHead });
      try {
        signed = await sign(first, offline);
        marks.cosignerEnded = since();
        assert.equal(signed.code, 0, signed.stdout + signed.stderr);
        assert.deepEqual(signed.value.signedRounds.map(round => round.ordinal), [1]);
        const next = await requestFile(2);
        marks.round2Seen = since();
        const second = JSON.parse(readFileSync(next));
        assert.equal(second.operation.ordinal, 2);
        assert.equal(next.split(/[\\/]/).pop().split(".")[1], first.split(/[\\/]/).pop().split(".")[1], "round 2's file names round 1's operation");
        assert.ok(Object.values(operationOf(request)).every(value => value !== undefined), "round 1 names its operation: " + JSON.stringify(operationOf(request)));
        assert.deepEqual(operationOf(second), operationOf(request), "round 2 belongs to round 1's operation");
        const live = await job;
        assert.equal(live.value?.error?.code, "COSIGN_TIMEOUT", live.stdout);
        assert.deepEqual(readFileSync(r.history), before, "the refused command wrote nothing to the history");
        assert.equal(core.openIntents(core.readDispositionLog(r.history + ".dispositions.jsonl")).length, 0, "no open disposition intents");
      } catch (error) {
        t.diagnostic("disposition timeout phase evidence (failed): " + await evidence());
        throw error;
      }
      t.diagnostic("disposition timeout phase evidence: " + await evidence());
      return;
    }
    let moved;
    if (mode === "moved base") {
      const store = core.openLocalOwner({ historyFile: r.history, domain: state(trusted).genesis.domain,
        owner: "operations", controller: "operator", signer: core.loadOwnerKeyFile(offline), witness: false, now: Date.now });
      try { await store.createAgent({ id: "independent" }); } finally { store.close(); }
      moved = readFileSync(r.history);
    }
    if (mode !== "rotation timeout") {
      const split = mode === "different signers";
      const signed = await sign(first, split ? offline : join(r.keys, "co.json"));
      assert.equal(signed.code, 0, signed.stdout + signed.stderr);
      assert.deepEqual(signed.value.signedRounds.map(r => r.ordinal), split || reset ? [1] : [1, 2, 3]);
      if (mode === "different signers") {
        // The retired owner approved the rotation. The retained co-owner joins at the first disposition.
        const next = await requestFile(2);
        assert.equal(JSON.parse(readFileSync(next)).operation.operationId, request.operation.operationId);
        assert.deepEqual(readFileSync(r.history), before);
        const approval = await sign(next, join(r.keys, "co.json"));
        assert.equal(approval.code, 0, approval.stdout + approval.stderr);
        assert.deepEqual(approval.value.signedRounds.map(r => r.ordinal), [2, 3]);
      }
    }
    const live = await job;
    if (mode.endsWith("timeout") || moved) {
      assert.equal(live.value?.error?.code, moved ? "HISTORY_CONFLICT" : "COSIGN_TIMEOUT", live.stdout);
      assert.deepEqual(readFileSync(r.history), moved ?? before);
      assert.equal(core.openIntents(core.readDispositionLog(r.history + ".dispositions.jsonl")).length, 0);
      return;
    }
    assert.equal(live.code, 0, live.stdout + live.stderr);
    const all = state(r.history).events;
    const at = all.findIndex(e => e.id === live.value.eventId);
    assert.deepEqual(all[at].data.additionalControlAuthorizations.map(k => k.keyId), [mode === "different signers" ? "owner:1" : "owner:2"]);
    assert.deepEqual(all.slice(at + 1, at + 1 + live.value.dispositionEventIds.length).map(e => e.data.path), dry.value.dispositionPaths);
    assert.equal(core.replay(all).status, "ACCEPTED");
    assert.equal(run(["verify", "--history", r.history, "--json"]).code, 0);
  });
}

test("remote-only proofs with a bound witness require a local witness signer before directory approvals", async t => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const witness = await startFakeWitness({ name: "remote-proof-bound", seed: 687 });
  t.after(() => witness.close());
  const r = await recoverable(t, { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" },
    { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], mode: "sync" });
  renameSync(core.ownerKeyPathFor(r.history), join(r.keys, "away-owner-1.json"));
  const approvals = join(r.dir, "approvals");
  mkdirSync(approvals, { mode: 0o700 });
  const args = ["owner", "recover", "--history", r.history, "--cosign-dir", approvals,
    "--reveal-elsewhere", "remote:1=" + r.n1.credential + ",remote:2=" + r.n2.credential,
    "--new-next-public-key", r.x1.credential, "--reason", "Recover using offsite keys", "--json"];
  const before = readFileSync(r.history), requests = witness.state.requests.length;
  for (const action of ["--dry-run", "--yes"]) {
    const result = await runAsync([...args, action]);
    assert.equal(result.value?.error?.context?.reason, "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES", result.stdout + result.stderr);
    assert.equal(result.value.error.context.bound, true);
    assert.deepEqual(readFileSync(r.history), before);
    assert.deepEqual(readdirSync(approvals), []);
    assert.equal(witness.state.requests.length, requests);
  }
});

test("a retained owner and a bound witness complete recovery when the only revealed key signs elsewhere", async t => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const witness = await startFakeWitness({ name: "remote-proof-retained", seed: 688 });
  t.after(() => witness.close());
  const r = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" },
    { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], mode: "sync" });
  const approvals = join(r.dir, "approvals");
  mkdirSync(approvals, { mode: 0o700 });
  const args = ["owner", "recover", "--history", r.history, "--keep-owner-key", "owner:1",
    "--cosign-dir", approvals, "--cosign-timeout", "8s", "--reveal-elsewhere", "remote:1=" + r.n1.credential,
    "--new-next-public-key", r.x1.credential, "--reason", "Recover with a retained witness signer", "--json"];
  const before = readFileSync(r.history), keyEvents = witness.state.keyEventsReceived.length;
  const trusted = join(r.keys, "trusted-history.jsonl");
  writeFileSync(trusted, before);
  const dry = await runAsync([...args, "--dry-run"]);
  assert.equal(dry.code, 0, dry.stdout + dry.stderr);
  assert.deepEqual(dry.value.plan.pendingProofs, ["remote:1"]);
  const writing = runAsync([...args, "--yes"]);
  t.after(() => writing);
  let request;
  for (let i = 0; i < 100 && !request; i++) {
    request = readdirSync(approvals).find(name => name.endsWith(".prepared.json"));
    if (!request) await new Promise(resolve => setTimeout(resolve, 40));
  }
  assert.ok(request, "writer published the recovery proof request");
  assert.deepEqual(readFileSync(r.history), before);
  assert.equal(witness.state.keyEventsReceived.length, keyEvents);
  const signed = await runAsync(["cosign", join(approvals, request), "--key", join(r.keys, "n1.json"), "--trusted-history", trusted, "--yes", "--json"]);
  assert.equal(signed.code, 0, signed.stdout + signed.stderr);
  const result = await writing;
  assert.equal(result.code, 0, result.stdout + result.stderr);
  const disk = state(r.history);
  const start = disk.events.findIndex(event => event.id === result.value.eventId);
  assert.ok(start >= 0);
  const [rotation, disposition] = disk.events.slice(start, start + 2);
  assert.equal(rotation.data.controlAuthorization.keyId, "remote:1");
  assert.deepEqual(rotation.data.nextKeyAuthorizations.map(key => key.keyId), ["remote:1"]);
  assert.equal(disposition.data.controlAuthorization.keyId, "owner:1");
  assert.deepEqual(disposition.data.coveredEventIds, [rotation.id]);
  assert.equal(core.replay(disk.events).status, "ACCEPTED");
  assert.equal(witness.state.keyEventsReceived.length, keyEvents + 1);
});

test("a reset recovers without a directory when the outgoing rotation and incoming disposition each need one signer", async t => {
  const fixture = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS", byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } }, undefined, "2.3", true);
  const { history, keys, dir, x1 } = fixture;
  renameSync(core.ownerKeyPathFor(history), join(dir, "offline-current.json"));
  const args = ["owner", "recover", "--history", history, "--next-key", join(keys, "n1.json"), "--keep-owner-key", "owner:2",
    "--new-next-public-key", x1.credential, "--reset-policy", "--reason", "Reset the recovered policy", "--json"];
  const before = readFileSync(history);
  const plan = run([...args, "--dry-run"]);
  assert.equal(plan.code, 0, plan.stdout);
  assert.ok(readFileSync(history).equals(before));
  const written = run([...args, "--yes"]);
  assert.equal(written.code, 0, written.stdout);
  const all = state(history).events;
  assert.equal(core.replay(all).status, "ACCEPTED");
  const records = all.filter(event => written.value.dispositionEventIds.includes(event.id));
  assert.deepEqual(records.map(event => event.data.path), ["owner recover", "owner recover --reset-policy"]);
  for (const record of records) {
    assert.deepEqual(record.data.coveredEventIds, [written.value.eventId]);
    assert.equal(record.data.controlAuthorization.keyId, "next:1");
  }
});
