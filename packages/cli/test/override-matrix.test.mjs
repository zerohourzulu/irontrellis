import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as core from "@ramex-labs/irontrellis";
import { events, nthPrepared, preparedFiles, start, twoOfTwo, witnessedBackup } from "./support/cosign-fixture.mjs";

import { serve, pemOf } from "./support/rekor-fixture.mjs";
import { fakeRekorV2 } from "../../core/test/helpers/fake-rekor.mjs";
import { recoverable } from "./support/recovery-fixture.mjs";
import { tracked } from "./support/tmp.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const DEADLINE_JUMP = new URL("./support/deadline-jump.mjs", import.meta.url).href;
// The "timeout" mode's deadline (below cosign-fixture's START_LIMIT_MS) and the jump that passes it.
const LONG_DEADLINE = "5m", PAST_LONG_DEADLINE_MS = 5 * 60_000 + 1000;
const exercised = new Set();
const reason = "Owners reviewed this change and its disposition";
const single = { threshold: 1 };
const majority = { threshold: 2 };
const dispositionOnly = { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } };

async function rebind(t, path, ownerPolicy) {
  const [, verb] = path.split(" ");
  const old = core.generateKeyPair("ed25519", "prior:1");
  const replacement = core.generateKeyPair("ed25519", "replacement:1");
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy, beforePolicy: async owner => {
    if (verb === "rotate") await owner.registerCounterparty({ counterpartyId: "matrix-cp", keys: [
      { keyId: old.keyId, credential: old.credential, scheme: old.scheme },
    ] });
  } });
  return { h, args: ["counterparty", verb, "matrix-cp", "--key", replacement.keyId + "=" + replacement.credential, "--allow-key-rebind"],
    missingReason: "REBIND_COSIGNERS_REQUIRED" };
}

async function commitNext(t, path, ownerPolicy) {
  const flag = path.split(" ").at(-1);
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy, nextKey: false });
  return { h, args: ["owner", "commit-next-key", flag], missingReason: "COMMITMENT_COSIGNERS_REQUIRED",
    // A reset establishes threshold one before the disposition is signed.
    localAfterReset: flag === "--reset-policy" && ownerPolicy === dispositionOnly };
}

async function addWitness(t, path, ownerPolicy) {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy });
  const witness = await startFakeWitness({ name: "matrix", seed: 766 });
  t.after(() => witness.close());
  const flag = path.split(" ").at(-1);
  const insecure = flag === "--allow-insecure-http";
  return { h, witness, insecure, args: ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, flag, "--mode", "sync"],
    missingReason: insecure ? "WITNESS_DISCLOSURE_APPROVAL_REQUIRED" : "WITNESS_COSIGNERS_REQUIRED" };
}

async function rotateKey(t, path, ownerPolicy) {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy, nextKey: true });
  const flag = path.split(" ").at(-1);
  const args = ["owner", "rotate-key", flag];
  // This CLI replaces all outgoing owners with one promoted key. Specify the
  // incoming policy explicitly when rotating without the reset flag.
  if (flag === "--emergency") {
    const policyFile = join(h.dir, "incoming-policy.json");
    writeFileSync(policyFile, JSON.stringify(single));
    args.push("--owner-policy", policyFile);
  }
  return { h, args, missingReason: "ROTATION_COSIGNERS_REQUIRED", localAfterReset: ownerPolicy === dispositionOnly };
}

async function recover(t, path, ownerPolicy) {
  const r = await recoverable(t, { ...ownerPolicy, recovery: "COMMITTED_NEXT_KEYS" }, undefined, "2.3", true);
  const h = { ...r, o2File: join(r.keys, "co.json"), cosignDir: join(r.dir, "approvals") };
  mkdirSync(h.cosignDir, { mode: 0o700 });
  const offline = join(h.dir, "offline-current.json");
  renameSync(core.ownerKeyPathFor(h.history), offline);
  const future = core.generateKeyPair("ed25519", "future:1");
  const args = ["owner", "recover", "--next-key", join(r.keys, "n1.json"), "--keep-owner-key", "owner:2",
    "--new-next-public-key", future.credential, "--yes"];
  const flag = path.split(" ")[2];
  if (flag) args.push(flag);
  return { h, args, expectedPaths: flag ? ["owner recover", path] : [path],
    missingReason: flag === "--reset-policy" ? "NEEDS_COSIGNERS" : "DISPOSITION_SIGNATURE_REQUIRED",
    localAfterReset: flag === "--reset-policy" && ownerPolicy === dispositionOnly };
}

async function removeWitness(t, _path, ownerPolicy) {
  const { h, backup, w } = await witnessedBackup(t, { ownerPolicy });
  return { h: { ...h, history: backup }, args: ["witness", "remove", w.url, "--accept-loss"] };
}

async function anchor(t, path, ownerPolicy) {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy });
  const target = fakeRekorV2({ origin: "matrix.irontrellis.test" });
  const url = await serve(t, target);
  const keyFile = join(h.dir, "target.pem");
  writeFileSync(keyFile, pemOf(target));
  return { h, target, args: ["anchor", "--kind", "rekor", "--url", url, "--log-key", keyFile,
    "--log-origin", target.log.origin, path.split(" ").at(-1)], missingReason: "DISPOSITION_SIGNATURE_REQUIRED" };
}

const fixtures = {
  "anchor --allow-remote": anchor,
  "anchor --allow-public-log": anchor,
  "witness remove --accept-loss": removeWitness,
  "owner rotate-key --emergency": rotateKey,
  "owner rotate-key --reset-policy": rotateKey,
  "owner recover": recover,
  "owner recover --emergency": recover,
  "owner recover --reset-policy": recover,
  "witness add --allow-insecure-http": addWitness,
  "witness add --allow-offline": addWitness,
  "counterparty register --allow-key-rebind": rebind,
  "counterparty rotate --allow-key-rebind": rebind,
  "owner commit-next-key --emergency": commitNext,
  "owner commit-next-key --reset-policy": commitNext,
};

function custodySnapshot(history) {
  const paths = [history, history + ".head", core.ownerKeyPathFor(history), core.nextOwnerKeyPathFor(history),
    core.pendingOwnerKeyPathFor(history), core.pendingNextOwnerKeyPathFor(history), core.witnessStatePathFor(history)];
  return paths.map(p => [p, existsSync(p) ? readFileSync(p) : undefined]);
}
// Matrix-wide read exception: verified monotonic checkpoint save permitted during reads.
function assertVerifiedCheckpointSave(original, actual) {
  const before = JSON.parse(original), after = JSON.parse(actual);
  for (const [origin, witness] of Object.entries(before.witnesses)) {
    const old = witness.checkpoint, next = after.witnesses[origin]?.checkpoint;
    if (!next || JSON.stringify(next) === JSON.stringify(old)) continue;
    assert.deepEqual(Object.keys(next).sort(), ["note", "rootB64", "size"]);
    const signed = core.parseCheckpoint(core.openNote(next.note, [witness.verifierKey]).body);
    assert.equal(signed.origin, origin);
    assert.equal(signed.size, next.size);
    assert.equal(Buffer.from(signed.root).toString("base64"), next.rootB64);
    if (old) {
      assert.ok(next.size >= old.size, "checkpoint regressed");
      if (next.size === old.size) assert.equal(next.rootB64, old.rootB64, "checkpoint fork at equal size");
    }
    witness.checkpoint = next;
  }
  // The fixture uses the compact side-file encoding. Compare bytes after substituting only verified fields.
  assert.deepEqual(actual, Buffer.from(JSON.stringify(before) + "\n"));
}

function assertUnchanged(snapshot) {
  for (const [path, original] of snapshot) {
    assert.equal(existsSync(path), original !== undefined, path);
    if (original === undefined) continue;
    const actual = readFileSync(path);
    if (actual.equals(original)) continue;
    if (path.endsWith(".witness.json")) assertVerifiedCheckpointSave(original, actual);
    else assert.fail("Changed custody file: " + path);
  }
}

test("matrix checkpoint contrasts reject a smaller signed note and an unverifiable note on disk", async t => {
  const { h, backup, w } = await witnessedBackup(t, { ownerPolicy: majority });
  const old = readFileSync(core.witnessStatePathFor(backup));
  const fresh = JSON.parse(readFileSync(core.witnessStatePathFor(h.history))).witnesses[w.origin].checkpoint;
  const next = JSON.parse(old);
  assert.ok(fresh.size > next.witnesses[w.origin].checkpoint.size);
  next.witnesses[w.origin].checkpoint = fresh;
  const encode = doc => Buffer.from(JSON.stringify(doc) + "\n");
  assertVerifiedCheckpointSave(old, encode(next));
  assert.throws(() => assertVerifiedCheckpointSave(encode(next), old), /regressed/);
  next.witnesses[w.origin].checkpoint = { ...fresh, note: fresh.note.replace(/.$/m, "X") };
  assert.throws(() => assertVerifiedCheckpointSave(old, encode(next)), { name: "NoteError", code: "INVALID_SIGNATURE" });
  // A normal store can update its witness side file. Replay the backup's signed note against the newer file.
  const smaller = JSON.parse(old).witnesses[w.origin].checkpoint;
  const persisted = () => JSON.parse(readFileSync(core.witnessStatePathFor(h.history))).witnesses[w.origin].checkpoint;
  const requests = [];
  let beforeHistoryReply;
  const store = core.openHistoryStore(h.history, { witness: {
    witnesses: [{ url: w.url, verifierKey: w.verifierKey }],
    fetch: (url, init) => {
      const { pathname, search } = new URL(url);
      requests.push(pathname + search);
      if (pathname === "/v1/checkpoint") return Promise.resolve(new Response(smaller.note));
      // The history reply carries the newer note and could mask an earlier downgrade.
      if (pathname.startsWith("/v1/histories/") && beforeHistoryReply === undefined) beforeHistoryReply = persisted();
      return fetch(url, init);
    },
  } });
  try {
    const report = await store.verifyWithWitnesses();
    assert.equal(report.remoteWitnessStatus, "OK");
    assert.ok(requests.includes("/v1/checkpoint"));
    assert.ok(requests.includes(`/v1/proofs/consistency?from=${smaller.size}&to=${fresh.size}`));
    assert.deepEqual(beforeHistoryReply, fresh);
  } finally { store.close(); }
  assert.deepEqual(persisted(), fresh);
  // Exercise the real persistent read path against a verifier mismatch.
  w.wrongKey();
  const file = core.witnessStatePathFor(backup);
  const failed = await start(["witness", "remove", w.url, "--accept-loss", "--history", backup, "--reason", reason]).done;
  assert.notEqual(failed.code, 0);
  assert.deepEqual(JSON.parse(readFileSync(file)).witnesses[w.origin].checkpoint, JSON.parse(old).witnesses[w.origin].checkpoint);
});

async function exercise(t, path, ownerPolicy, mode) {
  const { h, args, missingReason, localAfterReset, witness, insecure, target, expectedPaths = [path] } = await fixtures[path](t, path, ownerPolicy);
  const original = custodySnapshot(h.history);
  const trusted = join(h.dir, "independent.jsonl");
  writeFileSync(trusted, readFileSync(h.history), { mode: 0o600 });
  const baseLength = events(trusted).length;
  const unusedAnchorFlag = path === "anchor --allow-public-log" ? "--allow-remote" : "--allow-public-log";
  const explicitFalse = target && mode === "missing" ? [unusedAnchorFlag + "=false"] : [];
  // NEXT-RELEASE 21 (c) (rc.3.1 gate, Node 24: preparedFiles 0 !== 1): a real 2 s deadline ran out on a loaded machine before the
  // request was published. Now the deadline passes when the test says so: once the request file is there.
  const jumpFile = join(h.dir, "deadline-jump");
  const writer = start([...args, ...explicitFalse, "--reason", reason, "--history", h.history, ...(mode === "missing" ? [] :
    ["--cosign-dir", h.cosignDir, "--cosign-timeout", mode === "timeout" ? LONG_DEADLINE : "20s"])],
  mode === "timeout" ? { nodeArgs: ["--import", DEADLINE_JUMP], env: { DEADLINE_JUMP_FILE: jumpFile, DEADLINE_JUMP_MS: String(PAST_LONG_DEADLINE_MS) } } : {});
  exercised.add(path);
  let peer;
  try {
    if (mode === "signed" && !localAfterReset) {
      const first = await nthPrepared(h.cosignDir, 1, writer);
      assertUnchanged(original);
      if (insecure) assert.equal(witness.state.requests.length, 0);
      if (target) assert.equal(target.requests.length, 0);
      peer = start(["cosign", first, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
      const signed = await peer.done;
      assert.equal(signed.code, 0, signed.stdout + signed.stderr);
      if (insecure || target) {
        assert.ok(signed.value.attemptId);
        assert.ok(signed.value.signedRounds.length >= 1);
      } else assert.equal(signed.value.contextVerified, true);
    }
    if (mode === "timeout" && !localAfterReset) {
      // Only a limit on the machine, inside the command's 5 minutes; a command that ends first fails this at once.
      await nthPrepared(h.cosignDir, 1, writer, 240_000);
      writeFileSync(jumpFile, "");
    }
    const done = await writer.done;
    const journal = core.readDispositionLog(h.history + ".dispositions.jsonl");
    const awaitingBinding = witness && !insecure && mode === "timeout";
    assert.equal(core.openIntents(journal).length, awaitingBinding ? 1 : 0, done.stdout + done.stderr);
    const intents = journal.lines.filter(row => row.kind === "intent" && row.path === path);
    if (target && mode === "missing" && intents.length === 0) {
      assert.equal(done.code, 1);
      assert.equal(done.value.error.context.reason, missingReason);
      assert.ok(done.value.error.message.includes(path.split(" ")[1]), done.stdout);
      assert.ok(!done.value.error.message.includes(unusedAnchorFlag), done.stdout);
      assert.match(done.value.error.message, /irontrellis anchor --kind rekor .*--cosign-dir <private-directory>/, done.stdout);
      assert.equal(target.requests.length, 0);
      assertUnchanged(original);
      return;
    }
    assert.equal(intents.length, 1);
    const outcome = journal.lines.find(row => row.kind === "outcome" && row.intentId === intents[0].intentId);
    if ((mode === "missing" || mode === "timeout") && !localAfterReset) {
      assert.equal(done.code, 1, done.stdout + done.stderr);
      if (mode === "missing") {
        if (missingReason) assert.equal(done.value.error.context.reason, missingReason, done.stdout);
        assert.match(done.value.error.message, /--cosign-dir\b/, done.stdout);
        if (path === "witness remove --accept-loss")
          assert.match(done.value.error.message, /irontrellis witness remove <url> --accept-loss --reason <text> --cosign-dir <private-directory>/, done.stdout);
        assert.equal(preparedFiles(h.cosignDir).length, 0);
      } else {
        assert.equal(done.value.error.code, "COSIGN_TIMEOUT", done.stdout);
        assert.equal(preparedFiles(h.cosignDir).length, 1);
      }
      if (awaitingBinding) {
        assert.equal(witness.state.registrations, 1);
        const registration = done.value.error.context.witnessRegistration;
        assert.equal(registration.status, "registered");
        assert.equal(registration.bound, false);
        assert.ok(core.verifyWitnessReceipt(registration.receipt, [witness.verifierKey]).ok);
        assert.equal(outcome, undefined);
      } else {
        if (witness) assert.equal(witness.state.requests.length, 0);
        if (target) assert.equal(target.requests.length, 0);
        assert.equal(outcome?.result, "not-applied");
      }
      assertUnchanged(original);
      return;
    }
    assert.equal(done.code, 0, done.stdout + done.stderr);
    if (mode === "local" || localAfterReset) assert.equal(preparedFiles(h.cosignDir).length, 0);
    const all = events(h.history);
    const replay = core.replay(all);
    assert.equal(replay.status, "ACCEPTED");
    const covered = core.OVERRIDE_HISTORY_PATHS[path];
    const changes = all.slice(baseLength);
    assert.deepEqual(changes.slice(0, covered.length).map(event => event.type), covered);
    if (witness) {
      assert.equal(witness.state.registrations, 1);
      assert.ok(core.verifyWitnessReceipt(changes[0].data.witnesses[0].registration, [witness.verifierKey]).ok);
    }
    if (target) {
      const verified = core.verifyRekorAnchors(replay.state, { logs: [target.log] });
      assert.ok(verified.some(entry => entry.report.ok && entry.prefix === "PREFIX_OK"));
    }
    const records = changes.slice(covered.length, covered.length + expectedPaths.length);
    assert.deepEqual(records.map(event => event.type), expectedPaths.map(() => "OVERRIDE_DISPOSITION_RECORDED"));
    assert.deepEqual(records.map(event => event.data.path), expectedPaths);
    for (const record of records) {
      const intent = journal.lines.find(row => row.kind === "intent" && row.path === record.data.path);
      assert.equal(record.data.intentId, intent?.intentId);
      assert.equal(record.data.reason, reason);
      assert.deepEqual(record.data.coveredEventIds, changes.slice(0, covered.length).map(event => event.id));
    }
    assert.ok(changes.slice(covered.length + records.length).every(event => event.type === "STATE_CHECKPOINT"));
    assert.equal(outcome?.result, "done");
  } finally {
    if (peer && !peer.finished()) peer.child.kill();
    if (!writer.finished()) writer.child.kill();
    await Promise.all([writer.done, peer?.done]);
  }
}

test("override reference gives the directory workflow for a quorum", () => {
  const guide = readFileSync(new URL("../../../docs/reference/history-override-dispositions.md", import.meta.url), "utf8");
  assert.doesNotMatch(guide, /wait for co-signed/i);
  assert.match(guide, /irontrellis witness remove <url> --accept-loss .*--cosign-dir <private-directory>/);
});

for (const path of Object.keys(fixtures)) {
  test("override matrix: " + path + " / a", t => exercise(t, path, single, "local"));
  test("override matrix: " + path + " / b", async t => {
    await exercise(t, path, majority, "signed");
    await exercise(t, path, dispositionOnly, "signed");
  });
  test("override matrix: " + path + " / c", async t => {
    for (const policy of [majority, dispositionOnly]) {
      for (const mode of ["missing", "timeout"]) await exercise(t, path, policy, mode);
    }
  });
}

const creationPaths = [
  "init --reuse-existing-key",
  "init --no-next-key",
  "init --no-require-on-open",
  "init --allow-insecure-http",
  "migrate --reuse-existing-key",
  "migrate --no-next-key",
  "migrate --accept-unpinned-source",
];

for (const path of creationPaths) {
  test("override bootstrap: " + path, async t => {
    const [command, flag] = path.split(" ");
    const dir = tracked(mkdtempSync(join(tmpdir(), "override-bootstrap-")));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const history = join(dir, "created.jsonl");
    if (flag === "--reuse-existing-key") core.createOwnerKeyFile(core.ownerKeyPathFor(history), "owner:1");
    const args = [command];
    if (command === "migrate") {
      const source = join(dir, "legacy.jsonl");
      copyFileSync(new URL("../../reference-0.2/tests/fixtures/handover-history.jsonl", import.meta.url), source);
      args.push(source, history);
      if (flag !== "--accept-unpinned-source") args.push("--accept-unpinned-source");
    } else {
      args.push("--owner", "operations", "--history", history);
      if (flag === "--allow-insecure-http" || flag === "--no-require-on-open") {
        const w = await startFakeWitness({ name: "creation-matrix", seed: 793 });
        t.after(() => w.close());
        args.push("--witness", w.url, "--verifier-key", w.verifierKey, "--mode", "sync");
      }
    }
    const done = await start([...args, flag, "--reason", reason]).done;
    exercised.add(path);
    assert.equal(done.code, 0, done.stdout + done.stderr);
    const all = events(history);
    const replay = core.replay(all);
    assert.equal(replay.status, "ACCEPTED");
    const record = all.find(event => event.type === "OVERRIDE_DISPOSITION_RECORDED" && event.data.path === path);
    assert.ok(record, "expected the creation disposition in the new history");
    const covered = record.data.coveredEventIds.map(id => all.find(event => event.id === id)?.type);
    assert.deepEqual(covered, core.OVERRIDE_HISTORY_PATHS[path]);
    assert.equal(record.data.additionalControlAuthorizations?.length ?? 0, 0);
    assert.ok(record.data.controlAuthorization.keyId);
  });
}

const reservedPath = "hook init --allow run-shell";
test("override reserved: " + reservedPath, () => {
  const notice = core.noticeForPath(reservedPath);
  assert.equal(notice?.noticeId, "hook.init.allow-run-shell/2"); // /1 retired: its advice named a separate OS user
  assert.equal(core.resolveNotice(notice.noticeId, core.noticeSha256(notice.text)).status, "FOUND");
  assert.deepEqual(core.OVERRIDE_HISTORY_PATHS[reservedPath], ["AUTHORITY_GRANTED"]);
  exercised.add(reservedPath);
});

test("every registered history override has a matrix, bootstrap or reserved fixture", () => {
  const paths = [...Object.keys(fixtures), ...creationPaths, reservedPath];
  const registry = Object.keys(core.OVERRIDE_HISTORY_PATHS).sort();
  assert.deepEqual(paths.sort(), registry);
  assert.deepEqual([...exercised].sort(), registry);
});
