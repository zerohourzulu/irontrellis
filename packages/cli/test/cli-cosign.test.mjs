// ROADMAP-RC3 1.1(b): co-signing from the command line. Owner writes under a 2-of-2 owner policy with --cosign-dir
// wait for the other owner's `irontrellis cosign` entry and then submit; every refusal (directory, entry, prepared
// file, timeout, moved head, partial multi-step) is a pinned code that names what it refused, and nothing is written
// short. Build first (`pnpm build`).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";

import { cosign, events, nextPrepared, nthPrepared, preparedFiles, run, sleep, start, stemOf, twoOfTwo, waitFor, witnessedBackup } from "./support/cosign-fixture.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const core = await import("@ramex-labs/irontrellis");
const here = fileURLToPath(new URL(".", import.meta.url));
const { ownerOnlyModeEnforced, windowsFileRules } = await import(pathToFileURL(resolve(here, "../../core/dist/platform.js")).href);
const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
const GRANT = (id) => ["grant", id, "--to", "bea", "--actions", "read", "--resources", "doc:1", "--expires", "2099-01-01T00:00:00Z"];

function windowsPremise() {
  assert.equal(process.platform, "win32");
  assert.equal(ownerOnlyModeEnforced(), false);
  assert.equal(windowsFileRules(), true);
}

function assertWindowsOutputFile(file) {
  windowsPremise();
  const stat = lstatSync(file);
  assert.equal(stat.isFile(), true);
  assert.equal(stat.mode & 0o777, 0o666);
}

function makeWindowsLink(file, link) {
  windowsPremise();
  try {
    symlinkSync(file, link, "file");
  } catch (error) {
    assert.equal(error.code, "EPERM", "a file symlink needs a privilege this account does not have");
    const target = link + "-target";
    mkdirSync(target);
    symlinkSync(target, link, "junction");
  }
  assert.equal(lstatSync(link).isSymbolicLink(), true);
}

test("1.1(b): without --cosign-dir a 2-of-2 owner write is refused as before (CONTROL_AUTHORIZATION_INVALID {required 2, present 1})", async (t) => {
  const h = await twoOfTwo(t);
  const r = run(["agent", "create", "bea", "--history", h.history]);
  assert.equal(r.code, 1, r.stdout);
  assert.equal(r.value.error.code, "CONTROL_AUTHORIZATION_INVALID");
});

test("1.1(b): agent create, grant and budget declare with --cosign-dir wait for owner:2's `irontrellis cosign`, then submit; files are 0600, carry the command's name and no key material; the history verifies", async (t) => {
  const timeout = windowsFileRules() ? ["--cosign-timeout", "20s"] : [];
  if (windowsFileRules()) windowsPremise();
  const h = await twoOfTwo(t);
  const before = events(h.history).length;
  const steps = [["agent", "create", "bea"], GRANT("g1"), ["budget", "declare", "b1", "--count-cap", "5", "--actors", "bea"]];
  const seen = new Set();
  for (const args of steps) {
    const job = start([...args, "--history", h.history, "--cosign-dir", h.cosignDir, ...timeout]);
    const prepared = await nextPrepared(h.cosignDir, seen, job);
    // The prepared file can appear before the child's stderr line is flushed (seen under the gate's parallel load,
    // run-129): wait for the line, bounded, then assert it.
    await waitFor("the co-signature notice on stderr", () => /each other owner runs: /.test(job.stderr()), job);
    assert.match(job.stderr(), /co-signatures needed for .*: 1 more of 2/);
    assert.match(job.stderr(), /each other owner runs: irontrellis cosign .*\.prepared\.json --key/);
    const doc = JSON.parse(readFileSync(prepared, "utf8"));
    assert.equal(doc.version, "irontrellis-cosign-prepared/1");
    assert.equal(doc.commandId, `irontrellis ${args[0] === "grant" ? "grant" : args.slice(0, 2).join(" ")}`, "a reviewed command identifier, never the command line");
    if (ownerOnlyModeEnforced()) assert.equal(statSync(prepared).mode & 0o777, 0o600);
    else assertWindowsOutputFile(prepared);
    const signed = cosign(prepared, h.o2File);
    assert.equal(signed.code, 0, signed.stdout + signed.stderr);
    assert.equal(signed.value.challengeVerified, true);
    assert.equal(signed.value.contextVerified, false);
    if (ownerOnlyModeEnforced()) assert.equal(statSync(signed.value.entry).mode & 0o777, 0o600);
    else assertWindowsOutputFile(signed.value.entry);
    const done = await job.done;
    assert.equal(done.code, 0, done.stdout + done.stderr);
  }
  const all = readdirSync(h.cosignDir).map((n) => readFileSync(join(h.cosignDir, n), "utf8")).join("\n");
  const key2 = JSON.parse(readFileSync(h.o2File, "utf8")).privateKey, key1 = JSON.parse(readFileSync(core.ownerKeyPathFor(h.history), "utf8")).privateKey;
  assert.equal(all.includes(key2) || all.includes(key1), false, "no private key in any co-sign file");
  assert.equal(events(h.history).length, before + 3);
  assert.equal(run(["verify", "--history", h.history, "--no-remote", "--reason", "test: offline verify of a co-signed history"]).code, 0);
});

test("4ge (Astra's G3 R3): counterparty rotate under 2-of-2 co-signs both events through --cosign-dir, then writes them in ONE append (nothing before the second co-signature)", async (t) => {
  const h = await twoOfTwo(t);
  const seen = new Set();
  const k1 = core.generateKeyPair("ed25519", "acme:1"), k2 = core.generateKeyPair("ed25519", "acme:2");
  const register = start(["counterparty", "register", "acme", "--key", `acme:1=${k1.credential}`, "--history", h.history, "--cosign-dir", h.cosignDir]);
  assert.equal(cosign(await nextPrepared(h.cosignDir, seen, register), h.o2File).code, 0);
  assert.equal((await register.done).code, 0, register.stderr());
  const before = events(h.history).length;
  const rotate = start(["counterparty", "rotate", "acme", "--key", `acme:2=${k2.credential}`, "--history", h.history, "--cosign-dir", h.cosignDir]);
  const retirement = await nextPrepared(h.cosignDir, seen, rotate);
  assert.equal(JSON.parse(readFileSync(retirement, "utf8")).event.type, "COUNTERPARTY_RETIRED");
  assert.equal(cosign(retirement, h.o2File).code, 0);
  const registration = await nextPrepared(h.cosignDir, seen, rotate);
  assert.equal(JSON.parse(readFileSync(registration, "utf8")).event.type, "COUNTERPARTY_REGISTERED");
  assert.equal(events(h.history).length, before, "nothing appended between the two co-signatures");
  assert.equal(cosign(registration, h.o2File).code, 0);
  const done = await rotate.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  const all = events(h.history);
  assert.deepEqual(all.slice(before).map((e) => e.type), ["COUNTERPARTY_RETIRED", "COUNTERPARTY_REGISTERED"]);
  assert.equal(core.openHistoryStore(h.history, { inspect: true }).state().counterparties.get("acme").status, "ACTIVE");
  assert.equal(run(["verify", "--history", h.history, "--no-remote", "--reason", "test: offline verify of a co-signed history"]).code, 0);
});

test("legacy requests refuse operation-only records before confirmation or publication", async t => {
  const { COSIGN_PREPARED_VERSION, cosignFlow, directoryAuthorizer } = await import("../dist/cosign.js");
  const dir = tracked(mkdtempSync(join(tmpdir(), "legacy-operation-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "request.json");
  const event = { id: "test-record", type: "OVERRIDE_DISPOSITION_RECORDED", timestamp: 1, data: { recordedFrom: "SAME_APPEND" } };
  const previousHead = { position: 0, canonicalTime: 0, hash: "0x" + "00".repeat(32) };
  // Deliberately inert challenge and no key: envelope admission precedes signing.
  const prepared = { event, previousHead, challenge: { domain: core.createLocalDomain() }, challengeHash: previousHead.hash, required: 1, signers: [] };
  const doc = { ...prepared, version: COSIGN_PREPARED_VERSION };
  const operationRequired = error => error.code === "COSIGN_OPERATION_INVALID" && error.context.reason === "OPERATION_FORMAT_REQUIRED";
  const confirm = () => assert.fail("legacy request reached confirmation");
  const collect = directoryAuthorizer({ dir, commandId: "test", historyId: previousHead.hash, deadline: Date.now() + 30_000, log: () => {} });
  await assert.rejects(collect(prepared), operationRequired);
  assert.deepEqual(readdirSync(dir), []);
  for (const candidate of [doc, { ...doc, event: { ...event, type: "OWNER_KEYS_ROTATED", data: {} }, operation: {} }]) {
    writeFileSync(path, JSON.stringify(candidate), { mode: 0o600 });
    await assert.rejects(cosignFlow(path, join(dir, "absent-key"), undefined, confirm), operationRequired);
    assert.deepEqual(readdirSync(dir), ["request.json"]);
  }
  // A log import belongs to the ordinary single-event path and reaches its challenge checks.
  writeFileSync(path, JSON.stringify({ ...doc, event: { ...event, data: { recordedFrom: "LOG_IMPORT" } } }));
  await assert.rejects(cosignFlow(path, join(dir, "absent-key"), undefined, confirm), e => e.code === "COSIGN_PREPARED_INVALID");
});

test("1.1(b): owner rotate-key under 2-of-2 collects owner:2 through the directory (rotation is prepared, co-signed, committed)", async (t) => {
  const h = await twoOfTwo(t);
  // The rotation replaces the key set with the one new key, so the restated policy is 1 of 1; the rotation itself needs 2 of 2.
  const policy = join(h.dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1 }));
  const job = start(["owner", "rotate-key", "--owner-policy", policy, "--history", h.history, "--cosign-dir", h.cosignDir]);
  const prepared = await nthPrepared(h.cosignDir, 1, job);
  const request = JSON.parse(readFileSync(prepared, "utf8"));
  assert.equal(request.version, "irontrellis-cosign-prepared/1");
  assert.equal(request.event.type, "OWNER_KEYS_ROTATED");
  const approval = cosign(prepared, h.o2File);
  assert.equal(approval.code, 0, approval.stdout);
  assert.equal(approval.value.contextVerified, false);
  const done = await job.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  // The new set is one key under 1 of 1, so this host's new key writes it alone; nothing more is asked of owner:2.
  assert.deepEqual(events(h.history).slice(-2).map((e) => e.type), ["OWNER_KEYS_ROTATED", "STATE_CHECKPOINT"]);
  assert.equal(readdirSync(h.cosignDir).filter((f) => f.endsWith(".prepared.json")).length, 1, "one prepared file: the rotation's");
  assert.equal(run(["verify", "--history", h.history, "--no-remote", "--reason", "test: offline verify of a co-signed history"]).code, 0);
});

test("cosign: a co-signer of owner rotate-key reads in words which owner keys the rotation retires, its own among them; an event that retires none has no such line", async (t) => {
  const h = await twoOfTwo(t, { nextKey: false });
  const grant = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir]);
  const seen = new Set();
  const plain = run(["cosign", await nextPrepared(h.cosignDir, seen, grant), "--key", h.o2File, "--yes"], false);
  assert.equal(plain.code, 0, plain.stderr);
  assert.doesNotMatch(plain.stdout, /RETIRES/);
  assert.equal((await grant.done).code, 0);
  const policy = join(h.dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1 }));
  const job = start(["owner", "rotate-key", "--owner-policy", policy, "--history", h.history, "--cosign-dir", h.cosignDir]);
  const shown = run(["cosign", await nextPrepared(h.cosignDir, seen, job), "--key", h.o2File, "--yes"], false);
  assert.equal(shown.code, 0, shown.stderr);
  assert.match(shown.stdout, /^ {2}RETIRES {4}owner:1, owner:2: no longer owner key\(s\) once this is recorded$/m);
  assert.equal((await job.done).code, 0);
});

for (const dispositionThreshold of [1, 2]) test(
  `a standalone /1 approval stays usable outside the rotation scope when the disposition requires ${dispositionThreshold} owner(s)`, async t => {
  const { directoryAuthorizer } = await import("../dist/cosign.js");
  const h = await twoOfTwo(t, { versionSet: "2.3", nextKey: false,
    ownerPolicy: { threshold: dispositionThreshold, byType: { OWNER_KEYS_ROTATED: 2 } } });
  const owner = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", now: Date.now, witness: false });
  t.after(() => owner.close());
  const before = readFileSync(h.history), pin = readFileSync(h.history + ".head");
  const keyPath = core.ownerKeyPathFor(h.history), ownerKey = readFileSync(keyPath);
  const reader = core.openHistoryStore(h.history, { inspect: true, witness: false });
  const state = reader.state();
  reader.close();
  const reason = "Review this owner rotation";
  const rotation = await owner.prepareOwnerKeyRotation({ retire: [h.o1.keyId], ownerPolicy: { threshold: dispositionThreshold, byType: { OWNER_KEYS_ROTATED: 2 } }, nextKey: false, reason });
  const rule = core.controlRuleAt(state, rotation.event, rotation.previousHead.position + 1);
  assert.equal(rotation.required, 2);
  const collect = directoryAuthorizer({ dir: h.cosignDir, historyId: state.eventHistoryHashes[0], ownKeyId: h.o1.keyId,
    commandId: "irontrellis owner rotate-key", deadline: Date.now() + 20000, pollMs: 5, log() {} });
  const collecting = collect({ ...rotation, signers: core.eligibleSigners(rotation.event, rule) });
  const [file] = preparedFiles(h.cosignDir);
  const prepared = join(h.cosignDir, file);
  assert.equal(JSON.parse(readFileSync(prepared)).version, "irontrellis-cosign-prepared/1");
  const approval = cosign(prepared, h.o2File);
  assert.equal(approval.code, 0, approval.stdout);
  assert.equal(approval.value.contextVerified, false);
  const additionalAuthorizations = await collecting;
  assert.deepEqual(additionalAuthorizations.map(entry => entry.keyId), [h.o2.keyId]);
  const path = "owner rotate-key --emergency", notice = core.noticeForPath(path);
  const disposition = { path, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text),
    intentId: "93".repeat(16), intentAt: Date.now(), reason, operator: { osUser: "fixture", uid: null, host: null } };
  const commit = () => owner.commitOwnerKeyRotation(rotation, { additionalAuthorizations });
  assert.equal(approval.value.challengeHash, rotation.challengeHash);
  const keyFiles = [core.nextOwnerKeyPathFor(h.history), core.pendingOwnerKeyPathFor(h.history),
    core.pendingNextOwnerKeyPathFor(h.history), core.pendingRotationPathFor(h.history)];
  const keyState = () => keyFiles.map(file => existsSync(file) ? readFileSync(file) : null);
  const staged = keyState();
  await assert.rejects(owner.withDisposition(disposition, commit),
    e => e.code === "INVALID_INPUT" && /scope requires rotateOwnerKey/.test(e.message) &&
      /commit its approvals outside the scope/.test(e.message));
  assert.deepEqual(keyState(), staged);
  assert.deepEqual(readFileSync(h.history), before);
  assert.deepEqual(readFileSync(h.history + ".head"), pin);
  assert.deepEqual(readFileSync(keyPath), ownerKey);
  // The same prepared rotation and approvals are valid for their original standalone request.
  const committed = await commit();
  assert.equal(committed.eventId, rotation.event.id);
  assert.equal(core.replay(events(h.history)).status, "ACCEPTED");
});

test("1.1(b): one key is enough (M = 1): --cosign-dir writes no prepared file and the authorizer is never called", async (t) => {
  const h = await twoOfTwo(t, { ownerPolicy: { threshold: 1 } });
  const r = run(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir]);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.deepEqual(readdirSync(h.cosignDir), []);
  assert.doesNotMatch(r.stderr, /co-signatures needed/);
});

test("1.1(b): an automatic checkpoint never waits for co-signers: the write that crosses it returns at once; status and verify say 'checkpoint due: needs co-signers'; checkpoint create --cosign-dir writes it", async (t) => {
  const h = await twoOfTwo(t, { ownerPolicy: { threshold: 1, byType: { STATE_CHECKPOINT: 2 } }, checkpointPolicy: { everyEvents: 2 } });
  const checkpointsBefore = events(h.history).filter((e) => e.type === "STATE_CHECKPOINT").length;
  for (const id of ["bea", "cal"]) {
    const began = Date.now();
    const r = run(["agent", "create", id, "--history", h.history, "--cosign-dir", h.cosignDir]);
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.ok(Date.now() - began < 15_000, "returned without waiting");
  }
  assert.deepEqual(readdirSync(h.cosignDir), [], "the automatic checkpoint asked nobody");
  assert.equal(events(h.history).filter((e) => e.type === "STATE_CHECKPOINT").length, checkpointsBefore, "no checkpoint written short");
  const status = run(["status", "--history", h.history]);
  assert.equal(status.value.checkpointDue.requiredSignatures, 2);
  assert.match(run(["status", "--history", h.history], false).stdout, /checkpoint due: needs co-signers/);
  assert.equal(run(["verify", "--history", h.history, "--no-remote", "--reason", "test: offline verify with a checkpoint due"]).value.checkpointDue.requiredSignatures, 2);
  assert.match(run(["verify", "--history", h.history, "--no-remote", "--reason", "test: offline verify with a checkpoint due"], false).stdout, /checkpoint due: needs co-signers/);

  const job = start(["checkpoint", "create", "--history", h.history, "--cosign-dir", h.cosignDir]);
  assert.equal(cosign(await nthPrepared(h.cosignDir, 1, job), h.o2File).code, 0);
  const done = await job.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  assert.equal(events(h.history).at(-1).type, "STATE_CHECKPOINT");
  assert.equal(run(["status", "--history", h.history]).value.checkpointDue, undefined);
  assert.doesNotMatch(run(["status", "--history", h.history], false).stdout, /checkpoint due/);
});

test("a co-sign directory owned by another user is refused before publishing a reply", { skip: typeof process.getuid !== "function" }, async t => {
  const { checkCosignDir } = await import("../dist/cosign.js");
  const dir = tracked(mkdtempSync(join(tmpdir(), "cosign-owner-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  assert.equal(checkCosignDir(dir), dir);
  const ownerUid = statSync(dir).uid;
  t.mock.method(process, "getuid", () => ownerUid + 1);
  assert.throws(() => checkCosignDir(dir), e => e.code === "COSIGN_DIR_UNSAFE" && e.context.reason === "NOT_OWNER");
  assert.deepEqual(readdirSync(dir), []);
});

test("MR-436 F-B: on Windows the co-sign folder's and entry's mode bits are not checked (the ACL is the operator's); on Linux a 0777 folder is still refused; the other checks stay on Windows", async (t) => {
  const { checkCosignDir, privateOperationDir, readRegular } = await import("../dist/cosign.js");
  const dir = tracked(mkdtempSync(join(tmpdir(), "cosign-modes-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const windows = windowsFileRules();
  if (windows) windowsPremise();
  const winRules = windows ? undefined : { platform: "win32" };
  chmodSync(dir, 0o777);
  assert.equal(checkCosignDir(dir, winRules), dir, "win32: a 0777 folder is accepted");
  assert.equal(privateOperationDir(dir, winRules), dir, "win32: the operation folder too");
  if (!windows) {
    assert.throws(() => checkCosignDir(dir, { platform: "linux" }), (e) => e.code === "COSIGN_DIR_UNSAFE" && e.context.reason === "WRITABLE_BY_OTHERS", "linux: 0777 refused");
  }
  chmodSync(dir, 0o750);
  if (windows) {
    assert.notEqual(statSync(dir).mode & 0o022, 0, "chmod leaves synthetic group or other write bits");
    assert.equal(checkCosignDir(dir), dir);
    assert.equal(privateOperationDir(dir), dir);
  } else {
    assert.equal(statSync(dir).mode & 0o777, 0o750);
    assert.equal(checkCosignDir(dir, { platform: "linux" }), dir);
    assert.throws(() => privateOperationDir(dir, { platform: "linux" }), (e) => e.code === "COSIGN_DIR_UNSAFE", "linux: a group-readable operation folder is refused");
  }
  const entry = join(dir, "entry.json"); writeFileSync(entry, "{}", { mode: 0o644 }); chmodSync(entry, 0o644);
  if (windows) assertWindowsOutputFile(entry);
  assert.equal(readRegular(entry, 4096, winRules).privateFile, true, "win32: a 0644 entry is this account's own file");
  if (!windows) assert.equal(readRegular(entry, 4096, { platform: "linux" }).privateFile, false, "linux: a 0644 entry is not private");
  // Every check that is not a mode bit stays on Windows.
  assert.throws(() => checkCosignDir(join(dir, "absent"), winRules), (e) => e.context.reason === "MISSING");
  // MR-458: a junction, which a standard Windows account may make (a symbolic link needs a privilege there); a symlink elsewhere.
  symlinkSync(dir, join(dir, "link"), "junction");
  assert.throws(() => checkCosignDir(join(dir, "link"), winRules), (e) => e.context.reason === "SYMLINK");
  assert.throws(() => checkCosignDir(entry, winRules), (e) => e.context.reason === "NOT_A_DIRECTORY");
});

test("1.1(b): the co-sign directory must be the user's own, a real directory, not group- or world-writable; --cosign-timeout needs --cosign-dir and is at most 24h", async (t) => {
  const h = await twoOfTwo(t);
  const code = (args) => { const r = run(["agent", "create", "bea", "--history", h.history, ...args]); return [r.code, r.value.error.code, r.value.error.context?.reason]; };
  const open = join(h.dir, "open");
  mkdirSync(open); chmodSync(open, 0o770);
  if (ownerOnlyModeEnforced()) {
    assert.deepEqual(code(["--cosign-dir", open]), [1, "COSIGN_DIR_UNSAFE", "WRITABLE_BY_OTHERS"]);
    chmodSync(open, 0o702);
    assert.deepEqual(code(["--cosign-dir", open]), [1, "COSIGN_DIR_UNSAFE", "WRITABLE_BY_OTHERS"]);
  } else {
    windowsPremise();
    assert.notEqual(statSync(open).mode & 0o022, 0, "the directory reports synthetic write bits");
    const before = readFileSync(h.history);
    const result = run(["agent", "create", "bea", "--history", h.history, "--cosign-dir", open, "--cosign-timeout", "5s"]);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.equal(result.value.error.code, "COSIGN_TIMEOUT");
    const prepared = preparedFiles(open);
    assert.equal(prepared.length, 1);
    assert.ok(existsSync(join(open, stemOf(prepared[0]) + ".expired")));
    assert.deepEqual(readFileSync(h.history), before);
  }
  if (windowsFileRules()) {
    symlinkSync(h.cosignDir, join(h.dir, "link"), "junction");
    assert.ok(lstatSync(join(h.dir, "link")).isSymbolicLink());
  } else {
    symlinkSync(h.cosignDir, join(h.dir, "link"));
  }
  assert.deepEqual(code(["--cosign-dir", join(h.dir, "link")]), [1, "COSIGN_DIR_UNSAFE", "SYMLINK"]);
  assert.deepEqual(code(["--cosign-dir", join(h.dir, "absent")]), [1, "COSIGN_DIR_UNSAFE", "MISSING"]);
  writeFileSync(join(h.dir, "plain"), "");
  assert.deepEqual(code(["--cosign-dir", join(h.dir, "plain")]), [1, "COSIGN_DIR_UNSAFE", "NOT_A_DIRECTORY"]);
  assert.deepEqual(code(["--cosign-timeout", "5m"]).slice(0, 2), [1, "USAGE"]);
  assert.deepEqual(code(["--cosign-dir", h.cosignDir, "--cosign-timeout", "25h"]).slice(0, 2), [1, "USAGE"]);
  assert.deepEqual(code(["--cosign-dir", h.cosignDir, "--cosign-timeout", "soon"]).slice(0, 2), [1, "USAGE"]);
  assert.deepEqual(readdirSync(h.cosignDir), []);
});

/** Starts `agent create bea --cosign-dir`, plants one entry file for its prepared event, and returns the refusal. */
async function planted(t, plant, timeout = "60s") {
  const h = await twoOfTwo(t);
  const before = events(h.history).length;
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", timeout]);
  const prepared = await nthPrepared(h.cosignDir, 1, job);
  await plant({ ...h, prepared, stem: stemOf(prepared.slice(h.cosignDir.length + 1)), doc: JSON.parse(readFileSync(prepared, "utf8")) });
  const done = await job.done;
  assert.equal(events(h.history).length, before, "nothing was written");
  return { ...done, h };
}
/** A valid entry from owner:2 for the prepared file, as JSON text (via the cosign command into a scratch place). */
const validEntry = (h, prepared) => {
  const out = join(h.dir, `scratch-${Date.now()}-${Math.random()}.json`);
  const r = cosign(prepared, h.o2File, ["--out", out]);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  return JSON.parse(readFileSync(out, "utf8"));
};
const refused = (done, reason, file) => {
  assert.equal(done.code, 1, done.stdout + done.stderr);
  assert.equal(done.value.error.code, "COSIGN_ENTRY_INVALID", done.stdout);
  assert.equal(done.value.error.context.reason, reason);
  if (file !== undefined) assert.equal(done.value.error.context.file, file);
};

test("1.1(b) entries: a symbolic link, a FIFO and an oversized file are refused by name (never followed, never blocking)", async (t) => {
  if (windowsFileRules()) {
    windowsPremise();
    let linkName, directoryName;
    const linked = await planted(t, p => {
      const target = join(p.dir, "real.json");
      writeFileSync(target, JSON.stringify(validEntry(p, p.prepared)));
      linkName = p.stem + ".ln.entry.json";
      makeWindowsLink(target, join(p.cosignDir, linkName));
    }, "10s");
    refused(linked, "NOT_A_REGULAR_FILE", linkName);
    assert.match(linked.value.error.message, /is a symbolic link/);
    const directory = await planted(t, p => {
      directoryName = p.stem + ".dir.entry.json";
      const path = join(p.cosignDir, directoryName);
      mkdirSync(path);
      assert.ok(lstatSync(path).isDirectory());
    }, "10s");
    refused(directory, "NOT_A_REGULAR_FILE", directoryName);
    assert.match(directory.value.error.message, /dir\.entry\.json: is not a regular file/);
  } else {
    refused(await planted(t, (p) => { writeFileSync(join(p.dir, "real.json"), JSON.stringify(validEntry(p, p.prepared))); symlinkSync(join(p.dir, "real.json"), join(p.cosignDir, `${p.stem}.ln.entry.json`)); }), "NOT_A_REGULAR_FILE");
    const fifo = await planted(t, (p) => { const r = spawnSync("mkfifo", ["-m", "600", join(p.cosignDir, `${p.stem}.fifo.entry.json`)]); assert.equal(r.status, 0, String(r.stderr)); });
    refused(fifo, "NOT_A_REGULAR_FILE");
    assert.match(fifo.value.error.message, /fifo\.entry\.json: is not a regular file/);
  }
  const big = await planted(t, (p) => { writeFileSync(join(p.cosignDir, `${p.stem}.big.entry.json`), " ".repeat(5000), { mode: 0o600 }); });
  refused(big, "NOT_A_REGULAR_FILE");
  assert.match(big.value.error.message, /larger than 4096 bytes/);
});

test("1.1(b) entries: a malformed file is refused after three unchanged reads; a file still being written is read again and then accepted", async (t) => {
  const bad = await planted(t, (p) => { writeFileSync(join(p.cosignDir, `${p.stem}.junk.entry.json`), "{not json", { mode: 0o600 }); });
  refused(bad, "MALFORMED");
  assert.match(bad.value.error.message, /unchanged for three reads/);

  const h = await twoOfTwo(t);
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir]);
  const prepared = await nthPrepared(h.cosignDir, 1, job);
  const text = JSON.stringify(validEntry(h, prepared));
  const target = join(h.cosignDir, `${stemOf(prepared.slice(h.cosignDir.length + 1))}.slow.entry.json`);
  writeFileSync(target, text.slice(0, 20), { mode: 0o600 });
  await sleep(1500);
  writeFileSync(target, text.slice(0, 60), { mode: 0o600 });
  await sleep(1500);
  writeFileSync(target, text, { mode: 0o600 });
  const done = await job.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  assert.equal(events(h.history).at(-1).type, "AGENT_CREATED");
});

test("1.1(b) entries: a bad signature, a wrong event, a key that may not sign, the command's own key and a signer twice are each refused by name", async (t) => {
  refused(await planted(t, (p) => { const e = validEntry(p, p.prepared); e.signature = `0x${"00".repeat(64)}`; writeFileSync(join(p.cosignDir, `${p.stem}.bad.entry.json`), JSON.stringify(e)); }), "BAD_SIGNATURE", undefined);
  refused(await planted(t, (p) => { const e = validEntry(p, p.prepared); e.eventId = "other"; writeFileSync(join(p.cosignDir, `${p.stem}.wrong.entry.json`), JSON.stringify(e)); }), "WRONG_EVENT");
  refused(await planted(t, (p) => {
    const o3 = core.createOwnerKeyFile(join(p.dir, "third.owner-key.json"), "owner:3");
    const e = validEntry(p, p.prepared); e.keyId = o3.keyId; writeFileSync(join(p.cosignDir, `${p.stem}.third.entry.json`), JSON.stringify(e));
  }), "NOT_ELIGIBLE");
  refused(await planted(t, (p) => { const e = validEntry(p, p.prepared); e.keyId = "owner:1"; writeFileSync(join(p.cosignDir, `${p.stem}.own.entry.json`), JSON.stringify(e)); }), "DUPLICATE_SIGNER");
  const twice = await planted(t, (p) => { const e = JSON.stringify(validEntry(p, p.prepared)); writeFileSync(join(p.cosignDir, `${p.stem}.a.entry.json`), e); writeFileSync(join(p.cosignDir, `${p.stem}.b.entry.json`), e); });
  // Both copies arrive in one directory listing: the second is refused (one signer counts once).
  refused(twice, "DUPLICATE_SIGNER", `${twice.value.error.context.file}`);
  assert.match(twice.value.error.context.file, /\.b\.entry\.json$/);
});

test("directory signing refuses repeated JSON members in the request and the reply", async t => {
  const done = await planted(t, p => {
    const request = readFileSync(p.prepared, "utf8");
    // Equal values are ambiguous too. The request keeps its valid event and challenge.
    const duplicate = request.replace(/"position"(\s*:\s*\d+)/, '"position"$1,"position"$1');
    assert.notEqual(duplicate, request);
    const copy = join(p.dir, "duplicate.prepared.json"), reply = join(p.dir, "duplicate-reply.json");
    writeFileSync(copy, duplicate);
    const declined = cosign(copy, p.o2File, ["--out", reply]);
    assert.equal(declined.value?.error?.context?.reason, "DUPLICATE_KEY");
    assert.equal(existsSync(reply), false);
    const valid = validEntry(p, p.prepared);
    const repeated = JSON.stringify(valid).replace('"keyId":', `"keyId":${JSON.stringify(valid.keyId)},"keyId":`);
    assert.deepEqual(JSON.parse(repeated), valid);
    writeFileSync(join(p.cosignDir, `${p.stem}.repeat.entry.json`), repeated);
  });
  refused(done, "DUPLICATE_KEY");
});

test("1.1(b): a timeout writes nothing (COSIGN_TIMEOUT), marks the prepared file .expired, and leaves the history as it was", async (t) => {
  const h = await twoOfTwo(t);
  const before = events(h.history).length;
  const r = run(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "2s"]);
  assert.equal(r.code, 1);
  assert.equal(r.value.error.code, "COSIGN_TIMEOUT");
  assert.deepEqual([r.value.error.context.received, r.value.error.context.needed], [0, 1]);
  const names = readdirSync(h.cosignDir);
  assert.equal(names.filter((n) => n.endsWith(".expired")).length, 1);
  assert.equal(names.filter((n) => n.endsWith(".prepared.json")).length, 1);
  assert.equal(events(h.history).length, before);
});

test("cosign: a request whose deadline has passed is refused before anything is signed (COSIGN_TIMEOUT REQUEST_EXPIRED), as an operation request is", async (t) => {
  const h = await twoOfTwo(t);
  assert.equal(run(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "2s"]).value.error.code, "COSIGN_TIMEOUT");
  const [name] = preparedFiles(h.cosignDir);
  const late = cosign(join(h.cosignDir, name), h.o2File);
  assert.equal(late.code, 1, late.stdout);
  assert.deepEqual([late.value.error.code, late.value.error.context.timeoutReason], ["COSIGN_TIMEOUT", "REQUEST_EXPIRED"]);
  assert.match(late.value.error.nextStep, /^Ask the owner who prepared the request to prepare it again/);
  assert.deepEqual(readdirSync(h.cosignDir).filter((n) => n.endsWith(".entry.json")), [], "no signature was written");
});

test("1.1(b): a head that moves while the command waits gives HISTORY_CONFLICT on submit, nothing of it is written and the command does not retry; the stale request was signed with 'NOT verified' context", async (t) => {
  const h = await twoOfTwo(t);
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir]);
  const prepared = await nthPrepared(h.cosignDir, 1, job);
  // Another owner process writes meanwhile (the waiting command holds no lock).
  const other = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", now: () => Date.now(), authorize: async (p) => [await core.authorizeControlEvent(h.o2, p)] });
  await other.createAgent({ id: "cal" });
  await other.flush();
  other.close();
  // The prepared file is now stale but internally consistent: cosign signs what it shows and says the context is not verified.
  const signed = run(["cosign", prepared, "--key", h.o2File, "--yes"], false);
  assert.equal(signed.code, 0, signed.stderr);
  assert.match(signed.stdout, /NOT VERIFIED that this history, head, owner policy or request is current/);
  const done = await job.done;
  assert.equal(done.code, 1, done.stdout + done.stderr);
  assert.equal(done.value.error.code, "HISTORY_CONFLICT");
  assert.equal(events(h.history).filter((e) => e.type === "AGENT_CREATED").map((e) => e.data.agentId ?? e.data.id).includes("bea"), false);
  assert.equal(preparedFiles(h.cosignDir).length, 1, "no second request: no retry");
});

test("a co-signed stop that lost its place says that the stop is not recorded, names both positions and what to do; another co-signed write has no word of a stop", async (t) => {
  const h = await twoOfTwo(t);
  const other = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", now: () => Date.now(), authorize: async (p) => [await core.authorizeControlEvent(h.o2, p)] });
  await other.createAgent({ id: "bea" });
  await other.grant({ id: "g1", to: "bea", actions: ["read"], resources: ["r"], expiresAt: Date.now() + 86_400_000 });
  const seen = new Set();
  const refused = async (args, agent) => {
    const job = start([...args, "--history", h.history, "--cosign-dir", h.cosignDir]);
    const prepared = await nextPrepared(h.cosignDir, seen, job);
    const from = events(h.history).length - 1;
    await other.createAgent({ id: agent });
    await other.flush();
    const to = events(h.history).length - 1;
    assert.equal(cosign(prepared, h.o2File).code, 0);
    const done = await job.done;
    assert.equal(done.code, 1, done.stdout + done.stderr);
    assert.equal(done.value.error.code, "HISTORY_CONFLICT");
    assert.ok(done.value.error.message.startsWith(`The history moved from position ${from} to ${to} after this operation was prepared for signing.`), done.value.error.message);
    assert.match(done.value.error.message, /Nothing was written, and the signatures already given can't be used for another position\./);
    assert.equal(done.value.error.nextStep, "Pause the agent and all writers to this history, check the current state, then prepare again and collect fresh signatures.");
    assert.equal(done.value.error.context.prepared.position, from);
    assert.equal(done.value.error.context.head.position, to);
    return done.value.error.message;
  };
  try {
    assert.match(await refused(["revoke", "g1"], "cal"), /This submission did not record the stop\./);
    assert.equal(events(h.history).some((e) => e.type === "AUTHORITY_REVOKED"), false, "the permission is still in force");
    assert.doesNotMatch(await refused(["agent", "create", "dan"], "eve"), /stop/);
  } finally { other.close(); }
});

for (const lone of [false, true]) test(`while an agent writes, ${lone ? "one owner's revocation under a byType value of 1 is recorded" : "a co-signed fence and a co-signed revocation with a longer deadline both lose their place; with the agent's process stopped the next try is recorded"}`, async (t) => {
  const pair = core.generateKeyPair("ed25519", "key:bea"), DAY = 86_400_000;
  const h = await twoOfTwo(t, { ownerPolicy: { threshold: 2, ...(lone ? { byType: { AUTHORITY_REVOKED: 1 } } : {}) }, beforePolicy: async (owner) => {
    await owner.createAgent({ id: "bea" });
    await owner.createRole({ id: "reader" });
    await owner.appoint({ agent: "bea", role: "reader", tenure: "shift:1", number: 1 });
    await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: pair.credential, expiresAt: Date.now() + DAY });
    await owner.grant({ id: "g1", to: "bea", actions: ["read"], resources: ["r"], expiresAt: Date.now() + DAY });
  } });
  const runtime = core.openLocalSimulation({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", now: () => Date.now(), session: "session:bea", signHash: core.signHashWith(pair), witness: false });
  let working = true, calls = 0, last;
  const agent = (async () => {
    while (working) {
      const id = "op:" + (calls += 1);
      // A write that meets the command's own is refused; the agent goes on with its next call.
      last = await runtime.run({ id, intentId: id, action: "read", resource: "r", role: "reader", tenure: "shift:1", termsCommitment: core.commitTerms({ id }) }).catch((error) => error);
      await sleep(300);
    }
  })();
  // Stopped before the folder is removed, whatever the row finds.
  try {
    const length = () => events(h.history).length;
    const revoked = () => events(h.history).some((e) => e.type === "AUTHORITY_REVOKED");
    const first = length();
    await waitFor("the agent's first events", () => { if (last !== undefined && last.status !== "SIMULATION_RESULT") throw last instanceof Error ? last : new Error("the agent's call: " + JSON.stringify(last, (_, v) => typeof v === "bigint" ? String(v) : v)); return length() > first + 1; });
    if (lone) {
      // The writer lock can be busy at each of the command's own tries; its next step then says to run it again.
      let done, tries = 0;
      do {
        done = await start(["revoke", "g1", "--history", h.history]).done;
        if (done.code !== 0) assert.match(done.value.error.message, /holds the history's writer lock/, done.stdout);
      } while (done.code !== 0 && (tries += 1) < 10);
      assert.equal(done.code, 0, done.stdout + done.stderr);
      assert.equal(revoked(), true);
      return;
    }
    const seen = new Set();
    const attempt = async (args, moves) => {
      const job = start([...args, "--history", h.history, "--cosign-dir", h.cosignDir]);
      const prepared = await nextPrepared(h.cosignDir, seen, job), at = length();
      if (moves) await waitFor("another event of the agent", () => length() > at + 1, job);
      assert.equal(cosign(prepared, h.o2File).code, 0);
      return job.done;
    };
    for (const args of [["epoch", "advance", "bea", "--from", "1", "--to", "2"], ["revoke", "g1", "--cosign-timeout", "5m"]]) {
      const lost = await attempt(args, true);
      assert.equal(lost.value.error.code, "HISTORY_CONFLICT", lost.stdout);
      assert.match(lost.value.error.message, /This submission did not record the stop\./);
    }
    assert.equal(revoked(), false);
    working = false; await agent;
    const won = await attempt(["revoke", "g1"], false);
    assert.equal(won.code, 0, won.stdout + won.stderr);
    assert.equal(revoked(), true);
    last = await runtime.run({ id: "op:after", intentId: "op:after", action: "read", resource: "r", role: "reader", tenure: "shift:1", termsCommitment: core.commitTerms({ id: "after" }) }).catch((error) => error);
    assert.notEqual(last.status, "SIMULATION_RESULT", "the agent started again has no permission");
  } finally { working = false; await agent; await runtime.close(); }
});

test("1.1(b) cosign: a tampered event, domain, previous head or type is refused (COSIGN_PREPARED_INVALID CHALLENGE_MISMATCH) and nothing is signed; --yes is required off a terminal; a key the event does not list is refused", async (t) => {
  const h = await twoOfTwo(t);
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "60s"]);
  const prepared = await nthPrepared(h.cosignDir, 1, job);
  const doc = JSON.parse(readFileSync(prepared, "utf8"));
  const tampered = (name, change) => {
    const copy = structuredClone(doc); change(copy);
    const file = join(h.dir, `${name}.prepared.json`); writeFileSync(file, JSON.stringify(copy));
    const r = cosign(file, h.o2File);
    assert.equal(r.code, 1, `${name}: ${r.stdout}`);
    assert.equal(r.value.error.code, "COSIGN_PREPARED_INVALID", name);
    assert.equal(r.value.error.context.reason, "CHALLENGE_MISMATCH", name);
    assert.equal(readdirSync(h.dir).some((n) => n.startsWith(name) && n.endsWith(".entry.json")), false);
  };
  tampered("data", (d) => { d.event.data = { ...d.event.data, agentId: "mallory" }; });
  tampered("type", (d) => { d.event.type = "ROLE_CREATED"; });
  tampered("time", (d) => { d.event.timestamp += 1; });
  tampered("domain", (d) => { d.domain = { ...d.domain, deploymentId: "other" }; });
  tampered("head", (d) => { d.previousHead.hash = `0x${"11".repeat(32)}`; });
  tampered("position", (d) => { d.previousHead.position += 1; });
  tampered("header", (d) => { d.challengeHash = `0x${"22".repeat(32)}`; });

  const noYes = run(["cosign", prepared, "--key", h.o2File]);
  assert.equal(noYes.code, 1);
  assert.equal(noYes.value.error.code, "COSIGN_CONFIRMATION_REQUIRED");
  const o3 = join(h.dir, "third.owner-key.json");
  core.createOwnerKeyFile(o3, "owner:3");
  const stranger = cosign(prepared, o3);
  assert.equal(stranger.code, 1);
  assert.equal(stranger.value.error.code, "COSIGN_NOT_ELIGIBLE");
  assert.deepEqual(readdirSync(h.cosignDir).filter((n) => n.endsWith(".entry.json")), [], "nothing signed so far");
  // What a co-signer is shown: the full canonical event, history, domain and head, and what is and is not verified.
  const shown = run(["cosign", prepared, "--key", h.o2File, "--yes"], false);
  assert.equal(shown.code, 0, shown.stderr);
  for (const line of [/canonical  \{/, /history    0x[0-9a-f]{64}/, /domain     \{/, /after head position \d+  0x[0-9a-f]{64}/, /VERIFIED   the challenge bytes/, /NOT VERIFIED/]) assert.match(shown.stdout, line);
  assert.equal(shown.stdout.includes(JSON.parse(readFileSync(h.o2File, "utf8")).privateKey), false);
  assert.equal((await job.done).code, 0);
  const again = cosign(prepared, h.o2File);
  assert.equal(again.value.error.code, "COSIGN_FILE_EXISTS", "no-clobber");
});

test("1.1(b) multi-step: succeed co-signs step by step; a timeout after step 1 reports exactly what was committed (no rollback implied); re-running completes it; a cancelled wait leaves the same partial state", async (t) => {
  const h = await twoOfTwo(t, { ownerPolicy: { threshold: 1 } });
  const setup = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", now: () => Date.now() });
  for (const id of ["bea", "cal"]) await setup.createAgent({ id });
  await setup.createRole({ id: "reviewer" });
  await setup.declareSuccession({ id: "rule:1", from: "bea", to: "cal", role: "reviewer" });
  await setup.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await setup.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  await setup.flush();
  setup.close();
  const SUCC = ["succeed", "h:1", "--rule", "rule:1", "--from", "bea", "--from-tenure", "shift:1", "--to", "cal", "--to-tenure", "shift:2", "--role", "reviewer", "--number", "2", "--history", h.history, "--cosign-dir", h.cosignDir];

  // Step 1 is co-signed; step 2 is not, and the whole command's deadline passes.
  const partial = start([...SUCC, "--cosign-timeout", "8s"]);
  const made = new Set();
  const first = await nextPrepared(h.cosignDir, made, partial);
  assert.match(first, /retire/);
  assert.equal(cosign(first, h.o2File).code, 0);
  assert.match(await nextPrepared(h.cosignDir, made, partial), /transfer/);
  const timedOut = await partial.done;
  assert.equal(timedOut.code, 1, timedOut.stdout);
  assert.equal(timedOut.value.error.code, "COSIGN_TIMEOUT");
  assert.deepEqual(timedOut.value.error.context.committedSteps, ["handover:h:1:retire"]);
  assert.equal(timedOut.value.error.context.notWritten, "handover:h:1:transfer");
  assert.match(timedOut.value.error.message, /1 of 2 steps committed/);
  assert.match(timedOut.value.error.message, /run succeed again|abandonSuccession/);
  assert.deepEqual(run(["status", "--history", h.history]).value.successionsInProgress.map((s) => [s.handoverId, s.step]), [["h:1", 1]]);

  // A cancelled wait (the command is stopped while it waits for step 2) leaves the same partial state.
  const cancelled = start([...SUCC, "--cosign-timeout", "60s"]);
  // The re-run prepares the transfer again (step 1 is already in the history): a third prepared file, then it is stopped.
  assert.match(await nextPrepared(h.cosignDir, made, cancelled), /transfer/);
  cancelled.child.kill("SIGTERM");
  assert.equal((await cancelled.done).signal, "SIGTERM");
  assert.equal(events(h.history).filter((e) => e.id.startsWith("handover:h:1:")).length, 1);

  // Re-run: the transfer and the seal are co-signed and the succession completes.
  const resumed = start([...SUCC, "--cosign-timeout", "60s"]);
  const seen = new Set(preparedFiles(h.cosignDir));
  for (let i = 0; i < 2; i += 1) assert.equal(cosign(await nextPrepared(h.cosignDir, seen, resumed), h.o2File).code, 0);
  const done = await resumed.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  assert.deepEqual(events(h.history).filter((e) => e.id.startsWith("handover:h:1:")).map((e) => e.id), ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
  assert.equal(run(["status", "--history", h.history]).value.successionsInProgress, undefined);
  assert.equal(run(["verify", "--history", h.history, "--no-remote", "--reason", "test: offline verify of a co-signed history"]).code, 0);
});

test("succeed: a seal that is not co-signed before the deadline leaves the handover recorded (exit 0, NO_SIGNER), not a security finding; the same succeed adds the seal", async (t) => {
  const h = await twoOfTwo(t, { ownerPolicy: { threshold: 1 } });
  const setup = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", now: () => Date.now() });
  for (const id of ["bea", "cal"]) await setup.createAgent({ id });
  await setup.createRole({ id: "reviewer" });
  await setup.declareSuccession({ id: "rule:1", from: "bea", to: "cal", role: "reviewer" });
  await setup.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await setup.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
  await setup.flush();
  setup.close();
  const SUCC = ["succeed", "h:1", "--rule", "rule:1", "--from", "bea", "--from-tenure", "shift:1", "--to", "cal", "--to-tenure", "shift:2", "--role", "reviewer", "--number", "2", "--history", h.history, "--cosign-dir", h.cosignDir];
  const seen = new Set();
  const late = start([...SUCC, "--cosign-timeout", "15s"]);
  for (const step of [/retire/, /transfer/]) { const file = await nextPrepared(h.cosignDir, seen, late); assert.match(file, step); assert.equal(cosign(file, h.o2File).code, 0); }
  await nextPrepared(h.cosignDir, seen, late); // the seal's request: nobody signs it
  const r = await late.done;
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.deepEqual([r.value.status, r.value.checkpoint.code, r.value.checkpoint.reason], ["HANDOVER_RECORDED", "CHECKPOINT_SUPPRESSED", "NO_SIGNER"]);
  assert.equal(run(["verify", "--history", h.history, "--no-remote", "--reason", "test: offline verify of a co-signed history"]).code, 0);
  const again = start([...SUCC, "--cosign-timeout", "60s"]);
  assert.equal(cosign(await nextPrepared(h.cosignDir, seen, again), h.o2File).code, 0);
  const sealed = await again.done;
  assert.equal(sealed.code, 0, sealed.stdout + sealed.stderr);
  assert.equal(sealed.value.checkpoint, undefined);
  assert.deepEqual(events(h.history).filter((e) => e.id.startsWith("handover:h:1:")).map((e) => e.id), ["handover:h:1:retire", "handover:h:1:transfer", "handover:h:1:checkpoint"]);
});

test("1.1(b) with a bound remote witness: witness add and a witness-first owner rotate-key under 2 of 2 collect owner:2 through the directory; the witness holds the rotation", async (t) => {
  const w1 = await startFakeWitness({ name: "cosign-w1", seed: 81 }), w2 = await startFakeWitness({ name: "cosign-w2", seed: 82 });
  t.after(() => { w1.close(); w2.close(); });
  const h = await twoOfTwo(t, { witness: { witnesses: [{ url: w1.url, verifierKey: w1.verifierKey }], mode: "sync" } });
  const seen = new Set();
  const add = start(["witness", "add", w2.url, "--verifier-key", w2.verifierKey, "--mode", "sync", "--history", h.history, "--cosign-dir", h.cosignDir]);
  const bindFile = await nextPrepared(h.cosignDir, seen, add);
  assert.equal(JSON.parse(readFileSync(bindFile, "utf8")).event.type, "WITNESSES_BOUND");
  assert.equal(cosign(bindFile, h.o2File).code, 0);
  const added = await add.done;
  assert.equal(added.code, 0, added.stdout + added.stderr);
  assert.equal(events(h.history).at(-1).type, "WITNESSES_BOUND");

  const policy = join(h.dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1 }));
  const rotate = start(["owner", "rotate-key", "--owner-policy", policy, "--history", h.history, "--cosign-dir", h.cosignDir]);
  const rotation = await nextPrepared(h.cosignDir, seen, rotate);
  assert.equal(JSON.parse(readFileSync(rotation, "utf8")).event.type, "OWNER_KEYS_ROTATED");
  assert.equal(cosign(rotation, h.o2File).code, 0);
  const rotated = await rotate.done;
  assert.equal(rotated.code, 0, rotated.stdout + rotated.stderr);
  // ROTATED-RESUME-01: the rotation (the new set is one key under 1 of 1) is followed by its checkpoint under the new key.
  assert.deepEqual(events(h.history).slice(-2).map((e) => e.type), ["OWNER_KEYS_ROTATED", "STATE_CHECKPOINT"]);
  const historyId = core.openHistoryStore(h.history, { inspect: true }).state().eventHistoryHashes[0];
  for (const w of [w1, w2]) assert.equal(w.latest(historyId).position, events(h.history).length - 1, `${w.url} holds the rotation`);
  // Asynchronous: the fake witnesses run in this process and must answer verify's checks.
  const verified = await start(["verify", "--history", h.history]).done;
  assert.equal(verified.code, 0, JSON.stringify({ failures: verified.value?.failures, notes: verified.value?.notes, error: verified.value?.error }));
});

test("1.1(b) cosign: a prepared file and an entry at long paths (over 128 characters) are file paths, not identifiers (run-123 finding)", async (t) => {
  const h = await twoOfTwo(t);
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir]);
  const prepared = await nthPrepared(h.cosignDir, 1, job);
  const deep = join(h.dir, "a-directory-with-a-long-name-".repeat(3), "and-another-one-to-pass-the-identifier-limit-".repeat(2));
  mkdirSync(deep, { recursive: true });
  const copy = join(deep, "copy.prepared.json");
  writeFileSync(copy, readFileSync(prepared));
  assert.ok(copy.length > 200);
  const entry = join(deep, "entry.json");
  const signed = cosign(copy, h.o2File, ["--out", entry]);
  assert.equal(signed.code, 0, signed.stdout + signed.stderr);
  // The waiting command reads entries from its own directory only: hand it the entry made at the long path.
  writeFileSync(join(h.cosignDir, `${stemOf(prepared.slice(h.cosignDir.length + 1))}.long.entry.json`), readFileSync(entry), { mode: 0o600 });
  const done = await job.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
});

// ---------------------------------------------------------------- one snapshot (Astra 193800Z)

/** Two real prepared files from two histories (each consistent on its own), and owner:2's key file of the first. */
async function twoPrepared(t) {
  const a = await twoOfTwo(t), b = await twoOfTwo(t);
  const ja = start(["agent", "create", "bea", "--history", a.history, "--cosign-dir", a.cosignDir, "--cosign-timeout", "60s"]);
  const jb = start(["agent", "create", "cal", "--history", b.history, "--cosign-dir", b.cosignDir, "--cosign-timeout", "60s"]);
  const pa = await nthPrepared(a.cosignDir, 1, ja), pb = await nthPrepared(b.cosignDir, 1, jb);
  t.after(() => { ja.child.kill("SIGTERM"); jb.child.kill("SIGTERM"); });
  return { a, b, pa, pb, bytesA: readFileSync(pa), bytesB: readFileSync(pb) };
}
const { cosignFlow } = await import("../src/cosign.ts");
const entries = (dir) => readdirSync(dir).filter((n) => n.endsWith(".entry.json"));

test("cosign one snapshot: a prepared file replaced between display and confirmation is refused (COSIGN_PREPARED_CHANGED) and nothing is signed", async (t) => {
  const x = await twoPrepared(t);
  let shown;
  await assert.rejects(cosignFlow(x.pa, x.a.o2File, undefined, async (checked) => { shown = checked; writeFileSync(x.pa, x.bytesB); }),
    (e) => e.code === "COSIGN_PREPARED_CHANGED");
  assert.equal(shown.event.data.agentId ?? shown.event.data.id, "bea", "what was shown is the original");
  assert.deepEqual(entries(x.a.cosignDir), [], "nothing signed");
  rmSync(x.pa);
  await assert.rejects(cosignFlow(join(x.a.dir, "gone.prepared.json"), x.a.o2File, undefined, async () => {}), (e) => e.code === "COSIGN_PREPARED_INVALID");
});

test("cosign one snapshot: what is signed and reported is exactly the snapshot shown, even if the file is swapped and swapped back meanwhile", async (t) => {
  const x = await twoPrepared(t);
  let shown;
  const done = await cosignFlow(x.pa, x.a.o2File, undefined, async (checked) => { shown = checked; writeFileSync(x.pa, x.bytesB); writeFileSync(x.pa, x.bytesA); });
  assert.equal(done.eventId, shown.event.id);
  assert.equal(done.checked, shown, "the reported snapshot is the shown one");
  const entry = JSON.parse(readFileSync(done.written, "utf8"));
  assert.deepEqual([entry.eventId, entry.challengeHash], [shown.event.id, shown.challengeHash]);
  assert.ok(done.written.startsWith(x.a.cosignDir), "the entry goes beside the shown file, named for the shown event");
});

test("cosign one snapshot: the command's report (JSON) is derived from the one snapshot it signed", async (t) => {
  const x = await twoPrepared(t);
  const doc = JSON.parse(x.bytesA.toString("utf8"));
  const r = cosign(x.pa, x.a.o2File);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  const entry = JSON.parse(readFileSync(r.value.entry, "utf8"));
  assert.deepEqual(
    [r.value.signed, r.value.type, r.value.challengeHash, r.value.historyId, r.value.previousHead, r.value.required],
    [doc.event.id, doc.event.type, doc.challengeHash, doc.historyId, doc.previousHead, doc.required]);
  assert.deepEqual([entry.eventId, entry.challengeHash], [doc.event.id, doc.challengeHash]);
});

test("cosign verifies the exact independent base and quorum before returning a signature", async t => {
  const h = await twoOfTwo(t);
  const trusted = join(h.dir, "independent-history.jsonl");
  const bytes = readFileSync(h.history);
  writeFileSync(trusted, bytes, { mode: 0o600 });
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "10s"]);
  const path = await nthPrepared(h.cosignDir, 1, job);
  const given = JSON.parse(readFileSync(path, "utf8"));
  const entry = join(h.dir, "review.entry.json");
  const checked = file => run(["cosign", path, "--key", h.o2File, "--trusted-history", file, "--out", entry, "--yes"]);
  // An independently kept earlier revision of this very history is a valid file but identifies a different base.
  const older = join(h.dir, "earlier.jsonl");
  writeFileSync(older, bytes.toString("utf8").trimEnd().split("\n").slice(0, -1).join("\n") + "\n");
  const stale = checked(older);
  assert.equal(stale.value.error.code, "COSIGN_BASE_MISMATCH", stale.stdout);
  assert.equal(existsSync(entry), false);
  // MR-466: a link to the trusted history, on the file itself or on a folder above it, is refused, and the refusal says so
  // (context.reason LINK); nothing is signed. Each account tests the link it can make.
  const link = join(h.dir, "history-link");
  const linkRefused = (given, label) => {
    const linked = checked(given);
    assert.equal(linked.code, 1, label + ": " + linked.stdout + linked.stderr);
    assert.equal(linked.value?.error?.code, "COSIGN_BASE_UNAVAILABLE", label + ": " + linked.stdout);
    assert.equal(linked.value.error.context?.reason, "LINK", label + ": the refusal is for the link: " + linked.stdout);
    assert.equal(existsSync(entry), false, label + ": nothing signed");
  };
  if (windowsFileRules()) {
    windowsPremise();
    let fileLinked = true;
    try { symlinkSync(trusted, link, "file"); } catch (error) {
      // A standard account (itrunner) may not make a file symlink; it can make a junction to a folder, so that is its link.
      assert.equal(error.code, "EPERM", "only an account without the symlink privilege cannot make the file link: " + error.message);
      fileLinked = false;
    }
    if (fileLinked) { assert.equal(lstatSync(link).isSymbolicLink(), true); linkRefused(link, "a file symlink to the trusted history"); }
    const folderLink = join(h.dir, "trusted-folder-link");
    symlinkSync(h.dir, folderLink, "junction");
    assert.equal(lstatSync(folderLink).isSymbolicLink(), true, "the premise: the junction is a link");
    linkRefused(join(folderLink, "independent-history.jsonl"), "the trusted history through a junction to its folder");
  } else {
    symlinkSync(trusted, link);
    linkRefused(link, "a file link to the trusted history");
    const folderLink = join(h.dir, "trusted-folder-link");
    symlinkSync(h.dir, folderLink, "dir");
    linkRefused(join(folderLink, "independent-history.jsonl"), "the trusted history through a link to its folder");
  }
  assert.equal(existsSync(entry), false);

  const reply = run(["cosign", path, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
  assert.equal(reply.code, 0, reply.stdout + reply.stderr);
  assert.equal(reply.value.verifiedBase.historyId, given.historyId);
  assert.deepEqual(reply.value.verifiedBase.head, given.previousHead);
  assert.deepEqual(reply.value.verifiedBase.domain, given.domain);
  assert.equal(reply.value.verifiedBase.source, trusted);
  assert.equal(reply.value.quorumVerified, true);
  assert.equal((await job.done).code, 0);
  assert.deepEqual(readFileSync(trusted), bytes);
});

test("cosign verifies independent signed heads, checkpoints and pinned witness receipts against supplied replay bytes", async t => {
  const thirdDir = tracked(mkdtempSync(join(tmpdir(), "cosign-third-")));
  t.after(() => rmSync(thirdDir, { recursive: true, force: true }));
  const third = core.createOwnerKeyFile(join(thirdDir, "owner.json"), "owner:3");
  const h = await twoOfTwo(t, { extraCoOwners: [{ keyId: third.keyId, scheme: third.scheme, credential: third.credential }] });
  const writer = core.openLocalOwner({ historyFile: h.history, owner: "operations", controller: "operator",
    domain: h.domain, now: Date.now, witness: false, authorize: async prepared => [await core.authorizeControlEvent(h.o2, prepared)] });
  try { await writer.checkpoint({ checkpointId: "offline-base" }); } finally { writer.close(); }
  const replay = join(h.dir, "supplied-history.jsonl");
  writeFileSync(replay, readFileSync(h.history));
  const store = core.openHistoryStore(replay, { inspect: true, witness: false, allowUnpinned: true });
  const state = store.state(), historyId = state.eventHistoryHashes[0], head = state.head;
  const checkpointEvent = state.events.at(-1);
  store.close();
  assert.equal(checkpointEvent.type, "STATE_CHECKPOINT");
  const statement = await core.signHeadStatement(h.o1, { version: core.HEAD_STATEMENT_VERSION, historyId, domain: h.domain,
    head, previous: { position: head.position - 1, hash: state.eventHistoryHashes[head.position - 1] } });
  const witness = core.noteSignerFromSeed("base-witness", new Uint8Array(32).fill(37));
  const verifier = core.verifierKey(witness.name, witness.publicKey);
  const other = core.noteSignerFromSeed("independent-other", new Uint8Array(32).fill(73));
  const wrong = core.verifierKey(other.name, other.publicKey);
  const entry = { version: core.WITNESS_ENTRY_VERSION, kind: "HEAD", historyId, receivedAt: Date.now(), signedStatement: statement };
  const tree = new core.MerkleTree();
  tree.append(core.entryLeafHash(entry));
  const origin = "irontrellis-witness/base-witness";
  const receipt = core.buildReceipt({ origin, verifierKey: verifier, entry, index: 0,
    checkpoint: core.signNote(core.formatCheckpoint(origin, 1, tree.root(1)), witness), inclusionProof: [] });
  const pin = JSON.parse(readFileSync(h.history + ".head", "utf8"));
  // r19 (batch 14b): the waiting job outlives the seven cosign cases below; 15 s was under their time on a loaded Windows VM.
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "60s"]);
  const path = await nthPrepared(h.cosignDir, 1, job);
  const ownPin = await core.attestHead(h.o2, h.domain, head, state.hashAlgorithm, {
    stateRoot: pin.attestation.stateRoot, projectionHead: pin.attestation.projectionHead,
  });
  const ownStatement = await core.signHeadStatement(h.o2, statement.statement);
  const thirdStatement = await core.signHeadStatement(third, statement.statement);
  const requester = { keyId: h.o1.keyId, requester: true }, own = { keyId: h.o2.keyId, requester: false };
  const witnessId = verifier.split("+").slice(0, 2).join("+");
  const witnessSigner = { keyId: witnessId, requester: false };
  const legacy = join(h.dir, "legacy.prepared.json");
  const legacyRequest = JSON.parse(readFileSync(path));
  delete legacyRequest.requesterKeyId;
  writeFileSync(legacy, JSON.stringify(legacyRequest));
  const notIndependent = "COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT";
  const invalid = "COSIGN_BASE_EVIDENCE_INVALID";
  const cases = [
    { proof: pin, kind: "owner head attestation", error: notIndependent, signers: [requester] },
    { proof: pin.attestation, kind: "owner head attestation", error: notIndependent, signers: [requester] },
    { proof: statement, kind: "owner head statement", error: notIndependent, signers: [requester] },
    { proof: ownPin, kind: "owner head attestation", signers: [own] },
    { proof: ownStatement, kind: "owner head statement", signers: [own] },
    { proof: checkpointEvent, kind: "signed checkpoint", signers: [requester, own] },
    { proof: receipt, kind: "witness receipt", key: verifier, signers: [requester, witnessSigner] },
    { proof: receipt, key: wrong, error: invalid },
    { proof: receipt, error: invalid },
    { proof: pin, request: legacy, error: notIndependent },
    { proof: ownStatement, request: legacy, kind: "owner head statement", signers: [own] },
    { proof: thirdStatement, kind: "owner head statement", error: notIndependent },
    { proof: thirdStatement, confirmed: h.o1.keyId, kind: "owner head statement", signers: [{ keyId: third.keyId, requester: false }] },
    { proof: statement, confirmed: h.o2.keyId, error: invalid },
  ];
  for (const [i, c] of cases.entries()) {
    const evidence = join(h.dir, `independent-${i}.json`), out = join(h.dir, `response-${i}.json`);
    writeFileSync(evidence, JSON.stringify(c.proof));
    const r = run(["cosign", c.request ?? path, "--key", h.o2File, "--yes", "--out", out,
      "--trusted-evidence", evidence, "--replay-history", replay, ...(c.key ? ["--witness-verifier", c.key] : []),
      ...(c.confirmed ? ["--requester-key-id", c.confirmed] : [])]);
    if (c.error) {
      assert.equal(r.value?.error?.code, c.error, r.stdout);
      assert.equal(existsSync(out), false);
      if (c.signers) {
        assert.deepEqual(r.value.error.context.signers, c.signers);
        assert.ok(r.value.error.message.includes(c.kind));
        assert.match(r.value.error.message, /owner:1 \(requester\)/);
        assert.match(r.value.error.message, /--trusted-history/);
      }
    } else {
      assert.equal(r.code, 0, r.stdout);
      assert.deepEqual(r.value.verifiedBase, { kind: c.kind, signers: c.signers, source: evidence, replaySource: replay, historyId, domain: h.domain, head });
      for (const signer of c.signers) assert.ok(r.stderr.includes(signer.keyId + (signer.requester ? " (requester)" : "")), r.stderr);
    }
  }
  const { cosignFlow } = await import("../dist/cosign.js");
  const out = join(h.dir, "unpublished.json");
  await assert.rejects(cosignFlow(path, h.o2File, out, async shown => {
    assert.deepEqual(shown.verifiedBase.head, head);
    const bytes = readFileSync(replay);
    rmSync(replay);
    writeFileSync(replay, bytes);
  }, { history: replay }), e => e.code === "COSIGN_BASE_CHANGED");
  assert.equal(existsSync(out), false);
  assert.equal(cosign(path, h.o2File).code, 0);
  assert.equal((await job.done).code, 0);
});

test("a checkpoint signed only by the requester cannot establish either replay base", async t => {
  const h = await twoOfTwo(t, { ownerPolicy: { threshold: 1 } });
  const prior = join(h.dir, "before-checkpoint.jsonl");
  writeFileSync(prior, readFileSync(h.history));
  const writer = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator",
    now: Date.now, signer: h.o1, witness: false });
  try { await writer.checkpoint({ checkpointId: "one-signer" }); } finally { writer.close(); }
  const evidence = join(h.dir, "checkpoint.json");
  const event = events(h.history).at(-1);
  assert.equal(event.type, "STATE_CHECKPOINT");
  assert.equal(event.data.additionalControlAuthorizations, undefined);
  writeFileSync(evidence, JSON.stringify(event));
  const { withIndependentHistory } = await import("../dist/cosign-base.js");
  for (const history of [prior, h.history]) {
    assert.throws(() => withIndependentHistory({ history, evidence }, () => assert.fail("requester-only checkpoint reached approval"),
      { signer: h.o2, requester: h.o1.keyId }), e => e.code === "COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT" && /owner:1 \(requester\)/.test(e.message));
  }
});

test("a different terminal hash at the same position and an unverified quorum both refuse before signing", async t => {
  const h = await twoOfTwo(t);
  const copy = join(h.dir, "independent.jsonl");
  for (const suffix of ["", ".head"]) writeFileSync(copy + suffix, readFileSync(h.history + suffix));
  const open = historyFile => core.openLocalOwner({ historyFile, domain: h.domain, owner: "operations", controller: "operator",
    signer: h.o1, now: Date.now, witness: false, authorize: async p => [await core.authorizeControlEvent(h.o2, p)] });
  for (const [file, id] of [[copy, "branch-left"], [h.history, "branch-right"]]) {
    const owner = open(file);
    try { await owner.createAgent({ id }); } finally { owner.close(); }
  }
  const stateOf = file => {
    const store = core.openHistoryStore(file, { inspect: true, witness: false });
    try { const state = store.state(); return { id: state.eventHistoryHashes[0], head: state.head }; }
    finally { store.close(); }
  };
  const left = stateOf(copy), right = stateOf(h.history);
  assert.equal(left.id, right.id);
  assert.equal(left.head.position, right.head.position);
  assert.notEqual(left.head.hash, right.head.hash);
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "12s"]);
  const path = await nthPrepared(h.cosignDir, 1, job), out = join(h.dir, "held.json");
  const sign = (request, trusted) => run(["cosign", request, "--key", h.o2File, "--out", out, "--trusted-history", trusted, "--yes"]);
  assert.equal(sign(path, copy).value.error.code, "COSIGN_BASE_MISMATCH");
  assert.equal(existsSync(out), false);
  const request = JSON.parse(readFileSync(path, "utf8")), alternate = join(h.dir, "other-request.json");
  for (const changed of [{ ...request, required: 1 }, { ...request, signers: request.signers.slice(0, 1) }]) {
    writeFileSync(alternate, JSON.stringify(changed));
    assert.equal(sign(alternate, h.history).value.error.code, "COSIGN_QUORUM_MISMATCH");
    assert.equal(existsSync(out), false);
  }
  assert.equal(cosign(path, h.o2File).code, 0);
  assert.equal((await job.done).code, 0);
  assert.equal(sign(path, h.history).value.error.code, "COSIGN_BASE_MISMATCH");
  assert.equal(existsSync(out), false);
});

test("confirmation rechecks the complete signer history and independent evidence bytes", async t => {
  const { withIndependentHistory } = await import("../dist/cosign-base.js");
  const { syncBuiltinESMExports } = await import("node:module");
  const { default: fs } = await import("node:fs");
  const h = await twoOfTwo(t);
  const evidence = h.history + ".head";
  const verified = withIndependentHistory({ history: h.history, evidence }, (_state, base) => base);
  assert.equal(verified.result.kind, "owner head attestation");

  const sources = [h.history, evidence].map(path => ({ file: fs.statSync(path), bytes: 0 }));
  const originalRead = fs.readSync;
  const observe = t.mock.method(fs, "readSync", (fd, ...args) => {
    const count = originalRead(fd, ...args);
    const file = fs.fstatSync(fd);
    const source = sources.find(entry => entry.file.dev === file.dev && entry.file.ino === file.ino);
    if (source) source.bytes += count;
    return count;
  });
  try {
    syncBuiltinESMExports();
    verified.recheck();
  } finally {
    observe.mock.restore();
    syncBuiltinESMExports();
  }
  for (const source of sources) assert.equal(source.bytes, source.file.size);
});

test("the collector enforces its exclusive deadline even when a valid reply is ready", async t => {
  const { directoryAuthorizer, preparedStem, COSIGN_ENTRY_VERSION } = await import("../dist/cosign.js");
  const h = await twoOfTwo(t);
  const owner = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", signer: h.o1, now: Date.now, witness: false });
  const reader = core.openHistoryStore(h.history, { inspect: true, witness: false });
  let historyId;
  try { historyId = reader.state().eventHistoryHashes[0]; } finally { reader.close(); }
  let prepared;
  try { prepared = await owner.prepareControlEvent({ type: "AGENT_CREATED", data: { agentId: "local-agent", principalId: "operations", controllerId: "operator", initialControlEpoch: 1 } }); }
  finally { owner.close(); }
  const answer = await core.authorizeControlEvent(h.o2, prepared);
  const stem = preparedStem(prepared.event.id, prepared.challengeHash);
  const entry = { version: COSIGN_ENTRY_VERSION, eventId: prepared.event.id, challengeHash: prepared.challengeHash, ...answer };
  const start = Date.now();
  const deadline = start + 60_000;
  let wall = start;
  t.mock.method(Date, "now", () => wall);
  for (const [offset, accepted] of [[-1, true], [0, false], [1, false]]) {
    const dir = join(h.cosignDir, String(offset));
    mkdirSync(dir, { mode: 0o700 });
    wall = start;
    const collect = directoryAuthorizer({ dir, deadline, ownKeyId: h.o1.keyId, commandId: "agent create", historyId,
      log: () => { wall = deadline + offset; } });
    writeFileSync(join(dir, stem + ".owner2.entry.json"), JSON.stringify(entry));
    if (accepted) assert.deepEqual(await collect(prepared), [answer]);
    else await assert.rejects(collect(prepared), error => error.code === "COSIGN_TIMEOUT");
    assert.equal(existsSync(join(dir, stem + ".expired")), !accepted);
  }
  const rolledBack = join(h.cosignDir, "clock-rollback");
  mkdirSync(rolledBack, { mode: 0o700 });
  wall = start;
  let elapsed = 0;
  t.mock.method(performance, "now", () => elapsed);
  const bounded = directoryAuthorizer({ dir: rolledBack, deadline, ownKeyId: h.o1.keyId, commandId: "agent create", historyId,
    log: () => { wall = start - 60_000; elapsed = 60_000; } });
  writeFileSync(join(rolledBack, stem + ".owner2.entry.json"), JSON.stringify(entry));
  await assert.rejects(bounded(prepared), error => error.code === "COSIGN_TIMEOUT");
  assert.ok(existsSync(join(rolledBack, stem + ".expired")));
  const lateDir = join(h.cosignDir, "already-expired");
  mkdirSync(lateDir, { mode: 0o700 });
  wall = deadline;
  const late = directoryAuthorizer({ dir: lateDir, deadline, commandId: "agent create", historyId,
    log: () => assert.fail("an expired round reached publication") });
  await assert.rejects(late(prepared), error => error.code === "COSIGN_TIMEOUT");
  wall = start;
  const { cosignOf } = await import("../dist/history.js");
  elapsed = 0;
  const command = cosignOf({ cosignDir: lateDir, cosignTimeout: "60s" });
  // Time spent opening the history counts toward this command's deadline.
  elapsed = 60_000;
  wall = start - 60_000;
  const delayed = directoryAuthorizer({ ...command, commandId: "agent create", historyId,
    log: () => assert.fail("opening the history restarted the timeout") });
  await assert.rejects(delayed(prepared), error => error.code === "COSIGN_TIMEOUT");
  assert.deepEqual(readdirSync(lateDir), []);
});

test("operation directory collector binds each reply to the frozen rebind plan and exact round", async t => {
  const { createHash } = await import("node:crypto");
  const { directoryAuthorizer } = await import("../dist/cosign.js");
  const h = await twoOfTwo(t, { versionSet: "2.3" });
  const reader = core.openHistoryStore(h.history, { witness: false });
  t.after(() => reader.close());
  const before = reader.head();
  const historyId = reader.state().eventHistoryHashes[0];
  const path = "counterparty register --allow-key-rebind", notice = core.noticeForPath(path);
  const disposition = { path, intentId: "7".repeat(32), noticeId: notice.noticeId,
    noticeSha256: core.noticeSha256(notice.text), reason: "Reviewed the replacement with the counterparty",
    intentAt: Date.now(), operator: { osUser: "fixture", uid: null, host: null } };
  const cp = core.createOwnerKeyFile(join(h.dir, "counterparty.json"), "cp:1");
  const keys = [{ keyId: cp.keyId, scheme: cp.scheme, credential: cp.credential }];
  let priorReply;
  for (const mode of ["different-round", "prior-attempt", "identical-files", "conflicting-files", "matching"]) {
    const dir = join(h.cosignDir, mode); mkdirSync(dir, { mode: 0o700 });
    const deadline = Date.now() + 30_000;
    const collect = directoryAuthorizer({ dir, deadline, historyId, commandId: "counterparty register", ownKeyId: h.o1.keyId, pollMs: 5, log: () => {} });
    const rounds = [];
    const authorize = Object.assign(async prepared => {
      const collecting = collect(prepared);
      const file = readdirSync(dir).find(name => name.includes(prepared.operation.requestId) && name.endsWith(".prepared.json"));
      if (!file) { await collecting.catch(() => {}); assert.fail("operation request was not published"); }
      const bytes = readFileSync(join(dir, file));
      const doc = JSON.parse(bytes);
      const signed = await core.authorizeControlEvent(h.o2, prepared);
      const reply = { version: "irontrellis-cosign-entry/2", operationId: doc.operation.operationId, requestId: doc.operation.requestId,
        ordinal: doc.operation.ordinal, requestSha256: createHash("sha256").update(bytes).digest("hex"),
        eventId: doc.event.id, challengeHash: doc.challengeHash, ...signed };
      let contribution = reply;
      if (mode === "different-round") {
        priorReply = { ...reply };
        contribution = { ...reply, ordinal: reply.ordinal + 1 };
      } else if (mode === "prior-attempt") {
        assert.notEqual(priorReply.operationId, reply.operationId);
        assert.notEqual(priorReply.requestId, reply.requestId);
        contribution = priorReply;
      }
      const replyPath = suffix => join(dir, file.replace(".prepared.json", suffix + ".entry.json"));
      writeFileSync(replyPath(".a"), JSON.stringify(contribution), { mode: 0o600 });
      if (mode === "identical-files" || mode === "conflicting-files") {
        const other = mode === "identical-files" ? reply : { ...reply, signature: signed.signature.replace(/.$/, c => c === "0" ? "1" : "0") };
        writeFileSync(replyPath(".b"), JSON.stringify(other), { mode: 0o600 });
      }
      rounds.push(doc);
      return await collecting;
    }, { operationDeadline: deadline });
    const owner = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", signer: h.o1, now: Date.now, witness: false, authorize });
    try {
      const run = () => owner.withDisposition(disposition, () => owner.registerCounterparty({ counterpartyId: "rebind-fixture", keys, allowKeyRebind: true }));
      if (mode !== "matching") {
        const reason = mode.endsWith("-files") ? "DUPLICATE_SIGNER" : "WRONG_ROUND";
        await assert.rejects(run(), e => (e.context?.reason ?? e.detail?.reason) === reason, mode);
        assert.deepEqual(reader.head(), before);
      } else {
        await run();
        assert.deepEqual(rounds.map(r => r.version), Array(2).fill("irontrellis-cosign-prepared/2"));
        assert.deepEqual(rounds.map(r => r.operation.ordinal), [1, 2]);
        assert.deepEqual(rounds.map(r => r.operation.totalRounds), [2, 2]);
        assert.deepEqual(rounds[0].operation.effects, rounds[1].operation.effects);
        assert.deepEqual(rounds[1].operation.baseHead, before);
        assert.notEqual(rounds[0].operation.requestId, rounds[1].operation.requestId);
        assert.deepEqual(rounds[1].operation.signedPrefix, reader.state().events.slice(-2, -1));
        assert.equal(reader.head().position, before.position + 2);
      }
    } finally { owner.close(); }
  }
});

test("the directory signer confirms the complete counterparty rebind once and replays the signed prefix", async t => {
  const { cosignFlow } = await import("../dist/cosign.js");
  const h = await twoOfTwo(t, { versionSet: "2.3" });
  const before = events(h.history);
  const cp = core.generateKeyPair("ed25519", "cp:1");
  for (const verb of ["register", "rotate"]) {
    const dir = join(h.dir, verb); mkdirSync(dir, { mode: 0o700 });
    const trusted = join(h.dir, verb + "-independent.jsonl");
    writeFileSync(trusted, readFileSync(h.history));
    const reader = core.openHistoryStore(h.history, { witness: false });
    const head = reader.head(); reader.close();
    const job = start(["counterparty", verb, "acme", "--key", `cp:1=${cp.credential}`, "--allow-key-rebind", "--reason", "Reviewed the counterparty key",
      "--cosign-dir", dir, "--cosign-timeout", "90s", "--history", h.history]);
    try {
      const first = await nthPrepared(dir, 1, job);
      const doc = JSON.parse(readFileSync(first));
      assert.equal(doc.version, "irontrellis-cosign-prepared/2");
      await assert.rejects(cosignFlow(first, h.o2File, undefined, () => assert.fail("unverified request confirmed")), e => e.code === "COSIGN_BASE_REQUIRED");
      await assert.rejects(cosignFlow(first, h.o2File, undefined, () => assert.fail("requester-only pin reached confirmation"),
        { history: trusted, evidence: h.history + ".head" }), error => error.code === "COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT");
      const renamed = join(dir, "mislabeled.json");
      writeFileSync(renamed, JSON.stringify({ ...doc, commandId: "other command" }), { mode: 0o600 });
      await assert.rejects(cosignFlow(renamed, h.o2File, undefined, () => assert.fail("mislabeled request confirmed"), { history: trusted }),
        e => e.code === "COSIGN_OPERATION_INVALID");
      chmodSync(renamed, 0o644);
      if (ownerOnlyModeEnforced()) {
        await assert.rejects(cosignFlow(renamed, h.o2File, undefined, () => assert.fail("nonprivate request confirmed"), { history: trusted }),
          e => e.code === "COSIGN_PREPARED_INVALID");
      } else {
        assertWindowsOutputFile(renamed);
        await assert.rejects(cosignFlow(renamed, h.o2File, undefined, () => assert.fail("mislabeled request confirmed"), { history: trusted }),
          e => e.code === "COSIGN_OPERATION_INVALID");
        assert.equal(readdirSync(dir).some(name => name.endsWith(".entry.json")), false);
      }
      let confirmations = 0;
      const signed = await cosignFlow(first, h.o2File, undefined, async request => {
        confirmations++;
        assert.deepEqual(request.verifiedBase.head, head);
        assert.equal(request.operation.effects.at(-1).data.reason, "Reviewed the counterparty key");
      }, { history: trusted });
      assert.equal(confirmations, 1);
      assert.equal(signed.checked.operation.ordinal, doc.operation.totalRounds);
      const done = await job.done;
      assert.equal(done.code, 0, done.stderr + done.stdout);
      const all = events(h.history);
      assert.deepEqual(all.slice(head.position + 1, -1), signed.checked.operation.signedPrefix);
      assert.equal(core.replay(all).status, "ACCEPTED");
      if (verb === "rotate") {
        const operationInvalid = "COSIGN_OPERATION_INVALID";
        const disposition = round => round.operation.effects.at(-1);
        const marker = "fixture-private-metadata";
        const cases = [
          ["changed reason", operationInvalid, round => { disposition(round).data.reason = "Different future reason"; }],
          ["invalid prefix", "COSIGN_PREFIX_INVALID", round => { delete round.operation.signedPrefix[0].data.additionalControlAuthorizations; }],
          ["reused request", operationInvalid, round => { round.operation.requestId = doc.operation.requestId; }],
          ["unknown operation field", operationInvalid, round => { round.operation.unrecognizedSetting = true; }],
          ["private metadata", operationInvalid, round => { round.privateMetadata = marker; }],
          ["event ID", operationInvalid, round => { disposition(round).id += "-other"; }],
          ["base position", "COSIGN_BASE_MISMATCH", round => { round.operation.baseHead.position++; }],
          ["base hash", "COSIGN_BASE_MISMATCH", round => { round.operation.baseHead.hash = doc.historyId; }],
          ["operation ID", operationInvalid, round => { round.operation.operationId = "18a82ddf-c12b-480a-8749-b4e3f3275d49"; }],
          ["intent ID", operationInvalid, round => { disposition(round).data.intentId = "a3".repeat(16); }],
          ["notice path", operationInvalid, round => { disposition(round).data.path = "counterparty register --allow-key-rebind"; }],
          ["notice digest", operationInvalid, round => { disposition(round).data.noticeSha256 = "a3".repeat(32); }],
          ["event time", operationInvalid, round => { disposition(round).timestamp++; }],
          ["effect order", operationInvalid, round => { round.operation.effects.reverse(); }],
          ["total rounds", operationInvalid, round => { round.operation.totalRounds++; }],
          ["deadline", operationInvalid, round => { round.operation.deadline++; }],
          ["counterparty destination", operationInvalid, round => { round.operation.effects[0].data.counterpartyId += "-other"; }],
        ];
        const [firstName, secondName] = preparedFiles(dir);
        const firstBytes = readFileSync(join(dir, firstName));
        const secondBytes = readFileSync(join(dir, secondName));
        for (const [field, code, change] of cases) {
          await t.test("round-fields: " + field, async () => {
            const copyDir = join(h.dir, field);
            mkdirSync(copyDir, { mode: 0o700 });
            const second = JSON.parse(secondBytes);
            assert.equal(second.operation.ordinal, 2);
            const originalId = second.operation.requestId;
            change(second);
            writeFileSync(join(copyDir, firstName), firstBytes, { mode: 0o600 });
            writeFileSync(join(copyDir, secondName.replace(originalId, second.operation.requestId)), JSON.stringify(second), { mode: 0o600 });
            let approvals = 0;
            await assert.rejects(cosignFlow(join(copyDir, firstName), h.o2File, undefined, async () => { approvals++; }, { history: trusted }),
              e => e.code === code);
            assert.equal(approvals, 1);
            const replies = readdirSync(copyDir).filter(name => name.endsWith(".entry.json"));
            assert.equal(replies.length, 1);
            const reply = readFileSync(join(copyDir, replies[0]), "utf8");
            assert.equal(JSON.parse(reply).requestId, doc.operation.requestId);
            assert.equal(reply.includes(marker), false);
          });
        }
      }
    } finally { if (!job.finished()) job.child.kill(); await job.done; }
  }
  assert.equal(events(h.history).length, before.length + 5);
});

for (const [eventType, ordinal] of [["OVERRIDE_DISPOSITION_RECORDED", 2], ["COUNTERPARTY_REGISTERED", 1]]) {
  test(`CLI rebind asks the second owner only for ${eventType}`, async t => {
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { [eventType]: 2 } } });
    const trusted = join(h.dir, "trusted-copy.jsonl");
    writeFileSync(trusted, readFileSync(h.history));
    const cp = core.generateKeyPair("ed25519", "cp:1");
    const job = start(["counterparty", "register", "acme", "--key", `cp:1=${cp.credential}`, "--allow-key-rebind",
      "--reason", "Reviewed the replacement", "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s", "--history", h.history]);
    try {
      const first = await nthPrepared(h.cosignDir, 1, job);
      const signed = cosign(first, h.o2File, ["--trusted-history", trusted]);
      assert.equal(signed.code, 0, signed.stdout + signed.stderr);
      assert.equal(signed.value.totalRounds, 2);
      assert.deepEqual(signed.value.signedRounds.map(r => r.ordinal), [ordinal]);
      assert.equal(signed.value.contextVerified, true);
      assert.equal((await job.done).code, 0);
      assert.equal(preparedFiles(h.cosignDir).length, 1);
      assert.equal(core.replay(events(h.history)).status, "ACCEPTED");
    } finally { if (!job.finished()) job.child.kill(); await job.done; }
  });
}

for (const [verb, thresholdType] of [
  ["register", "OVERRIDE_DISPOSITION_RECORDED"], ["rotate", "OVERRIDE_DISPOSITION_RECORDED"],
  ["register", "COUNTERPARTY_REGISTERED"], ["rotate", "COUNTERPARTY_REGISTERED"],
]) {
  test(`a ${verb} rebind distinguishes a missing directory from a missing signature for ${thresholdType}`, async t => {
    const cp = core.generateKeyPair("ed25519", "cp:1"), key = `cp:1=${cp.credential}`;
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { [thresholdType]: 2 } },
      beforePolicy: async owner => {
        if (verb === "rotate") await owner.registerCounterparty({ counterpartyId: "matrix-cp", keys: [{ keyId: "cp:1", scheme: "ed25519", credential: cp.credential }] });
      } });
    const original = readFileSync(h.history), pin = readFileSync(h.history + ".head"), ownerKey = readFileSync(core.ownerKeyPathFor(h.history));
    const args = ["counterparty", verb, "matrix-cp", "--key", key, "--allow-key-rebind", "--reason", "Reviewed the key", "--history", h.history];
    for (const mode of ["missing-directory", "timeout"]) {
      const done = run(mode === "timeout" ? [...args, "--cosign-dir", h.cosignDir, "--cosign-timeout", "1s"] : args);
      assert.equal(done.code, 1, done.stdout);
      if (mode === "timeout") {
        assert.equal(done.value.error.code, "COSIGN_TIMEOUT", done.stdout);
        assert.equal(preparedFiles(h.cosignDir).length, 1);
        assert.equal(readdirSync(h.cosignDir).filter(n => n.endsWith(".expired")).length, 1);
      } else {
        assert.equal(done.value.error.context.reason, "REBIND_COSIGNERS_REQUIRED", done.stdout);
        assert.match(done.value.error.message, /--cosign-dir/);
        assert.equal(preparedFiles(h.cosignDir).length, 0);
      }
      assert.deepEqual(readFileSync(h.history), original);
      assert.deepEqual(readFileSync(h.history + ".head"), pin);
      assert.deepEqual(readFileSync(core.ownerKeyPathFor(h.history)), ownerKey);
      const entries = readFileSync(h.history + ".dispositions.jsonl", "utf8").trim().split("\n").map(JSON.parse);
      const [intent, outcome] = entries.slice(-2);
      assert.equal(intent.kind, "intent");
      assert.equal(outcome.intentId, intent.intentId);
      assert.equal(outcome.result, "not-applied");
    }
  });
}

for (const [mode, outgoing, incoming, expectedVisits] of [
  ["retain", { threshold: 2 }, { threshold: 2 }, [1, 2]],
  ["raise", { threshold: 1 }, { threshold: 2 }, [2]],
  ["reset", { threshold: 2 }, undefined, [1]],
]) {
  test("next-key commitment directory signer checks both policies: " + mode, async t => {
    const { randomUUID } = await import("node:crypto");
    const { directoryAuthorizer, cosignFlow } = await import("../dist/cosign.js");
    const h = await twoOfTwo(t, { versionSet: "2.3", nextKey: false, ownerPolicy: outgoing });
    const trusted = join(h.dir, "independent.jsonl");
    writeFileSync(trusted, readFileSync(h.history));
    const store = core.openHistoryStore(trusted, { inspect: true, witness: false });
    const base = store.state();
    store.close();
    const epoch = base.ownerKeyEpochs.at(-1);
    const timestamp = Date.now(), reason = "Approve first offline commitment";
    const rotation = { id: "event:commitment", type: "OWNER_KEYS_ROTATED", timestamp, data: {
      ownerKeys: epoch.keys, nextKeyDigests: [core.ownerKeyDigest(core.generateKeyPair("ed25519", "next:1"))],
      ...(incoming === undefined ? {} : { ownerPolicy: incoming }), reason,
    } };
    const paths = ["owner commit-next-key --emergency", ...(mode === "reset" ? ["owner commit-next-key --reset-policy"] : [])];
    const effects = [rotation, ...paths.map((path, i) => {
      const notice = core.noticeForPath(path);
      return { id: "event:record-" + i, type: "OVERRIDE_DISPOSITION_RECORDED", timestamp, data: {
        path, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), reason, intentAt: timestamp,
        intentId: String(i + 1).repeat(32), coveredEventIds: [rotation.id], outcome: "done", recordedFrom: "SAME_APPEND",
        operator: { osUser: null, uid: null, host: null, verification: "UNVERIFIED" },
      } };
    })];
    const deadline = Date.now() + 15_000;
    const operation = { operationId: randomUUID(), deadline, baseHead: base.head, effects };
    const collect = directoryAuthorizer({ dir: h.cosignDir, deadline, historyId: base.eventHistoryHashes[0],
      commandId: "irontrellis owner commit-next-key", ownKeyId: h.o1.keyId, pollMs: 5, log: () => {} });
    let trial = base, signing, confirmations = 0;
    const prefix = [];
    for (const [i, event] of effects.entries()) {
      const rule = core.controlRuleAt(trial, event, trial.head.position + 1);
      const input = { domain: h.domain, eventId: event.id, eventType: event.type, timestamp,
        previousHead: { position: trial.head.position, hash: trial.head.hash }, effectHash: core.controlEffectHash(event, "sha256") };
      const prepared = { event, previousHead: trial.head, required: rule.required, signers: core.eligibleSigners(event, rule),
        challenge: core.controlAuthorizationChallenge(input), challengeHash: core.controlAuthorizationHash(input, "sha256"),
        operation: { ...operation, requestId: randomUUID(), ordinal: i + 1, signedPrefix: prefix.slice() } };
      const local = await core.authorizeControlEvent(h.o1, prepared);
      let others = [];
      if (rule.required > 1) {
        const collecting = collect(prepared);
        // The directory authorizer publishes synchronously before polling.
        if (!signing) {
          const first = preparedFiles(h.cosignDir)[0];
          if (!first) { await collecting; assert.fail("commitment request missing"); }
          const request = join(h.cosignDir, first);
          signing = mode === "retain" ? start(["cosign", request, "--key", h.o2File, "--yes", "--trusted-history", trusted]).done.then(result => {
            assert.equal(result.code, 0, result.stdout + result.stderr);
            assert.match(result.stderr, /current owner policy/);
            assert.match(result.stderr, /proposed owner policy/);
            assert.equal(result.value.contextVerified, true);
            return result.value;
          }) : cosignFlow(request, h.o2File, undefined, async checked => {
            confirmations++;
            assert.deepEqual(checked.directoryRounds, expectedVisits);
            assert.deepEqual(checked.commitmentPolicies, { outgoing, incoming: incoming ?? { threshold: 1 } });
            assert.deepEqual(checked.operation.effects, effects);
          }, { history: trusted });
          // Surface a signer refusal immediately if the collector is still waiting.
          others = await Promise.race([collecting, signing.then(() => collecting)]);
        } else others = await collecting;
      }
      const signed = { ...event, data: { ...event.data, controlAuthorization: local,
        ...(others.length ? { additionalControlAuthorizations: others } : {}) } };
      const applied = core.withProspectiveEvent(trial, signed);
      assert.equal(applied.ok, true, applied.reason);
      trial = applied.state;
      prefix.push(signed);
    }
    assert.deepEqual((await signing).signedRounds.map(round => round.ordinal), expectedVisits);
    if (mode !== "retain") assert.equal(confirmations, 1);
    assert.equal(core.replay([...base.events, ...prefix]).status, "ACCEPTED");
    if (mode === "reset") {
      assert.throws(() => core.nextKeyCommitmentSigningRounds(base, effects.slice(0, 2), h.o1.keyId), /override records disagree/);
      assert.throws(() => core.nextKeyCommitmentSigningRounds(base, [rotation, effects[2], effects[1]], h.o1.keyId), /override records disagree/);
    }
    assert.throws(() => core.nextKeyCommitmentSigningRounds(trial, effects, h.o1.keyId), /add one first commitment/);
    assert.deepEqual(events(h.history), base.events);
  });
}

for (const mode of ["retain", "raise", "reset", "timeout", "moved"]) {
  test("commit-next-key writer and signer through the CLI: " + mode, async t => {
    const h = await twoOfTwo(t, { versionSet: "2.3", nextKey: false, ownerPolicy: mode === "moved" ? { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } } : { threshold: mode === "raise" ? 1 : 2 } });
    const trusted = join(h.dir, "independent.jsonl");
    const before = readFileSync(h.history), pin = readFileSync(h.history + ".head");
    writeFileSync(trusted, before);
    const policy = join(h.dir, "incoming.json");
    writeFileSync(policy, JSON.stringify({ threshold: 2 }));
    const remoteKey = core.generateKeyPair("ed25519", "offline");
    const reason = "Approve next key under the selected policy";
    const reference = join(h.dir, "offline-ref.json");
    if (mode === "reset") {
      const made = run(["signer", "ref", "--out", reference, "--next", "--key-id", remoteKey.keyId,
        "--signer", "command", "--signer-command", JSON.stringify([process.execPath, "-e", "process.exit(1)"]), "--public-key", remoteKey.credential]);
      assert.equal(made.code, 0, made.stdout + made.stderr);
    }
    const args = ["owner", "commit-next-key", "--history", h.history, "--emergency", "--cosign-dir", h.cosignDir,
      "--reason", reason, "--cosign-timeout", mode === "timeout" ? "2s" : "15s",
      ...(mode === "reset" ? ["--reset-policy", "--next-key-ref", reference] : []),
      ...(mode === "raise" ? ["--owner-policy", policy, "--public-key", remoteKey.credential] : [])];
    if (mode === "timeout") {
      const missing = run(["owner", "commit-next-key", "--emergency", "--history", h.history, "--reason", reason]);
      assert.equal(missing.value.error.context.reason, "COMMITMENT_COSIGNERS_REQUIRED", missing.stdout);
      assert.match(missing.value.error.message, /--cosign-dir/);
      assert.deepEqual(readFileSync(h.history), before);
    }
    const job = start(args);
    const first = await nthPrepared(h.cosignDir, 1, job);
    const request = JSON.parse(readFileSync(first));
    assert.equal(request.commandId, "irontrellis owner commit-next-key");
    assert.equal(request.version, "irontrellis-cosign-prepared/2");
    assert.deepEqual(readFileSync(h.history), before);
    assert.deepEqual(readFileSync(h.history + ".head"), pin);
    const pending = core.pendingNextOwnerKeyPathFor(h.history), final = core.nextOwnerKeyPathFor(h.history);
    assert.equal(existsSync(pending), false);
    assert.equal(existsSync(final), false);
    let moved;
    if (mode === "moved") {
      const other = run(["agent", "create", "independent", "--history", h.history]);
      assert.equal(other.code, 0, other.stdout + other.stderr);
      moved = readFileSync(h.history);
    }
    if (mode !== "timeout") {
      const signed = await start(["cosign", first, "--key", h.o2File, "--trusted-history", trusted, "--yes"]).done;
      assert.equal(signed.code, 0, signed.stdout + signed.stderr);
      assert.deepEqual(signed.value.signedRounds.map(r => r.ordinal), mode === "retain" ? [1, 2] : (mode === "raise" || mode === "moved") ? [2] : [1]);
    }
    const done = await job.done;
    const log = core.readDispositionLog(h.history + ".dispositions.jsonl");
    assert.equal(core.openIntents(log).length, 0);
    assert.equal(existsSync(pending), false);
    if (mode === "moved") {
      assert.equal(done.value.error.code, "HISTORY_CONFLICT", done.stdout + done.stderr);
      assert.deepEqual(readFileSync(h.history), moved);
      assert.equal(existsSync(final), false);
      assert.ok(log.lines.some(line => line.result === "not-applied"));
      return;
    }
    if (mode === "timeout") {
      assert.equal(done.value.error.code, "COSIGN_TIMEOUT", done.stdout + done.stderr);
      assert.deepEqual(readFileSync(h.history), before);
      assert.deepEqual(readFileSync(h.history + ".head"), pin);
      assert.equal(existsSync(final), false);
      assert.ok(log.lines.some(line => line.result === "not-applied"));
      return;
    }
    assert.equal(done.code, 0, done.stdout + done.stderr);
    const prefix = events(trusted), all = events(h.history), recorded = all.slice(prefix.length);
    assert.equal(recorded[0].id, done.value.eventId);
    assert.deepEqual(recorded.slice(1).map(e => e.id), done.value.dispositionEventIds);
    assert.deepEqual(recorded.map(e => e.id), request.operation.effects.map(e => e.id));
    assert.deepEqual(recorded.slice(1).map(e => e.data.path), ["owner commit-next-key --emergency", ...(mode === "reset" ? ["owner commit-next-key --reset-policy"] : [])]);
    for (const e of recorded.slice(1)) assert.deepEqual(e.data.coveredEventIds, [done.value.eventId]);
    const key = mode === "raise" ? remoteKey : core.loadNextOwnerKeyFile(final);
    assert.deepEqual(recorded[0].data.nextKeyDigests, [core.ownerKeyDigest(key)]);
    if (mode === "reset") assert.deepEqual(JSON.parse(readFileSync(final)), JSON.parse(readFileSync(reference)));
    assert.equal(existsSync(final), mode !== "raise");
    assert.equal(core.replay(all).status, "ACCEPTED");
    assert.equal(run(["verify", "--history", h.history]).code, 0);
  });
}

test("commit-next-key writer uses the incoming disposition threshold for a local reset", async t => {
  const h = await twoOfTwo(t, { versionSet: "2.3", nextKey: false, ownerPolicy: { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } } });
  const before = events(h.history).length;
  const done = run(["owner", "commit-next-key", "--history", h.history, "--reset-policy", "--reason", "Reset the policy and pin the next key"]);
  assert.equal(done.code, 0, done.stdout + done.stderr);
  const all = events(h.history), [rotation, disposition] = all.slice(before);
  assert.equal(rotation.type, "OWNER_KEYS_ROTATED");
  assert.equal(disposition.data.path, "owner commit-next-key --reset-policy");
  assert.deepEqual(disposition.data.coveredEventIds, [rotation.id]);
  assert.equal(core.replay(all).status, "ACCEPTED");
});

for (const mode of ["generated", "committed", "timeout", "moved"]) {
  test("rotate-key directory approves outgoing owners and records incoming dispositions: " + mode, async t => {
    const committed = mode === "committed";
    const ownerPolicy = mode === "moved" ? { threshold: 1, byType: { OWNER_KEYS_ROTATED: 2 } } :
      { threshold: 2, ...(committed ? { recovery: "COMMITTED_NEXT_KEYS" } : {}) };
    const h = await twoOfTwo(t, { versionSet: "2.3", nextKey: committed, ownerPolicy });
    const trusted = join(h.dir, "trusted.jsonl");
    const before = readFileSync(h.history), pin = readFileSync(h.history + ".head");
    writeFileSync(trusted, before);
    const ownerPath = core.ownerKeyPathFor(h.history), nextPath = core.nextOwnerKeyPathFor(h.history);
    const ownerBytes = readFileSync(ownerPath), nextBytes = committed ? readFileSync(nextPath) : undefined;
    const originalNext = committed ? core.loadNextOwnerKeyFile(nextPath) : undefined;
    const args = ["owner", "rotate-key", "--history", h.history, "--emergency", "--reset-policy",
      "--reason", "Replace the outgoing owner set and reset its policy"];
    if (mode === "timeout") {
      const refusal = run(args);
      assert.equal(refusal.value?.error?.context?.reason, "ROTATION_COSIGNERS_REQUIRED", refusal.stdout);
    }
    const job = start([...args, "--cosign-dir", h.cosignDir, "--cosign-timeout", mode === "timeout" ? "2s" : "20s"]);
    const first = await nthPrepared(h.cosignDir, 1, job), request = JSON.parse(readFileSync(first));
    assert.equal(request.version, "irontrellis-cosign-prepared/2");
    assert.equal(request.commandId, "irontrellis owner rotate-key");
    assert.deepEqual(request.signers.map(k => k.keyId).sort(), [h.o1.keyId, h.o2.keyId].sort());
    assert.deepEqual(readFileSync(h.history), before);
    const checkCustody = () => {
      assert.deepEqual(readFileSync(ownerPath), ownerBytes);
      if (nextBytes) assert.deepEqual(readFileSync(nextPath), nextBytes);
      else assert.equal(existsSync(nextPath), false);
      assert.equal(existsSync(core.pendingOwnerKeyPathFor(h.history)), false);
      assert.equal(existsSync(core.pendingNextOwnerKeyPathFor(h.history)), false);
    };
    checkCustody();
    const rotation = request.operation.effects[0];
    assert.equal(rotation.data.nextKeyAuthorizations?.length ?? 0, committed ? 1 : 0);
    if (committed) {
      const ineligible = cosign(first, nextPath, ["--trusted-history", trusted]);
      assert.equal(ineligible.value?.error?.code, "COSIGN_NOT_ELIGIBLE", ineligible.stdout);
      assert.equal(rotation.data.ownerKeys[0].credential, originalNext.credential);
      assert.equal(rotation.data.nextKeyAuthorizations[0].keyId, rotation.data.ownerKeys[0].keyId);
    }
    let moved;
    if (mode === "moved") {
      const advance = run(["agent", "create", "independent", "--history", h.history]);
      assert.equal(advance.code, 0, advance.stdout);
      moved = readFileSync(h.history);
    }
    if (mode !== "timeout") {
      const signed = await start(["cosign", first, "--key", h.o2File, "--yes", "--trusted-history", trusted]).done;
      assert.equal(signed.code, 0, signed.stdout + signed.stderr);
      assert.deepEqual(signed.value.signedRounds.map(r => r.ordinal), [1]);
    }
    const done = await job.done;
    const log = core.readDispositionLog(h.history + ".dispositions.jsonl");
    assert.equal(core.openIntents(log).length, 0);
    if (mode === "timeout" || mode === "moved") {
      assert.equal(done.value?.error?.code, moved ? "HISTORY_CONFLICT" : "COSIGN_TIMEOUT", done.stdout + done.stderr);
      assert.deepEqual(readFileSync(h.history), moved ?? before);
      if (!moved) assert.deepEqual(readFileSync(h.history + ".head"), pin);
      checkCustody();
      return;
    }
    assert.equal(done.code, 0, done.stdout + done.stderr);
    const all = events(h.history), batch = all.slice(events(trusted).length, events(trusted).length + 3);
    assert.deepEqual(batch.map(e => e.id), request.operation.effects.map(e => e.id));
    assert.deepEqual(batch.slice(1).map(e => e.id), done.value.dispositionEventIds);
    const incoming = core.loadOwnerKeyFile(ownerPath);
    assert.equal(incoming.credential, rotation.data.ownerKeys[0].credential);
    assert.deepEqual(batch[0].data.nextKeyDigests, [core.ownerKeyDigest(core.loadNextOwnerKeyFile(nextPath))]);
    for (const e of batch.slice(1)) {
      assert.equal(e.data.controlAuthorization.keyId, incoming.keyId);
      assert.deepEqual(e.data.coveredEventIds, [batch[0].id]);
    }
    assert.equal(core.replay(all).status, "ACCEPTED");
    assert.equal(run(["verify", "--history", h.history]).code, 0);
  });
}


for (const mode of ["both epochs", "disposition only", "missing disposition signer", "approved rotation without disposition approval", "retained requester", "new agent key"]) {
  test("SDK partial rotation with independent CLI co-signers: " + mode, async t => {
    const { directoryAuthorizer } = await import("../dist/cosign.js");
    const dir = tracked(mkdtempSync(join(tmpdir(), "rotation-third-")));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const thirdFile = join(dir, "third.json"), third = core.createOwnerKeyFile(thirdFile, "owner:3");
    const retainedRequester = mode === "retained requester";
    const double = mode === "both epochs";
    const rotationOnly = mode === "approved rotation without disposition approval";
    const h = await twoOfTwo(t, { versionSet: "2.3", nextKey: true, ownerPolicy: { threshold: double ? 3 : (retainedRequester || rotationOnly) ? 2 : 1 },
      extraCoOwners: [{ keyId: third.keyId, scheme: third.scheme, credential: third.credential }] });
    const base = events(h.history), trusted = join(h.dir, "trusted.jsonl"), original = readFileSync(h.history);
    writeFileSync(trusted, original);
    const nextPath = core.nextOwnerKeyPathFor(h.history), ownerPath = core.ownerKeyPathFor(h.history);
    const nextBytes = readFileSync(nextPath), ownerBytes = readFileSync(ownerPath), pin = readFileSync(h.history + ".head");
    const incoming = core.loadNextOwnerKeyFile(nextPath);
    const path = "owner rotate-key --emergency", notice = core.noticeForPath(path), reason = "Retain one owner across rotation";
    const disposition = { path, intentId: "7".repeat(32), reason, noticeId: notice.noticeId,
      noticeSha256: core.noticeSha256(notice.text), intentAt: Date.now(), operator: { osUser: "fixture", uid: null, host: null } };
    const reader = core.openHistoryStore(trusted, { inspect: true });
    const historyId = reader.state().eventHistoryHashes[0];
    reader.close();
    const authorize = directoryAuthorizer({ dir: h.cosignDir, ownKeyId: h.o1.keyId, deadline: Date.now() + (mode.startsWith("missing") ? 2500 : rotationOnly ? 10000 : 20000),
      historyId,
      commandId: "irontrellis owner rotate-key", pollMs: 5, log() {} });
    const owner = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator",
      now: Date.now, witness: false, authorize });
    t.after(() => owner.close());
    const nextSigner = { ...incoming, keyId: "promoted:4" };
    const writing = owner.withDisposition(disposition, () => owner.rotateOwnerKey({ retire: [retainedRequester ? h.o2.keyId : h.o1.keyId, third.keyId],
      ...(retainedRequester ? { nextSigner } : {}),
      emergency: true, reason, ownerPolicy: mode === "new agent key" ? { threshold: 1, keyClasses: { "owner:4": "AGENT" } } : { threshold: 2 } }));
    let finished;
    writing.then(() => { finished = "completed"; }, error => { finished = error.message; });
    const first = await nthPrepared(h.cosignDir, 1, { finished: () => finished });
    assert.equal(JSON.parse(readFileSync(first)).operation.ordinal, double || retainedRequester || rotationOnly ? 1 : 2);
    assert.deepEqual(readFileSync(h.history), original);
    assert.equal(existsSync(core.pendingOwnerKeyPathFor(h.history)), false);
    if (rotationOnly) {
      // The retiring owner approves the rotation and has no role in the incoming disposition.
      const retired = await start(["cosign", first, "--key", thirdFile, "--trusted-history", trusted, "--yes"]).done;
      assert.equal(retired.code, 0, retired.stdout);
      assert.deepEqual(retired.value.signedRounds.map(r => r.ordinal), [1]);
      const next = JSON.parse(readFileSync(await nthPrepared(h.cosignDir, 2, { finished: () => finished })));
      assert.equal(next.version, "irontrellis-cosign-prepared/2");
      assert.equal(next.operation.ordinal, 2);
      assert.equal(next.event.type, "OVERRIDE_DISPOSITION_RECORDED");
      assert.equal(next.event.data.recordedFrom, "SAME_APPEND");
      assert.equal(next.required, 2);
      const [rotation] = next.operation.signedPrefix;
      assert.equal(rotation.type, "OWNER_KEYS_ROTATED");
      assert.deepEqual([rotation.data.controlAuthorization.keyId, ...rotation.data.additionalControlAuthorizations.map(s => s.keyId)],
        [h.o1.keyId, third.keyId]);
      assert.deepEqual(next.event.data.coveredEventIds, [rotation.id]);
    }
    if (mode.startsWith("missing") || rotationOnly) {
      await assert.rejects(writing, e => e.code === "COSIGN_TIMEOUT" || e.detail?.reason === "COSIGN_TIMEOUT");
      assert.deepEqual(readFileSync(h.history), original);
      assert.deepEqual(readFileSync(h.history + ".head"), pin);
      assert.equal(existsSync(core.pendingOwnerKeyPathFor(h.history)), false);
      assert.deepEqual(readFileSync(ownerPath), ownerBytes);
      assert.deepEqual(readFileSync(nextPath), nextBytes);
      assert.equal(existsSync(core.pendingNextOwnerKeyPathFor(h.history)), false);
      return;
    }
    const sign = file => start(["cosign", first, "--key", file, "--trusted-history", trusted, "--yes"]).done;
    const retained = sign(h.o2File);
    if (double) {
      const retired = await sign(thirdFile);
      assert.equal(retired.code, 0, retired.stdout + retired.stderr);
      assert.deepEqual(retired.value.signedRounds.map(r => r.ordinal), [1]);
    }
    const signed = await retained;
    assert.equal(signed.code, 0, signed.stdout + signed.stderr);
    assert.deepEqual(signed.value.signedRounds.map(r => r.ordinal), double ? [1, 2] : retainedRequester ? [1] : [2]);
    const done = await writing;
    const all = events(h.history), [rotation, record] = all.slice(base.length);
    assert.equal(rotation.id, done.result.eventId);
    assert.deepEqual(record.data.coveredEventIds, [rotation.id]);
    const kept = retainedRequester ? h.o1 : h.o2;
    if (retainedRequester) assert.deepEqual(readFileSync(ownerPath), ownerBytes);
    const promoted = retainedRequester ? nextSigner : core.loadOwnerKeyFile(ownerPath);
    assert.equal(promoted.credential, incoming.credential);
    assert.deepEqual(rotation.data.ownerKeys.map(k => k.keyId), [kept.keyId, promoted.keyId]);
    assert.deepEqual([record.data.controlAuthorization.keyId, ...(record.data.additionalControlAuthorizations ?? []).map(k => k.keyId)],
      mode === "new agent key" ? [kept.keyId] : [promoted.keyId, kept.keyId]);
    assert.equal(core.replay(all).status, "ACCEPTED");
    assert.ok(run(["verify", "--history", h.history]).code === 0);
  });
}

test("a loss-removal signer with a verified longer copy gets restoration advice before signing", async t => {
  const { directoryAuthorizer } = await import("../dist/cosign.js");
  const { h, w, backup, common, historyId, longer } = await witnessedBackup(t, { version: null });
  const recovery = core.openLocalOwner({ ...common, historyFile: backup, witnessRecovery: true });
  let result;
  try {
    await assert.rejects(recovery.removeWitness(w.url, { acceptRemoteLoss: true, reason: "Review backup",
      authorize: async prepared => {
        const collect = directoryAuthorizer({ dir: h.cosignDir, deadline: Date.now() + 1500, historyId,
          commandId: "irontrellis witness remove", ownKeyId: h.o1.keyId, pollMs: 20, log: () => {} });
        const waiting = collect(prepared);
        const file = readdirSync(h.cosignDir).find(name => name.endsWith(".prepared.json"));
        result = cosign(join(h.cosignDir, file), h.o2File, ["--trusted-history", h.history]);
        return waiting;
      } }), error => error.code === "COSIGN_TIMEOUT");
  } finally { recovery.close(); }
  assert.equal(result.value?.error?.code, "COSIGN_BASE_MISMATCH", result.stdout + result.stderr);
  assert.equal(result.value.error.context?.reason, "LONGER_RECOVERY_COPY");
  assert.equal(result.value.error.context.verifiedHead.position, longer.position);
  assert.match(result.value.error.message, /restore.*longer/i);
  assert.equal(readdirSync(h.cosignDir).some(name => name.endsWith(".entry.json")), false);
});

test("directory witness loss removal verifies the receipt and appends both approved events", async t => {
  const { cosignFlow } = await import("../dist/cosign.js");
  const { h, w, backup, longer } = await witnessedBackup(t);
  const trusted = join(h.dir, "independent-backup.jsonl");
  const before = readFileSync(backup);
  writeFileSync(trusted, before);
  const job = start(["witness", "remove", w.url, "--accept-loss", "--reason", "Reviewed the missing head",
    "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s", "--history", backup]);
  try {
    const first = await nthPrepared(h.cosignDir, 1, job);
    const doc = JSON.parse(readFileSync(first));
    assert.equal(doc.commandId, "irontrellis witness remove");
    assert.equal(doc.version, "irontrellis-cosign-prepared/2");
    const [witness] = doc.operation.lossWitnesses;
    assert.equal(witness.verifierKey, w.verifierKey);
    assert.deepEqual(witness.receipt.entry.signedStatement.statement.head, longer);
    await assert.rejects(cosignFlow(first, h.o2File, undefined, () => assert.fail("longer copy approved"), { history: h.history }),
      e => e.context?.reason === "LONGER_RECOVERY_COPY");
    for (const [index, mutate] of [copy => { copy.operation.lossWitnesses[0].url += "/changed"; },
      copy => { copy.operation.lossWitnesses[0].receipt.entry.signedStatement.statement.head.position++; }].entries()) {
      const alteredDir = join(h.dir, "altered-" + index);
      mkdirSync(alteredDir, { mode: 0o700 });
      if (windowsFileRules()) {
        windowsPremise();
        assert.ok(first.includes("\\"), "the prepared path uses a Windows separator");
      }
      const altered = join(alteredDir, basename(first));
      const copy = structuredClone(doc);
      mutate(copy);
      writeFileSync(altered, JSON.stringify(copy), { mode: 0o600 });
      await assert.rejects(cosignFlow(altered, h.o2File, undefined, () => assert.fail("altered evidence approved"), { history: trusted }),
        e => e.code === "INVALID_INPUT");
    }
    let reviews = 0;
    const signed = await cosignFlow(first, h.o2File, undefined, async checked => {
      reviews++;
      assert.equal(checked.operation.effects[1].data.reason, "Reviewed the missing head");
      assert.deepEqual(readFileSync(backup), before);
    }, { history: trusted });
    assert.equal(reviews, 1);
    assert.deepEqual(signed.signedRounds.map(r => r.ordinal), [1, 2]);
    const done = await job.done;
    assert.equal(done.code, 0, done.stdout + done.stderr);
    const pair = events(backup).slice(-2);
    assert.deepEqual(pair.map(e => e.type), ["WITNESSES_UNBOUND", "OVERRIDE_DISPOSITION_RECORDED"]);
    assert.deepEqual(pair[1].data.coveredEventIds, [pair[0].id]);
    assert.deepEqual(done.value.dispositionEventIds, [pair[1].id]);
    assert.deepEqual(pair[0].data.acceptedLoss.heads, [{ verifierKey: w.verifierKey, head: longer }]);
    assert.equal(core.replay(events(backup)).status, "ACCEPTED");
    assert.ok(!existsSync(backup + ".witness.json") || !readFileSync(backup + ".witness.json", "utf8").includes(w.verifierKey));
  } finally { if (!job.finished()) job.child.kill(); await job.done; }
});

test("directory witness loss removal that is killed after its append is finished by the same command, without the co-signer", async t => {
  const { h, w, backup } = await witnessedBackup(t);
  const args = ["witness", "remove", w.url, "--accept-loss", "--reason", "Reviewed the missing head", "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s", "--history", backup];
  const trusted = join(h.dir, "independent-backup.jsonl"), side = backup + ".witness.json";
  writeFileSync(trusted, readFileSync(backup));
  // Killed at its first call on the side file after the history grew. The command opens it by its real path.
  const cut = `import fs from "node:fs"; import { syncBuiltinESMExports } from "node:module";
    const history = ${JSON.stringify(realpathSync(backup))}, before = fs.statSync(history).size, open = fs.openSync;
    fs.openSync = (path, ...rest) => { if (String(path).startsWith(history + ".witness.json") && fs.statSync(history).size > before) process.kill(process.pid, "SIGKILL"); return open(path, ...rest); };
    syncBuiltinESMExports();`, preload = join(h.dir, "cut.mjs");
  writeFileSync(preload, cut);
  const job = start(args, { nodeArgs: ["--import", pathToFileURL(preload).href] });
  try {
    const reply = cosign(await nthPrepared(h.cosignDir, 1, job), h.o2File, ["--trusted-history", trusted]);
    assert.equal(reply.code, 0, reply.stdout + reply.stderr);
    assert.notEqual((await job.done).code, 0);
  } finally { if (!job.finished()) job.child.kill(); await job.done; }
  assert.deepEqual(events(backup).slice(-2).map(e => e.type), ["WITNESSES_UNBOUND", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.ok(readFileSync(side, "utf8").includes(w.verifierKey));
  const recorded = readFileSync(backup), asked = preparedFiles(h.cosignDir).length;
  const done = await start(args).done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  assert.equal(done.value.finishedEarlierRemoval, true);
  assert.ok(readFileSync(backup).equals(recorded));
  assert.equal(preparedFiles(h.cosignDir).length, asked, "no co-signature is asked for");
  assert.ok(!existsSync(side) || !readFileSync(side, "utf8").includes(w.verifierKey));
});

for (const failure of ["second approval expires", "witness advances", "another bound witness holds the lost head"])
  test("directory witness loss removal preserves the backup when " + failure, async t => {
    const others = failure.startsWith("another") ? [await startFakeWitness({ name: "retained", seed: 713 })] : [];
    for (const witness of others) t.after(() => witness.close());
    const { h, w, backup, common } = await witnessedBackup(t, { others });
    const before = readFileSync(backup);
    const policy = () => JSON.parse(readFileSync(backup + ".witness.json")).policy;
    const beforePolicy = policy();
    const timeout = failure === "second approval expires" ? "4s" : "20s";
    const job = start(["witness", "remove", w.url, "--accept-loss", "--reason", "Reviewed the missing head",
      "--cosign-dir", h.cosignDir, "--cosign-timeout", timeout, "--history", backup]);
    try {
      const reply = async file => {
        const bytes = readFileSync(file);
        const doc = JSON.parse(bytes);
        const entry = await core.authorizeControlEvent(h.o2, doc);
        const { createHash } = await import("node:crypto");
        const { operationId, requestId, ordinal } = doc.operation;
        writeFileSync(file.replace(".prepared.json", ".owner2.entry.json"), JSON.stringify({
          version: "irontrellis-cosign-entry/2", operationId, requestId, ordinal, requestSha256: createHash("sha256").update(bytes).digest("hex"),
          eventId: doc.event.id, challengeHash: doc.challengeHash, ...entry,
        }), { mode: 0o600 });
      };
      if (!others.length) {
        await reply(await nthPrepared(h.cosignDir, 1, job));
        const second = await nthPrepared(h.cosignDir, 2, job);
        assert.deepEqual(readFileSync(backup), before);
        if (failure === "witness advances") {
          const current = core.openLocalOwner({ ...common, historyFile: h.history });
          try {
            const event = await current.prepareControlEvent({ type: "ROLE_CREATED", data: { roleId: "later", principalId: "operations", exclusive: true } });
            await current.submitControlEvent(event, await Promise.all([h.o1, h.o2].map(key => core.authorizeControlEvent(key, event))));
            await current.flush();
          } finally { current.close(); }
          await reply(second);
        }
      }
      const done = await job.done;
      assert.equal(done.code, 1, done.stdout + done.stderr);
      if (others.length) assert.equal(done.value.error.code, "ROLLBACK_DETECTED");
      else if (failure === "witness advances") assert.equal(done.value.error.context.reason, "WITNESS_LOSS_HEAD_CHANGED");
      else assert.equal(done.value.error.code, "COSIGN_TIMEOUT");
      assert.equal(preparedFiles(h.cosignDir).length, others.length ? 0 : 2);
      assert.deepEqual(readFileSync(backup), before);
      assert.deepEqual(policy(), beforePolicy);
    } finally { if (!job.finished()) job.child.kill(); await job.done; }
  });

test("directory witness loss removal reviews mixed selections with a local-only first round", async t => {
  const local = await startFakeWitness({ name: "side-only", seed: 714 });
  t.after(() => local.close());
  const { h, w, backup, historyId, longer } = await witnessedBackup(t, { sideOnly: local,
    ownerPolicy: { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } } });
  assert.deepEqual(local.latest(historyId), longer);
  const trusted = join(h.dir, "independent.jsonl");
  writeFileSync(trusted, readFileSync(backup));
  const job = start(["witness", "remove", local.url, w.url, "--accept-loss", "--reason", "Reviewed both missing heads",
    "--history", backup, "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s"]);
  try {
    const first = await nthPrepared(h.cosignDir, 1, job);
    const doc = JSON.parse(readFileSync(first));
    assert.equal(doc.operation.ordinal, 2);
    assert.deepEqual(doc.operation.lossWitnesses.map(w => w.verifierKey), [local.verifierKey, w.verifierKey]);
    assert.deepEqual(doc.operation.signedPrefix[0].data.verifierKeys, [w.verifierKey]);
    const reply = cosign(first, h.o2File, ["--trusted-history", trusted]);
    assert.equal(reply.code, 0, reply.stdout + reply.stderr);
    assert.match(reply.stderr, /remove side-configured witness/);
    assert.match(reply.stderr, /remove bound witness/);
    const done = await job.done;
    assert.equal(done.code, 0, done.stdout + done.stderr);
    assert.equal(done.value.acceptedLoss.heads.length, 2);
    assert.deepEqual(events(backup).at(-2).data.acceptedLoss.heads, [{ verifierKey: w.verifierKey, head: longer }]);
    assert.equal(preparedFiles(h.cosignDir).length, 1);
    const side = JSON.parse(readFileSync(core.witnessStatePathFor(backup)));
    assert.deepEqual(side.policy?.witnesses ?? [], []);
  } finally { if (!job.finished()) job.child.kill(); await job.done; }
});

for (const mode of ["online", "offline", "binding only", "disposition only", "registered timeout", "offline timeout", "unknown registration", "registration refused", "insecure compound"])
  test("witness add offline override through the directory: " + mode, async t => {
    const token = "fixture-registration-token";
    const w = await startFakeWitness({ name: "directory-add", seed: 715, token });
    t.after(() => w.close());
    w.down = mode.startsWith("offline");
    if (mode === "unknown registration") w.state.latestNote = "strip";
    const ownerPolicy = mode === "binding only" ? { threshold: 1, byType: { WITNESSES_BOUND: 2 } } :
      mode === "disposition only" ? { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } } : { threshold: 2 };
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy });
    const before = readFileSync(h.history);
    const sideFile = core.witnessStatePathFor(h.history);
    const originalSide = existsSync(sideFile) ? readFileSync(sideFile) : null;
    const trusted = join(h.dir, "independent.jsonl");
    writeFileSync(trusted, before);
    const job = start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--token", mode === "registration refused" ? "wrong-test-token" : token, "--allow-offline",
      ...(mode === "insecure compound" ? ["--allow-insecure-http"] : []), "--mode", "sync", "--reason", "Reviewed registration",
      "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", mode.endsWith("timeout") || mode === "insecure compound" ? "2s" : "18s"]);
    const log = () => readFileSync(h.history + ".dispositions.jsonl", "utf8").trim().split("\n").map(s => JSON.parse(s));
    try {
      if (mode === "insecure compound" || mode === "unknown registration" || mode === "registration refused" || mode.endsWith("timeout")) {
        const done = await job.done;
        assert.equal(done.code, 1, done.stdout + done.stderr);
        const error = done.value.error;
        if (mode === "insecure compound") {
          assert.equal(error.code, "COSIGN_TIMEOUT");
          assert.equal(w.state.requests.length, 0);
        } else if (mode === "registration refused") {
          assert.equal(error.code, "WITNESS_REJECTED");
          assert.equal(error.context.witnessRegistration, undefined);
          assert.equal(w.state.registrations, 0);
          assert.equal(preparedFiles(h.cosignDir).length, 0);
        } else if (mode === "unknown registration") {
          assert.equal(error.context.witnessRegistration.status, "unknown", done.stdout);
          assert.equal(w.state.registrations, 1);
          assert.equal(preparedFiles(h.cosignDir).length, 0);
        } else {
          assert.equal(error.code, "COSIGN_TIMEOUT", done.stdout);
          assert.equal(preparedFiles(h.cosignDir).length, 1);
          if (mode === "registered timeout") {
            assert.equal(w.state.registrations, 1);
            const registration = error.context.witnessRegistration;
            assert.equal(registration.status, "registered");
            assert.equal(registration.bound, false);
            assert.ok(core.verifyWitnessReceipt(registration.receipt, [w.verifierKey]).ok);
          } else assert.equal(w.state.registrations, 0);
        }
        const outcomes = log().filter(line => line.kind === "outcome");
        if (mode === "offline timeout" || mode === "registration refused" || mode === "insecure compound")
          assert.deepEqual(outcomes.map(l => l.result), Array(mode === "insecure compound" ? 2 : 1).fill("not-applied"));
        else assert.equal(outcomes.length, 0, "an external effect keeps the intent open");
        assert.deepEqual(readFileSync(h.history), before);
        assert.deepEqual(existsSync(sideFile) ? readFileSync(sideFile) : null, originalSide);
        return;
      }
      const first = await nthPrepared(h.cosignDir, 1, job);
      const doc = JSON.parse(readFileSync(first));
      assert.equal(doc.commandId, "irontrellis witness add");
      assert.equal(doc.operation.totalRounds, 2);
      assert.equal(doc.operation.ordinal, mode === "disposition only" ? 2 : 1);
      assert.deepEqual(readFileSync(h.history), before);
      const binding = doc.operation.effects[0].data.witnesses[0];
      assert.deepEqual([binding.url, binding.verifierKey], [w.url, w.verifierKey]);
      assert.equal(binding.registration !== undefined, !w.down);
      if (binding.registration) assert.ok(core.verifyWitnessReceipt(binding.registration, [w.verifierKey]).ok);
      const signer = await start(["cosign", first, "--key", h.o2File, "--yes", "--trusted-history", trusted]).done;
      assert.equal(signer.code, 0, signer.stdout + signer.stderr);
      assert.match(signer.stderr, w.down ? /without a registration receipt/ : /verified registration receipt/);
      assert.deepEqual(signer.value.signedRounds.map(r => r.ordinal), mode === "binding only" ? [1] : mode === "disposition only" ? [2] : [1, 2]);
      const done = await job.done;
      assert.equal(done.code, 0, done.stdout + done.stderr);
      const pair = events(h.history).slice(-2);
      assert.deepEqual(pair.map(e => e.type), ["WITNESSES_BOUND", "OVERRIDE_DISPOSITION_RECORDED"]);
      assert.deepEqual(pair[0].data.witnesses, [binding]);
      assert.deepEqual(pair[1].data.coveredEventIds, [pair[0].id]);
      assert.equal(pair[1].data.intentId, log().find(l => l.kind === "intent").intentId);
      assert.deepEqual(done.value.dispositionEventIds, [pair[1].id]);
      assert.equal(core.replay(events(h.history)).status, "ACCEPTED");
      assert.ok(JSON.parse(readFileSync(sideFile)).policy.witnesses.some(conf => conf.verifierKey === w.verifierKey));
      for (const file of readdirSync(h.cosignDir)) assert.equal(readFileSync(join(h.cosignDir, file), "utf8").includes(token), false);
    } finally { if (!job.finished()) job.child.kill(); await job.done; }
  });

for (const event of ["WITNESSES_BOUND", "OVERRIDE_DISPOSITION_RECORDED"])
  test("witness add offline override refuses a missing directory before contact for " + event, async t => {
    const w = await startFakeWitness({ name: "before-contact", seed: 716 });
    t.after(() => w.close());
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { [event]: 2 } } });
    const original = readFileSync(h.history);
    const done = await start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--allow-offline", "--history", h.history,
      "--reason", "Reviewed registration"]).done;
    assert.equal(done.code, 1);
    assert.equal(done.value.error.context.reason, "WITNESS_COSIGNERS_REQUIRED");
    assert.deepEqual(w.state.requests, []);
    assert.deepEqual(readFileSync(h.history), original);
  });

for (const scenario of ["interrupted reply", "saved before binding", "damaged intent log", "existing receipt path"])
  test("witness registration dispatch evidence: " + scenario, async t => {
    const h = await twoOfTwo(t, { versionSet: "2.3" });
    const before = readFileSync(h.history);
    const log = join(h.dir, "specified-log.jsonl");
    const token = "fixture-only-registration-value";
    const lines = () => readFileSync(log, "utf8").trim().split("\n").map(s => JSON.parse(s));
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    let postSeen = false;
    const w = await startFakeWitness({ seed: 717, token, afterRoute(method, path) {
      if (method !== "GET" || path !== "/v1/witness") return;
      if (scenario === "damaged intent log") writeFileSync(log, "{", { flag: "a" });
      if (scenario === "existing receipt path") writeFileSync(h.history + ".witness-registration." + lines()[0].intentId + ".json", "prior contents");
      if (scenario === "interrupted reply") w.onRequest = async method => {
        if (method === "POST") { postSeen = true; await gate; }
      };
    } });
    t.after(() => w.close());
    const job = start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--token", token, "--allow-offline", "--reason", "Review registration",
      "--history", h.history, "--disposition-log", log, "--cosign-dir", h.cosignDir, "--cosign-timeout", "12s"]);
    const inspect = () => {
      const report = run(["dispositions", "show", "--history", h.history, "--disposition-log", log]);
      assert.equal(report.code, 0, report.stdout + report.stderr);
      return report.value.logs[0].intents[0];
    };
    try {
      if (scenario === "damaged intent log" || scenario === "existing receipt path") {
        const done = await job.done;
        assert.equal(done.code, 1, done.stdout);
        assert.equal(preparedFiles(h.cosignDir).length, 0);
        if (scenario === "damaged intent log") {
          assert.equal(done.value.error.code, "DISPOSITION_LOG_TORN", done.stdout);
          assert.equal(w.state.requests.includes("POST /v1/histories"), false);
        } else {
          assert.equal(done.value.error.context.witnessRegistration.status, "registered");
          const intent = inspect();
          assert.equal(intent.outcome, null);
          assert.equal(intent.registration.status, "INVALID");
          assert.equal(readFileSync(intent.registration.path, "utf8"), "prior contents");
        }
      } else {
        if (scenario === "interrupted reply") {
          await waitFor("registration request held open", () => postSeen, job);
          const audit = core.openHistoryStore(h.history, { witness: false });
          try { assert.equal(audit.withExclusiveWriter(() => true), true); } finally { audit.close(); }
        } else await nthPrepared(h.cosignDir, 1, job);
        const rows = lines();
        assert.deepEqual(rows.map(l => l.kind), ["intent", "witness-registration-armed"]);
        assert.equal(rows[1].intentId, rows[0].intentId);
        assert.deepEqual(rows[1].disclosed, ["genesis", "registration credential"]);
        assert.equal(readFileSync(log, "utf8").includes(token), false);
        job.child.kill("SIGKILL");
        const stopped = await job.done;
        if (scenario === "saved before binding" && windowsFileRules()) {
          windowsPremise();
          assert.notEqual(stopped.code, 0, stopped.stdout + stopped.stderr);
        }
        release();
        const called = w.state.requests.filter(r => r === "POST /v1/histories").length;
        const intent = inspect();
        assert.equal(intent.registration.dispatchSignature, "VERIFIED");
        assert.equal(intent.registration.baseMatches, true);
        assert.equal(intent.registration.bound, false);
        assert.equal(intent.outcome, null);
        assert.equal(intent.registration.status, scenario === "interrupted reply" ? "NO_RECEIPT" : "VERIFIED");
        if (scenario === "saved before binding") {
          const view = core.readDispositionLog(log);
          const prior = core.intentSameAppend(view, intent.intentId).disposition;
          const authorize = Object.assign(async () => assert.fail("a prior dispatch cannot be repeated"), { operationDeadline: Date.now() + 5000 });
          const owner = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", authorize, now: Date.now });
          try {
            await assert.rejects(owner.withDisposition(prior, () => owner.addWitness({ url: w.url, verifierKey: w.verifierKey, token }, {},
              { allowOffline: true, registrationLog: log })), e => e.code === "DISPOSITION_INPUT_INVALID");
          } finally { owner.close(); }
          const file = intent.registration.path;
          if (ownerOnlyModeEnforced()) assert.equal(statSync(file).mode & 0o777, 0o600);
          else assertWindowsOutputFile(file);
          const original = readFileSync(file, "utf8");
          assert.equal(original.includes(token), false);
          for (const change of [d => { d.armedSha256 = "0x" + "0".repeat(64); }, d => { d.receipt.checkpoint += "!"; }]) {
            const doc = JSON.parse(original); change(doc); writeFileSync(file, JSON.stringify(doc));
            assert.equal(inspect().registration.status, "INVALID");
          }
          assert.equal(w.state.requests.filter(r => r === "POST /v1/histories").length, called);
        }
      }
      assert.deepEqual(readFileSync(h.history), before);
    } finally {
      release();
      if (!job.finished()) job.child.kill();
      await job.done;
    }
  });


test("witness registration dispatch evidence: changing the head before handoff prevents registration", async t => {
  const h = await twoOfTwo(t, { versionSet: "2.3" });
  const w = await startFakeWitness({ seed: 718 });
  t.after(() => w.close());
  const other = core.openLocalOwner({ historyFile: h.history, domain: h.domain, owner: "operations", controller: "operator", now: Date.now,
    authorize: async p => [await core.authorizeControlEvent(h.o2, p)] });
  let moved = false;
  w.onRequest = async () => { await other.createAgent({ id: "new-agent" }); moved = true; };
  try {
    const done = await start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--allow-offline", "--reason", "Reviewed registration",
      "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "3s"]).done;
    assert.ok(moved);
    assert.equal(done.value?.error?.code, "HISTORY_CONFLICT", done.stdout);
    assert.equal(w.state.requests.includes("POST /v1/histories"), false);
    assert.equal(core.readDispositionLog(h.history + ".dispositions.jsonl").lines.some(l => l.kind === "witness-registration-armed"), false);
  } finally { other.close(); }
});

for (const compound of [false, true]) test("witness disclosure approval from independent replay: " + (compound ? "compound" : "insecure only"), async t => {
  const w = await startFakeWitness({ name: "consent", seed: 744 });
  t.after(() => w.close());
  const stronger = compound ? "WITNESSES_BOUND" : "OVERRIDE_DISPOSITION_RECORDED";
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { [stronger]: 2 }, keyClasses: { "owner:2": "AGENT" } } });
  const original = readFileSync(h.history);
  const side = core.witnessStatePathFor(h.history);
  const readSide = () => existsSync(side) ? readFileSync(side) : null;
  const originalSide = readSide();
  const trusted = join(h.dir, "independent.jsonl");
  writeFileSync(trusted, original);
  const copy = core.openHistoryStore(trusted, { inspect: true, witness: false });
  t.after(() => copy.close());
  const args = ["witness", "add", w.url, "--verifier-key", w.verifierKey, "--allow-insecure-http", "--mode", "sync",
    "--reason", "Reviewed witness traffic", "--history", h.history, ...(compound ? ["--allow-offline", "--token", "fixture-only-credential"] : [])];
  const pending = start([...args, "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s"]);
  const proposal = await nthPrepared(h.cosignDir, 1, pending);
  const { request: disclosure } = JSON.parse(readFileSync(proposal, "utf8"));
  assert.ok(disclosure, "expected an inspectable disclosure request before contact");
  const refused = cosign(proposal, h.o2File, ["--trusted-evidence", h.history + ".head", "--replay-history", trusted]);
  assert.equal(refused.value?.error?.code, "COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT", refused.stdout);
  assert.equal(w.state.requests.length, 0);
  assert.deepEqual(readFileSync(h.history), original);
  assert.equal(readFileSync(proposal, "utf8").includes("fixture-only-credential"), false);
  const paths = ["witness add --allow-insecure-http", ...(compound ? ["witness add --allow-offline"] : [])];
  assert.deepEqual(disclosure.dispositions.map(d => d.path), paths);
  const journal = readFileSync(h.history + ".dispositions.jsonl", "utf8");
  assert.equal(journal.includes("fixture-only-credential"), false);
  const loggedIntents = journal.trim().split("\n").map(line => JSON.parse(line)).filter(l => l.kind === "intent");
  for (const intent of loggedIntents) assert.deepEqual(intent.args.filter(a => a.name === "--token"), compound ? [{ name: "--token" }] : []);
  const outcomes = journal.trim().split("\n").map(line => JSON.parse(line)).filter(l => l.kind === "outcome");
  assert.equal(outcomes.length, 0);
  assert.deepEqual(disclosure.requirements.map(r => r.required), compound ? [2, 1] : [1, 2]);
  assert.equal(disclosure.totalRounds, 2 + paths.length);
  const state = copy.state();
  const intended = { attemptId: disclosure.attemptId, journalId: disclosure.journalId, requesterKeyId: h.o1.keyId, requestedAt: disclosure.requestedAt, deadline: disclosure.deadline,
    witness: { url: w.url, verifierKey: w.verifierKey, allowInsecureHttp: true }, registrationCredentialPresent: compound,
    changes: { mode: "sync" }, allowOffline: compound, dispositions: disclosure.dispositions };
  const rebuilt = core.prepareWitnessDisclosure(state, intended);
  assert.deepEqual(disclosure, rebuilt);
  const sign = (key, request = disclosure) => core.approveWitnessDisclosure(state, intended, request, key);
  const [one, two] = await Promise.all([sign(h.o1), sign(h.o2)]);
  const verify = (sigs, fields = {}) => core.verifyWitnessDisclosure(state, intended, { ...disclosure, ...fields }, sigs);
  verify([two, one]);
  assert.throws(() => verify([one]), new RegExp(stronger));
  assert.throws(() => verify([two]), /approval/);
  assert.throws(() => verify([one, one]), /Duplicate/);
  const eventSignature = state.events.at(-1).data.controlAuthorization;
  assert.equal(eventSignature.keyId, one.keyId);
  assert.throws(() => verify([eventSignature, two]), /invalid/);
  assert.throws(() => verify([{ keyId: h.o1.keyId, signature: two.signature }, two]), /invalid/);
  for (const fields of [{ attemptId: "another attempt" }, { destination: { ...disclosure.destination, url: w.url + "/other" } },
    { originalHead: { ...disclosure.originalHead, position: 0 } }, { epochFromPosition: -1 }, { deadline: disclosure.deadline + 1 },
    { dispositions: disclosure.dispositions.map(d => ({ ...d, reason: "Different consent" })) },
    { requirements: [] }, { disclosure: { ...disclosure.disclosure, registrationCredentialPresent: !compound } }]) {
    assert.throws(() => verify([one, two], fields), /differs/);
    await assert.rejects(sign(h.o2, { ...disclosure, ...fields }), /differs/);
  }
  const altered = { ...intended, registrationCredentialPresent: !compound };
  assert.throws(() => core.verifyWitnessDisclosure(state, altered, core.prepareWitnessDisclosure(state, altered), [one, two]), /invalid/);
  const past = { ...intended, requestedAt: Date.now() - 100, deadline: Date.now() - 1 };
  assert.throws(() => core.verifyWitnessDisclosure(state, past, disclosure, [one, two]), /elapsed/);
  if (compound) assert.throws(() => core.prepareWitnessDisclosure(state, { ...intended, dispositions: [...intended.dispositions].reverse() }), /order/);
  const stale = join(h.dir, "older.jsonl");
  writeFileSync(stale, original.toString().trimEnd().split("\n").slice(0, -1).join("\n") + "\n");
  const earlier = core.openHistoryStore(stale, { inspect: true, witness: false });
  try { await assert.rejects(core.approveWitnessDisclosure(earlier.state(), intended, disclosure, h.o1), /differs/); }
  finally { earlier.close(); }
  const insufficient = await start(args).done;
  assert.equal(insufficient.code, 1);
  assert.equal(insufficient.value.error.context.reason, "WITNESS_DISCLOSURE_APPROVAL_REQUIRED");
  assert.equal(w.state.requests.length, 0);
  assert.deepEqual(readFileSync(h.history), original);
  assert.deepEqual(readSide(), originalSide);
  const signed = start(["cosign", proposal, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
  const [writer, peer] = await Promise.all([pending.done, signed.done]);
  assert.equal(writer.code, 0, writer.stdout + writer.stderr);
  assert.equal(peer.code, 0, peer.stdout + peer.stderr);
  assert.deepEqual(peer.value.signedRounds.map(r => r.ordinal), compound ? [1] : [2]);
  const added = events(h.history).slice(copy.state().events.length);
  assert.equal(added[0].type, "WITNESSES_BOUND");
  assert.ok(core.verifyWitnessReceipt(added[0].data.witnesses[0].registration, [w.verifierKey]).ok);
  assert.deepEqual(added.slice(1).map(e => e.data.path), paths);
});

for (const interrupt of [false, true]) test("directory witness signers stay attached for all receipt and disposition rounds: " + (interrupt ? "signer stops" : "complete"), async t => {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 2 } });
  const trusted = join(h.dir, "independent.jsonl");
  const original = readFileSync(h.history);
  writeFileSync(trusted, original);
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let registrationReceived = false;
  const w = await startFakeWitness({ seed: 761, afterRoute(method, path) {
    if (interrupt && method === "POST" && path === "/v1/histories") {
      registrationReceived = true;
      return held;
    }
  } });
  t.after(() => { release(); return w.close(); });
  const writer = start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--allow-insecure-http", "--allow-offline", "--mode", "sync",
    "--reason", "Approve witness registration", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", interrupt ? "5s" : "20s"]);
  const proposal = await nthPrepared(h.cosignDir, 1, writer);
  const missingBase = cosign(proposal, h.o2File);
  assert.equal(missingBase.value.error.code, "COSIGN_BASE_REQUIRED");
  assert.equal(w.state.requests.length, 0);
  const peer = start(["cosign", proposal, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
  try {
    if (interrupt) {
      await waitFor("pending witness registration", () => registrationReceived, writer);
      peer.child.kill();
      await peer.done;
      release();
      await nthPrepared(h.cosignDir, 2, writer);
      const binding = join(h.cosignDir, preparedFiles(h.cosignDir).find(name => name.startsWith("operation.")));
      const refused = cosign(binding, h.o2File, ["--trusted-history", trusted]);
      assert.equal(refused.value.error.code, "COSIGN_CONSENT_REQUIRED");
    }
    const [done, signed] = await Promise.all([writer.done, peer.done]);
    if (interrupt) {
      assert.equal(done.code, 1);
      assert.equal(done.value.error.context.witnessRegistration.status, "registered", done.stdout);
      assert.deepEqual(readFileSync(h.history), original);
      const log = readFileSync(h.history + ".dispositions.jsonl", "utf8").trim().split("\n").map(JSON.parse);
      assert.ok(!log.some(line => line.kind === "outcome"), "registration happened, so the intents must remain open");
    } else {
      assert.equal(done.code, 0, done.stdout);
      assert.equal(signed.code, 0, signed.stdout);
      assert.deepEqual(signed.value.signedRounds.map(r => r.ordinal), [1, 2, 3]);
      assert.equal(core.replay(events(h.history)).status, "ACCEPTED");
    }
  } finally {
    release();
    if (!peer.finished()) peer.child.kill();
    if (!writer.finished()) writer.child.kill();
    await Promise.all([peer.done, writer.done]);
  }
});

test("existing witness reconfiguration waits for the second owner before any request", async t => {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 2 } });
  const options = { seed: 762, token: "first-local-registration-fixture" };
  const w = await startFakeWitness(options);
  t.after(() => w.close());
  const source = join(h.dir, "trusted-history.jsonl");
  const add = (token, limit) => start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--token", token, "--mode", "sync",
    "--max-unwitnessed", String(limit), "--allow-insecure-http", "--reason", "Review witness configuration",
    "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s", "--history", h.history]);
  for (const limit of [95, 86]) {
    if (limit === 86) options.token = "replacement-local-registration-fixture";
    const before = w.state.requests.length, old = new Set(preparedFiles(h.cosignDir));
    writeFileSync(source, readFileSync(h.history));
    const job = add(options.token, limit);
    try {
      const file = await waitFor("new disclosure", () => preparedFiles(h.cosignDir).find(n => !old.has(n) && n.startsWith("disclosure.")), job);
      assert.equal(w.state.requests.length, before);
      const path = join(h.cosignDir, file);
      const { request } = JSON.parse(readFileSync(path));
      assert.equal(request.changes.maxUnwitnessedEvents, limit);
      let armed;
      w.onRequest = () => {
        const journal = readFileSync(h.history + ".dispositions.jsonl", "utf8").trim().split("\n").map(JSON.parse);
        armed = journal.find(l => l.kind === "witness-registration-armed" && l.attemptId === request.attemptId);
      };
      const signer = start(["cosign", path, "--key", h.o2File, "--trusted-history", source, "--yes"]);
      const [result, signature] = await Promise.all([job.done, signer.done]);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      assert.equal(signature.code, 0, signature.stdout);
      assert.deepEqual(signature.value.signedRounds.map(r => r.ordinal), [1, 2]);
      assert.equal(armed.approvals.length, 2);
      assert.equal(result.value.status.policy.maxUnwitnessedEvents, limit);
      assert.equal(JSON.parse(readFileSync(core.witnessStatePathFor(h.history))).policy.witnesses[0].token, options.token);
      assert.equal(w.state.requests.slice(before).filter(r => r === "POST /v1/histories").length, 1);
      assert.equal(core.replay(events(h.history)).status, "ACCEPTED");
    } finally { if (!job.finished()) job.child.kill(); await job.done; }
  }
});

for (const scenario of ["one owner", "two owners", "unreachable"]) {
  test("directory reconfiguration checks its sole freshness witness before consent: " + scenario, async t => {
    const threshold = scenario === "one owner" ? 1 : 2;
    const replacement = "synthetic-replacement", observations = [];
    let history;
    const options = { seed: 765, token: "synthetic-initial", observeRequest(method, path, headers, body) {
      const log = history && history + ".dispositions.jsonl";
      const records = log && existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse) : [];
      observations.push({ method, path, carriesReplacement: headers.authorization === "Bearer " + replacement,
        hasBody: Boolean(body), approvals: records.findLast(row => row.kind === "witness-registration-armed")?.approvals.length ?? 0 });
    } };
    const w = await startFakeWitness(options);
    t.after(() => w.close());
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold },
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey, token: options.token }], mode: "sync", requireOnOpen: true, cacheMs: 0 } });
    history = h.history;
    const original = readFileSync(history), trusted = join(h.dir, "independent.jsonl");
    writeFileSync(trusted, original);
    // A fresh process reading without the ordinary lookup cannot derive an admitted head.
    const unchecked = spawnSyncBounded(process.execPath, ["--input-type=module", "-e",
      'import {openHistoryStore} from "@ramex-labs/irontrellis"; const s=openHistoryStore(process.argv[1]); try{s.head()}catch(e){process.stdout.write(e.code);process.exitCode=1}finally{s.close()}', history],
      { cwd: new URL("../", import.meta.url), encoding: "utf8" }, 60_000);
    assert.equal(unchecked.status, 1, unchecked.stderr);
    assert.equal(unchecked.stdout, "WITNESS_UNAVAILABLE");
    observations.length = 0;
    const ordinary = await start(["verify", "--history", history]).done;
    assert.equal(ordinary.code, 0, ordinary.stdout);
    const fresh = observations.map(({ method, path }) => [method, path]);
    assert.ok(fresh.length > 0 && fresh.every(([method]) => method === "GET"));
    observations.length = 0;
    options.token = replacement;
    w.down = scenario === "unreachable";
    const writer = start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--token", replacement, "--require-on-open",
      "--cache-ms", "0", "--max-unwitnessed", "83", "--allow-insecure-http", "--mode", "sync", "--reason", "Approve witness reconfiguration",
      "--history", history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s"]);
    let peer;
    try {
      if (scenario === "two owners") {
        const first = await nthPrepared(h.cosignDir, 1, writer);
        assert.deepEqual(observations.map(({ method, path }) => [method, path]), fresh);
        assert.ok(observations.every(r => !r.approvals && !r.carriesReplacement && !r.hasBody));
        peer = start(["cosign", first, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
      }
      const result = await writer.done;
      if (scenario === "unreachable") {
        assert.equal(result.value.error.code, "WITNESS_UNAVAILABLE", result.stdout);
        assert.equal(result.value.error.context.reason, "UNREACHABLE");
        assert.match(result.value.error.message, /restore.*connection.*retry/i);
        assert.ok(readFileSync(history).equals(original));
        assert.ok(observations.length > 0 && observations.every(r => r.method === "GET" && !r.hasBody && !r.carriesReplacement));
        assert.equal(preparedFiles(h.cosignDir).length, 0);
        return;
      }
      assert.equal(result.code, 0, result.stdout + result.stderr);
      if (peer) assert.equal((await peer.done).code, 0);
      const beforeApproval = observations.filter(r => !r.approvals);
      assert.deepEqual(beforeApproval.map(({ method, path }) => [method, path]), fresh);
      assert.ok(beforeApproval.every(r => !r.hasBody && !r.carriesReplacement));
      const registrations = observations.filter(r => r.method === "POST" && r.path === "/v1/histories");
      assert.equal(registrations.length, 1);
      assert.equal(registrations[0].approvals, threshold);
      assert.equal(registrations[0].carriesReplacement, true);
      assert.equal(JSON.parse(readFileSync(core.witnessStatePathFor(history))).policy.maxUnwitnessedEvents, 83);
      assert.equal(core.replay(events(history)).status, "ACCEPTED");
    } finally {
      if (!writer.finished()) writer.child.kill();
      if (peer && !peer.finished()) peer.child.kill();
      await Promise.all([writer.done, peer?.done]);
    }
  });
}

for (const scenario of ["different verifier", "two configured witnesses", "side-file only", "registration missing", "invalid answer"]) {
  test("sole witness opening boundary: " + scenario, async t => {
    const reads = [];
    const target = await startFakeWitness({ name: "opening-target", seed: 811, observeRequest(method, path, headers, body) {
      reads.push({ method, path, authorized: headers.authorization !== undefined, hasBody: body.length > 0 });
    } });
    t.after(() => target.close());
    const config = { url: target.url, verifierKey: target.verifierKey };
    const witnesses = [config];
    let verifier = target.verifierKey;
    if (scenario === "different verifier" || scenario === "two configured witnesses") {
      const other = await startFakeWitness({ name: "opening-other", seed: 812 });
      t.after(() => other.close());
      if (scenario === "different verifier") verifier = other.verifierKey;
      else witnesses.push({ url: other.url, verifierKey: other.verifierKey });
    }
    const policy = { witnesses, mode: "sync", requireOnOpen: true, cacheMs: 0 };
    const h = await twoOfTwo(t, { versionSet: "2.3", witness: scenario === "side-file only" ? false : policy });
    if (scenario === "side-file only") {
      writeFileSync(core.witnessStatePathFor(h.history), JSON.stringify({
        version: core.WITNESS_STATE_VERSION, policy, witnesses: {}, pending: [],
      }), { mode: 0o600 });
    }
    const reader = core.openHistoryStore(h.history);
    try {
      const status = reader.witnessStatus();
      assert.equal(status.policy.requireOnOpen, true);
      assert.equal(status.policy.witnesses.length, witnesses.length);
      assert.equal(status.bound.some(w => w.url === target.url && w.verifierKey === target.verifierKey), scenario !== "side-file only");
    } finally { reader.close(); }
    const original = readFileSync(h.history);
    if (scenario === "registration missing") {
      assert.equal(target.histories.size, 1);
      target.histories.clear();
    }
    if (scenario === "invalid answer") target.wrongKey();
    reads.length = 0;
    const result = await start(["witness", "add", target.url, "--verifier-key", verifier, "--token", "fixture-only",
      "--require-on-open", "--allow-insecure-http", "--mode", "sync", "--reason", "Review witness configuration",
      "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "2s"]).done;
    assert.equal(result.code, 1, result.stdout);
    if (scenario === "registration missing" || scenario === "invalid answer") {
      const denied = scenario === "registration missing";
      assert.equal(result.value.error.code, denied ? "WITNESS_INVALID_RESPONSE" : "WITNESS_UNAVAILABLE", result.stdout);
      assert.equal(result.value.error.context.reason, denied ? "REGISTRATION_DENIED" : "INVALID_ANSWER");
      assert.ok(reads.some(r => denied ? r.path.startsWith("/v1/histories/") : r.path === "/v1/checkpoint"));
      assert.ok(reads.every(r => r.method === "GET" && !r.hasBody && !r.authorized));
    } else {
      assert.equal(result.value.error.code, "WITNESS_UNAVAILABLE", result.stdout);
      assert.deepEqual(reads, []);
    }
    assert.deepEqual(preparedFiles(h.cosignDir), []);
    assert.deepEqual(readFileSync(h.history), original);
    assert.ok(!core.readDispositionLog(h.history + ".dispositions.jsonl").lines.some(row => row.kind === "witness-registration-armed"));
  });
}

test("sole witness opening boundary: policy reload introduces the proposed destination", async t => {
  const active = await startFakeWitness({ name: "existing-reader", seed: 821 });
  t.after(() => active.close());
  const proposed = await startFakeWitness({ name: "new-reader", seed: 822 });
  t.after(() => proposed.close());
  const current = { url: active.url, verifierKey: active.verifierKey };
  const added = { url: proposed.url, verifierKey: proposed.verifierKey };
  const policy = { witnesses: [current], mode: "sync", requireOnOpen: true, cacheMs: 0 };
  const h = await twoOfTwo(t, { versionSet: "2.3", witness: policy });
  const original = readFileSync(h.history);
  const before = core.openHistoryStore(h.history);
  t.after(() => before.close());
  const initial = before.witnessStatus();
  assert.deepEqual(initial.policy.witnesses.map(w => w.url), [active.url]);
  const activeReads = active.state.requests.length;
  let checked = false;
  // Model a policy reload at the check boundary. Both views use the same signed history.
  const opening = {
    witnessStatus: () => initial,
    checkWitnesses: async () => {
      const after = core.openHistoryStore(h.history, { witness: { ...policy, witnesses: [current, added], quorum: 2 } });
      try {
        assert.ok(after.witnessStatus().policy.witnesses.some(w => w.url === proposed.url));
        await after.checkWitnesses({ force: true });
        checked = true;
      } finally { after.close(); }
    },
  };
  await assert.rejects(core.checkWitnessesBeforeRegistration(opening, proposed.url, proposed.verifierKey),
    e => e.code === "CONTROL_AUTHORIZATION_INVALID" && /policy changed during the opening check/.test(e.message));
  assert.equal(checked, true, "the original witness satisfied the read quorum");
  const existingRequests = active.state.requests.slice(activeReads);
  assert.ok(existingRequests.length > 0 && existingRequests.every(r => r.startsWith("GET ")));
  assert.deepEqual(proposed.state.requests, []);
  assert.deepEqual(readFileSync(h.history), original);
});

test("two owners can ordinarily unbind a responding equal-head witness and approve its replacement configuration", async t => {
  const options = { seed: 814, token: "synthetic-before" };
  const witness = await startFakeWitness(options);
  t.after(() => witness.close());
  const config = { url: witness.url, verifierKey: witness.verifierKey, token: options.token };
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 2 },
    witness: { witnesses: [config], mode: "sync", requireOnOpen: true, cacheMs: 0 } });
  const original = readFileSync(h.history);
  const onDisk = core.witnessStatePathFor(h.history);
  const old = JSON.parse(readFileSync(onDisk));
  assert.equal(old.policy.requireOnOpen, true);
  assert.equal(old.policy.cacheMs, 0);
  const base = events(h.history);
  const common = ["--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "20s"];
  options.token = "synthetic-replacement";
  const add = ["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--token", options.token,
    "--allow-insecure-http", "--mode", "sync", "--require-on-open", "--cache-ms", "0", "--max-unwitnessed", "83", "--reason", "Change witness configuration"];
  const trusted = join(h.dir, "independent.jsonl");
  writeFileSync(trusted, original);
  const loss = await start(["witness", "remove", witness.url, "--accept-loss", "--reason", "Examine availability of the loss path", ...common]).done;
  assert.equal(loss.value.error.context.reason, "NO_LOSS", loss.stdout);
  assert.ok(readFileSync(h.history).equals(original));
  for (const [index, command] of [["remove", ["witness", "remove", witness.url]], ["add", add]]) {
    writeFileSync(trusted, readFileSync(h.history));
    const oldFiles = new Set(preparedFiles(h.cosignDir));
    const calls = witness.state.requests.length;
    const job = start([...command, ...common]);
    let peer;
    try {
      const next = await nextPrepared(h.cosignDir, oldFiles, job);
      if (index === "add") {
        assert.equal(witness.state.requests.length, calls);
        assert.ok(JSON.parse(readFileSync(next)).request);
      }
      peer = start(["cosign", next, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
      const [written, approved] = await Promise.all([job.done, peer.done]);
      assert.equal(written.code, 0, written.stdout + written.stderr);
      assert.equal(approved.code, 0, approved.stdout + approved.stderr);
    } finally {
      if (!job.finished()) job.child.kill();
      if (peer && !peer.finished()) peer.child.kill();
      await Promise.all([job.done, peer?.done]);
    }
  }
  const end = events(h.history);
  assert.deepEqual(end.slice(0, base.length), base);
  assert.deepEqual(end.slice(base.length).map(e => e.type), ["WITNESSES_UNBOUND", "WITNESSES_BOUND", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.ok(core.verifyWitnessReceipt(end.at(-2).data.witnesses[0].registration, [witness.verifierKey]).ok);
  assert.equal(core.replay(end).status, "ACCEPTED");
  const policy = JSON.parse(readFileSync(onDisk)).policy;
  assert.equal(policy.witnesses[0].token, options.token);
  assert.equal(policy.maxUnwitnessedEvents, 83);
  assert.equal(policy.requireOnOpen, true);
});

test("witness disclosure approval requires a human through the exact deadline", async t => {
  const w = await startFakeWitness({ name: "expiry", seed: 748 });
  t.after(() => w.close());
  const expiresAt = Date.now() + 120_000;
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy({ dir, history, domain, o1, o2 }) {
    const pub = ({ keyId, scheme, credential }) => ({ keyId, scheme, credential });
    const attesters = [1, 2].map(i => core.createOwnerKeyFile(join(dir, "attester" + i), "attester:" + i));
    const inspect = core.openHistoryStore(history, { inspect: true, witness: false });
    let historyId;
    try { historyId = inspect.state().eventHistoryHashes[0]; } finally { inspect.close(); }
    const attestations = [o1, o2].map((subject, i) => {
      const body = { version: core.HUMAN_ATTESTATION_VERSION, audience: domain, historyId, subject: pub(subject),
        profile: "phl:ceremony/1", attesterKeyId: attesters[i].keyId, evidenceDigest: "0x" + "ac".repeat(32),
        notBefore: 0, expiresAt: i === 0 ? expiresAt : expiresAt + 600_000 };
      return { ...body, signature: attesters[i].signHashSync(core.humanAttestationHash({ ...body, signature: "" })) };
    });
    return { threshold: 1, humanFloor: "ATTESTED", attesters: attesters.map(pub), attestations };
  } });
  const copy = core.openHistoryStore(h.history, { inspect: true, witness: false });
  t.after(() => copy.close());
  const state = copy.state(), path = "witness add --allow-insecure-http", notice = core.noticeForPath(path);
  const requestedAt = Date.now();
  const intended = { attemptId: "a90514fa-74f5-4c6b-a743-b54595c157b6", requesterKeyId: h.o1.keyId, requestedAt, deadline: expiresAt,
    witness: { url: w.url, verifierKey: w.verifierKey, allowInsecureHttp: true }, changes: {}, allowOffline: false, registrationCredentialPresent: false,
    dispositions: [{ path, intentId: "18".repeat(16), intentAt: requestedAt, reason: "Test attestation expiry", noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text) }] };
  const earlier = { ...intended, deadline: expiresAt - 1 };
  const before = core.prepareWitnessDisclosure(state, earlier);
  core.verifyWitnessDisclosure(state, earlier, before, [await core.approveWitnessDisclosure(state, earlier, before, h.o1)]);
  const boundary = core.prepareWitnessDisclosure(state, intended);
  await assert.rejects(core.approveWitnessDisclosure(state, intended, boundary, h.o1), /ineligible/);
  core.verifyWitnessDisclosure(state, intended, boundary, [await core.approveWitnessDisclosure(state, intended, boundary, h.o2)]);
  assert.equal(w.state.requests.length, 0);
  const source = join(h.dir, "trusted-eligibility.jsonl");
  writeFileSync(source, readFileSync(h.history));
  const job = start(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--allow-insecure-http", "--reason", "Current human through expiry",
    "--mode", "sync", "--cosign-dir", h.cosignDir, "--cosign-timeout", "180s", "--history", h.history]);
  let peer;
  try {
    const file = await nthPrepared(h.cosignDir, 1, job);
    const envelope = JSON.parse(readFileSync(file));
    assert.equal(envelope.requesterProof.keyId, h.o1.keyId);
    assert.equal(envelope.requesterApproval, undefined);
    assert.equal(w.state.requests.length, 0);
    peer = start(["cosign", file, "--key", h.o2File, "--trusted-history", source, "--yes"]);
    // Surface an early signer or writer error without waiting out the attestation window.
    await waitFor("signed disposition and completed registration", () => job.finished() || peer.finished()?.code === 1, job);
    if (peer.finished()) assert.equal(peer.finished().code, 0, peer.finished().stdout);
    const result = await job.done;
    assert.equal(result.code, 0, result.stdout);
    const signed = await peer.done;
    assert.equal(signed.code, 0, signed.stdout);
    assert.deepEqual(signed.value.signedRounds.map(r => r.ordinal), [1, 2]);
    for (const event of events(h.history).slice(-2)) assert.equal(event.data.controlAuthorization.keyId, h.o2.keyId);
  } finally {
    if (peer && !peer.finished()) peer.child.kill();
    if (!job.finished()) job.child.kill();
    await Promise.all([job.done, peer?.done]);
  }
});

for (const scenario of ["registered", "compound", "head advanced", "intent settled", "missing consent", "different destination", "different credential presence", "unknown reply", "receipt conflict"])
  test("approved witness registration dispatch: " + scenario, async t => {
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { WITNESSES_BOUND: 2 } } });
    const before = readFileSync(h.history);
    const trusted = join(h.dir, "independent.jsonl");
    writeFileSync(trusted, before);
    const peer = core.openHistoryStore(trusted, { inspect: true, witness: false });
    const store = core.openHistoryStore(h.history, { witness: false });
    const competing = core.openHistoryStore(h.history, { witness: false, lockTimeoutMs: 0 });
    t.after(() => { peer.close(); store.close(); competing.close(); });
    const log = h.history + ".dispositions.jsonl";
    const token = "fixture-for-approved-registration";
    let dispositions;
    const w = await startFakeWitness({ seed: 752, token, afterRoute(method, path) {
      if (method !== "GET" || path !== "/v1/witness") return;
      competing.withExclusiveWriter(() => {});
      if (scenario === "head advanced") {
        const changed = run(["agent", "create", "concurrent-owner-write", "--history", h.history]);
        assert.equal(changed.code, 0, changed.stdout);
      }
      if (scenario === "intent settled") core.appendOutcome(log, dispositions.at(-1).intentId, "not-applied");
      if (scenario === "receipt conflict") writeFileSync(h.history + ".witness-registration." + dispositions[0].intentId + ".json", "original");
    } });
    t.after(() => w.close());
    const compound = scenario === "compound" || scenario === "intent settled";
    const state = store.state(), paths = ["witness add --allow-insecure-http", ...(compound ? ["witness add --allow-offline"] : [])];
    const options = { "allow-insecure-http": true, "allow-offline": compound, "verifier-key": w.verifierKey, token, quorum: "1" };
    const args = core.recordedArgs(options, [w.url], new Set(Object.keys(options)));
    assert.deepEqual(args.find(a => a.name === "--token"), { name: "--token" });
    dispositions = paths.map(path => {
      const notice = core.noticeForPath(path), reason = "Approve this witness registration";
      const { intentId, line } = core.appendIntent(log, { path, noticeId: notice.noticeId, reason, noticeSha256: core.noticeSha256(notice.text),
        noticeText: notice.text, readOnly: false, args, history: { path: h.history, historyId: state.eventHistoryHashes[0], head: state.head } });
      return { path, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), reason, intentId, intentAt: line.at };
    });
    const witness = { url: w.url, verifierKey: w.verifierKey, allowInsecureHttp: true };
    const input = { attemptId: "4a2aff23-5754-459f-b5ac-f66c432753ac", journalId: core.witnessRegistrationJournalId(h.history, log), requestedAt: Date.now(), deadline: Date.now() + 45_000,
      witness, requesterKeyId: h.o1.keyId, registrationCredentialPresent: true, allowOffline: compound, changes: { quorum: 1 }, dispositions };
    const disclosure = core.prepareWitnessDisclosure(state, input);
    const own = await core.approveWitnessDisclosure(state, input, disclosure, h.o1);
    const other = await core.approveWitnessDisclosure(peer.state(), input, disclosure, h.o2);
    const copiedLog = join(h.dir, "copy-of-open-journal");
    writeFileSync(copiedLog, readFileSync(log));
    await assert.rejects(core.registerApprovedWitness(store, copiedLog, { ...witness, token }, input, disclosure, [own, other], h.o1), /journal/);
    const calls = [];
    const fetch = (url, init) => {
      const armed = core.readDispositionLog(log).lines.filter(l => l.kind === "witness-registration-armed");
      assert.equal(armed.length, 1);
      assert.deepEqual(armed[0].intentIds, dispositions.map(d => d.intentId));
      assert.deepEqual(armed[0].approvals, [own, other]);
      assert.equal(init.redirect, "manual");
      assert.throws(() => competing.withExclusiveWriter(() => {}), e => e.code === "STORE_BUSY");
      calls.push(init.method);
      const reply = globalThis.fetch(url, init);
      if (scenario === "unknown reply" && init.method === "POST") return reply.then(() => { throw new Error("fixture lost reply"); });
      return reply;
    };
    const target = { ...witness, ...(scenario === "different credential presence" ? {} : { token }), fetch,
      ...(scenario === "different destination" ? { url: w.url + "/changed" } : {}) };
    const register = () => core.registerApprovedWitness(store, log, target, input, disclosure, scenario === "missing consent" ? [own] : [own, other], h.o1);
    if (scenario === "registered" || scenario === "compound") {
      const receipt = await register();
      assert.equal(receipt.entry.kind, "REGISTERED");
      assert.deepEqual(calls, ["GET", "POST"]);
      await assert.rejects(register(), /dispatch/);
      assert.deepEqual(calls, ["GET", "POST"]);
      const shown = run(["dispositions", "show", "--history", h.history, "--disposition-log", log]);
      assert.equal(shown.code, 0, shown.stdout);
      const intents = shown.value.logs[0].intents;
      assert.equal(intents.length, paths.length);
      assert.ok(intents.every(i => i.registration.status === "VERIFIED" && i.registration.path === intents[0].registration.path && !i.registration.bound && i.outcome === null));
    } else if (scenario === "unknown reply" || scenario === "receipt conflict") {
      await assert.rejects(register(), error => {
        const evidence = error.detail?.witnessRegistration;
        assert.equal(evidence?.status, scenario === "unknown reply" ? "unknown" : "registered");
        if (evidence.status === "registered") assert.ok(core.verifyWitnessReceipt(evidence.receipt, [w.verifierKey]).ok);
        return true;
      });
      await assert.rejects(register(), /dispatch/);
      assert.deepEqual(calls, ["GET", "POST"]);
      assert.equal(w.state.registrations, 1);
    } else {
      await assert.rejects(register(), /disclosure|dispatch|intent/i);
      assert.deepEqual(calls, scenario === "head advanced" || scenario === "intent settled" ? ["GET"] : []);
      assert.equal(w.state.registrations, 0);
    }
    if (scenario !== "head advanced") assert.deepEqual(readFileSync(h.history), before);
    assert.equal(readFileSync(log, "utf8").includes(token), false);
  });

for (const scenario of ["online", "compound", "offline compound", "offline refused", "unknown registration", "head moved", "receipt conflict", "closed intent", "elapsed after registration"])
  test("single approver witness directory binding: " + scenario, async t => {
    const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1 } });
    const original = readFileSync(h.history);
    const journal = join(h.dir, "operator-log.jsonl");
    const lines = () => readFileSync(journal, "utf8").trim().split("\n").map(s => JSON.parse(s));
    const token = "local-registration-fixture";
    const w = await startFakeWitness({ seed: 778, token, afterRoute(method, path) {
      if (scenario === "elapsed after registration" && method === "GET" && path === "/v1/witness")
        w.onRequest = async () => { await new Promise(resolve => setTimeout(resolve, 2200)); };
      if (method !== "POST" || path !== "/v1/histories") return;
      if (scenario === "head moved") {
        const moved = run(["agent", "create", "parallel-owner", "--history", h.history]);
        assert.equal(moved.code, 0, moved.stdout);
      }
      if (scenario === "closed intent") core.appendOutcome(journal, lines()[0].intentId, "not-applied");
      if (scenario === "receipt conflict") writeFileSync(h.history + ".witness-registration." + lines()[0].intentId + ".json", "existing");
    } });
    t.after(() => w.close());
    w.down = scenario.startsWith("offline");

    if (scenario === "unknown registration") w.state.latestNote = "strip";
    const compound = scenario === "compound" || scenario === "offline compound" || scenario === "unknown registration";
    const args = ["witness", "add", w.url, "--verifier-key", w.verifierKey, "--allow-insecure-http", ...(compound ? ["--allow-offline"] : []),
      "--reason", "Approve the named witness", "--token", token, "--cosign-dir", h.cosignDir, "--cosign-timeout", scenario === "elapsed after registration" ? "2s" : "15s",
      "--disposition-log", journal, "--mode", "sync", "--history", h.history];
    const done = await start(args).done;
    assert.equal(done.stdout.includes(token) || done.stderr.includes(token), false, "registration token appeared in command output");
    const armed = lines().filter(l => l.kind === "witness-registration-armed");
    assert.equal(armed.length, 1, done.stdout + done.stderr);
    assert.equal(armed[0].approvals.length, 1);
    assert.deepEqual(armed[0].intentIds, lines().filter(l => l.kind === "intent").map(l => l.intentId));
    assert.equal(preparedFiles(h.cosignDir).length, 0);
    const all = events(h.history);
    const added = all.slice(original.toString().trim().split("\n").length);
    if (scenario === "online" || scenario === "compound" || scenario === "offline compound") {
      assert.equal(done.code, 0, done.stdout + done.stderr);
      assert.equal(done.value.registered, !w.down);
      assert.deepEqual(added.map(e => e.type), ["WITNESSES_BOUND", ...armed[0].intentIds.map(() => "OVERRIDE_DISPOSITION_RECORDED")]);
      assert.deepEqual(added.slice(1).map(e => e.data.intentId), armed[0].intentIds);
      assert.deepEqual(done.value.dispositionEventIds, added.slice(1).map(e => e.id));
      assert.ok(added.slice(1).every(e => e.data.coveredEventIds[0] === added[0].id));
      assert.equal(core.replay(all).status, "ACCEPTED");
      assert.ok(lines().filter(l => l.kind === "outcome").every(l => l.result === "done"));
      const bound = added[0].data.witnesses[0];
      assert.equal(bound.allowInsecureHttp, true);
      if (w.down) assert.equal(bound.registration, undefined);
      else {
        assert.ok(core.verifyWitnessReceipt(bound.registration, [w.verifierKey]).ok);
        const receipt = JSON.parse(readFileSync(h.history + ".witness-registration." + armed[0].intentId + ".json"));
        assert.deepEqual(bound.registration, receipt.receipt);
        if (scenario === "online") {
          const publicStatus = await start(["witness", "status", "--history", h.history]).done;
          const sync = await start(["witness", "sync", "--history", h.history]).done;
          assert.equal(publicStatus.code, 0);
          assert.equal(sync.code, 0);
          assert.equal((publicStatus.stdout + sync.stdout).includes(token), false);
          assert.equal(JSON.parse(readFileSync(core.witnessStatePathFor(h.history))).policy.witnesses[0].token, token);
          const beforeRepeat = w.state.requests.length;
          const beforeEvents = events(h.history).length;
          const again = await start([...args, "--max-unwitnessed", "83"]).done;
          assert.equal(again.code, 0, again.stdout + again.stderr);
          assert.equal(w.state.requests[beforeRepeat], "GET /v1/witness");
          assert.equal(again.value.status.policy.maxUnwitnessedEvents, 83);
          const rebind = events(h.history).slice(beforeEvents);
          assert.deepEqual(rebind.map(e => e.type), ["WITNESSES_BOUND", "OVERRIDE_DISPOSITION_RECORDED"]);
          assert.equal(rebind[1].data.coveredEventIds[0], rebind[0].id);
          assert.ok(core.verifyWitnessReceipt(rebind[0].data.witnesses[0].registration, [w.verifierKey]).ok);
        }
      }
    } else {
      assert.equal(done.code, 1, done.stdout);
      assert.ok(added.every(e => e.type !== "WITNESSES_BOUND" && e.type !== "OVERRIDE_DISPOSITION_RECORDED"));
      if (scenario !== "head moved") assert.deepEqual(readFileSync(h.history), original);
      if (scenario === "offline refused") assert.equal(done.value.error.code, "WITNESS_UNAVAILABLE");
      else {
        const effect = done.value.error.context.witnessRegistration;
        assert.equal(effect?.status, scenario === "unknown registration" ? "unknown" : "registered", done.stdout);
        assert.equal(effect.bound, false);
        assert.equal(w.state.registrations, 1);
      }
    }
  });

test("MR-456: where the co-sign folder's permissions are not checked (Windows), a co-signer without --trusted-history is told before confirming; with it, or where POSIX modes hold, nothing is added", async (t) => {
  const { cosignFolderNotice, COSIGN_UNCHECKED_FOLDER_NOTICE } = await import("../dist/cosign.js");
  const { ownerOnlyModeEnforced } = await import(new URL("../../core/dist/platform.js", import.meta.url).href);
  // The product's own switch, both ways (a seamed platform: the rule itself).
  assert.equal(cosignFolderNotice(false, { platform: "win32" }), COSIGN_UNCHECKED_FOLDER_NOTICE);
  assert.match(COSIGN_UNCHECKED_FOLDER_NOTICE, /permissions are not checked on this system/);
  assert.match(COSIGN_UNCHECKED_FOLDER_NOTICE, /--trusted-history/);
  assert.equal(cosignFolderNotice(true, { platform: "win32" }), undefined, "with the co-signer's own trusted source: no notice");
  assert.equal(cosignFolderNotice(false, { platform: "linux" }), undefined, "POSIX modes hold: no notice");
  // The real command on this host: a trusted run (entry written outside the folder), then a plain one.
  const h = await twoOfTwo(t);
  const trusted = join(h.dir, "independent-history.jsonl");
  writeFileSync(trusted, readFileSync(h.history), { mode: 0o600 });
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "60s"]);
  const prepared = await nthPrepared(h.cosignDir, 1, job);
  const withTrusted = run(["cosign", prepared, "--key", h.o2File, "--trusted-history", trusted, "--out", join(h.dir, "trusted.entry.json"), "--yes"]);
  assert.equal(withTrusted.code, 0, withTrusted.stdout + withTrusted.stderr);
  assert.equal(withTrusted.stderr.includes(COSIGN_UNCHECKED_FOLDER_NOTICE), false, "with --trusted-history: no notice");
  const plain = cosign(prepared, h.o2File);
  assert.equal(plain.code, 0, plain.stdout + plain.stderr);
  if (ownerOnlyModeEnforced()) assert.equal(plain.stderr.includes(COSIGN_UNCHECKED_FOLDER_NOTICE), false, "POSIX: the plain path is unchanged");
  else assert.equal(plain.stderr.includes(COSIGN_UNCHECKED_FOLDER_NOTICE), true, "Windows: the plain path shows the notice");
  const done = await job.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
});
