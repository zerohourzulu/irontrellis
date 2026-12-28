// verify's anchor tally, receipt by receipt (Astra's finding on d2aa800, Coordinator ruling coordinator-local-anchor-tally):
// a local anchor counts as verified only when the anchor log its receipt names holds the exact entry (entryHash, anchored
// head, owner-signed attestation); a readable log without it is FAILED, an absent or unreadable one NOT CHECKED, and
// --require-anchor fails anything that is not verified. The global anchor-log status no longer decides.
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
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
/** A history with two local anchors (positions differ: an agent is created between them). */
const twoAnchors = async (t, secondArgs = []) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-tally-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: anchored history without a next key"], env));
  ok(await json(["anchor"], env));
  ok(await json(["agent", "create", "test-agent-1"], env));
  ok(await json(["anchor", ...secondArgs], env));
  return { dir, history, env, log: `${history}.anchors` };
};
const summary = (r) => r.value.anchorSummary;
const notesWith = (r, code) => r.value.notes.filter((n) => n.startsWith(`${code}:`));
const failuresWith = (r, code) => r.value.failures.filter((f) => f.startsWith(`${code}:`));
/** verify failed (exit 1, VERIFICATION_FAILED) with exactly `n` LOCAL_ANCHOR_ENTRY_MISSING failures naming --anchors-file. */
const entryMissing = (r, n) => {
  assert.equal(r.code, 1, r.stdout);
  assert.equal(r.value.error.code, "VERIFICATION_FAILED", r.stdout);
  const found = failuresWith(r, "LOCAL_ANCHOR_ENTRY_MISSING");
  assert.equal(found.length, n, JSON.stringify(r.value.failures));
  for (const f of found) assert.match(f, /^LOCAL_ANCHOR_ENTRY_MISSING: the local anchor at position \d+: no consulted anchor log holds an entry with the receipt's hash 0x[0-9a-f]{64} \(the anchor at position \d+; the receipt names "[^"]+"\); if that log was archived \(after an accepted rollback\), pass the archived copy with --anchors-file$/);
};

test("all present: two local anchors in one log are 2 verified; --require-anchor passes", async (t) => {
  const { env } = await twoAnchors(t);
  const r = await json(["verify"], env);
  ok(r);
  assert.deepEqual(summary(r), { verified: 2, notChecked: 0, failed: 0 });
  assert.match((await run(["verify"], env)).stdout, /^  anchors: 2 verified, 0 not checked, 0 failed$/m);
  ok(await json(["verify", "--require-anchor"], env));
});

test("Astra's control, no recovery: the first log entry deleted, the newest kept: verify fails (LOCAL_ANCHOR_ENTRY_MISSING, exit 1); 1 verified, 1 failed", async (t) => {
  const { env, log } = await twoAnchors(t);
  const lines = readFileSync(log, "utf8").split("\n");
  writeFileSync(log, lines.slice(1).join("\n"));
  const r = await json(["verify"], env);
  assert.equal(r.value.report.anchorLogStatus, "OK", "the global status alone still says OK");
  assert.deepEqual(summary(r), { verified: 1, notChecked: 0, failed: 1 });
  entryMissing(r, 1);
  const required = await json(["verify", "--require-anchor"], env);
  assert.equal(required.code, 1, required.stdout);
  assert.ok(required.value.failures.includes("ANCHOR_REQUIRED: --require-anchor: 1 of 2 anchors are not verified (0 not checked, 1 failed)"), required.stdout);
});

test("two logs: one anchor each; the second log emptied is 1 failed; the first log removed is not checked (and ANCHOR_LOG_MISSING, as before)", async (t) => {
  const dir0 = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-tally-b-")));
  t.after(() => rmSync(dir0, { recursive: true, force: true, maxRetries: 10 }));
  const other = join(dir0, "b.anchors");
  const { env, log } = await twoAnchors(t, ["--anchors-file", other]);
  const both = await json(["verify", "--anchors-file", other], env);
  ok(both);
  assert.deepEqual(summary(both), { verified: 2, notChecked: 0, failed: 0 });
  // Without the second log consulted: its anchor is not checked (and verify fails ANCHOR_LOG_MISSING, as in rc.2.3).
  const without = await json(["verify"], env);
  assert.deepEqual(summary(without), { verified: 1, notChecked: 1, failed: 0 });
  assert.match(notesWith(without, "LOCAL_ANCHOR_LOG_ABSENT")[0] ?? "", /^LOCAL_ANCHOR_LOG_ABSENT: the local anchor at position \d+: no anchor log named "b\.anchors" exists among those consulted, and no given anchor log holds the entry/);
  // The second log readable but emptied: its anchor fails.
  writeFileSync(other, "");
  const emptied = await json(["verify", "--anchors-file", other], env);
  assert.deepEqual(summary(emptied), { verified: 1, notChecked: 0, failed: 1 });
  entryMissing(emptied, 1);
  // The first log removed: its anchor is not checked; verify already fails (ANCHOR_LOG_MISSING).
  rmSync(log);
  const removed = await json(["verify", "--anchors-file", other], env);
  assert.equal(removed.code, 1);
  assert.match(removed.value.failures.join("\n"), /^ANCHOR_LOG_MISSING: /m);
  assert.deepEqual(summary(removed), { verified: 0, notChecked: 1, failed: 1 });
});

test("an unrelated valid head substituted into the log (the newest entry written over the first): 1 verified, 1 failed", async (t) => {
  const { env, log } = await twoAnchors(t);
  const lines = readFileSync(log, "utf8").split("\n");
  writeFileSync(log, [lines[1], lines[1], ""].join("\n"));
  const r = await json(["verify"], env);
  assert.equal(r.value.report.anchorLogStatus, "OK", "every head the log holds is still a valid owner-signed prefix");
  assert.deepEqual(summary(r), { verified: 1, notChecked: 0, failed: 1 });
  entryMissing(r, 1);
  const required = await json(["verify", "--require-anchor"], env);
  assert.equal(required.code, 1);
  assert.ok(required.value.failures.includes("ANCHOR_REQUIRED: --require-anchor: 1 of 2 anchors are not verified (0 not checked, 1 failed)"));
});

test("the documented recovery plus a new anchor: fails without the archived log; all verified with it; --accept-missing-anchor-entries makes them not checked (said), and --require-anchor still fails", async (t) => {
  const { dir, env, log } = await twoAnchors(t);
  // Recovery (OPERATOR.md): keep the obsolete anchor log aside; the next anchor starts a fresh log of the same name.
  mkdirSync(join(dir, "archive"));
  const archived = join(dir, "archive", "h.jsonl.anchors");
  renameSync(log, archived);
  ok(await json(["anchor"], env), "a third anchor starts a fresh log of the same name");
  const fresh = await json(["verify"], env);
  assert.deepEqual(summary(fresh), { verified: 1, notChecked: 0, failed: 2 });
  entryMissing(fresh, 2);
  const withArchive = await json(["verify", "--anchors-file", archived], env);
  ok(withArchive);
  assert.deepEqual(summary(withArchive), { verified: 3, notChecked: 0, failed: 0 });
  // The operator's explicit choice on this run: not checked, echoed; nothing is stored (the next plain verify fails again).
  const accepted = await json(["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked"], env);
  ok(accepted);
  assert.deepEqual(summary(accepted), { verified: 1, notChecked: 2, failed: 0 });
  assert.deepEqual(accepted.value.acceptMissingAnchorEntries, { given: true, accepted: 2 });
  assert.equal(notesWith(accepted, "LOCAL_ANCHOR_ENTRY_NOT_CHECKED").length, 2);
  assert.match(notesWith(accepted, "LOCAL_ANCHOR_ENTRY_NOT_CHECKED")[0], /^LOCAL_ANCHOR_ENTRY_NOT_CHECKED: the local anchor at position \d+: --accept-missing-anchor-entries was given on this run, so the missing entry is not checked \(the operator's choice; nothing is stored\): /);
  const acceptedHuman = await run(["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked"], env);
  assert.match(acceptedHuman.stdout, /^  --accept-missing-anchor-entries: you chose, on this run, to count 2 local anchors whose log entry is missing as not checked \(nothing is stored\)$/m);
  assert.match(acceptedHuman.stdout, /^  anchors: 1 verified, 2 not checked, 0 failed$/m);
  assert.match(acceptedHuman.stdout, /LOCAL_ANCHOR_ENTRY_NOT_CHECKED: the local anchor at position \d+: --accept-missing-anchor-entries was given on this run/);
  entryMissing(await json(["verify"], env), 2);
  const acceptedRequired = await json(["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked", "--require-anchor"], env);
  assert.equal(acceptedRequired.code, 1, acceptedRequired.stdout);
  assert.ok(acceptedRequired.value.failures.includes("ANCHOR_REQUIRED: --require-anchor: 2 of 3 anchors are not verified (2 not checked, 0 failed)"), acceptedRequired.stdout);
});

// Astra's scope controls: --accept-missing-anchor-entries covers only entries that are truly missing.
test("--accept-missing-anchor-entries does not cover an unreadable or malformed log", async (t) => {
  const { env, log } = await twoAnchors(t);
  writeFileSync(log, '{"not":"an anchor log entry"}\n');
  const r = await json(["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked"], env);
  assert.equal(r.code, 1, r.stdout);
  assert.match(JSON.stringify(r.value), /ANCHOR_LOG_UNREADABLE/);
  writeFileSync(log, "{");
  const torn = await json(["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked"], env);
  assert.equal(torn.code, 1, torn.stdout);
  assert.match(JSON.stringify(torn.value), /ANCHOR_LOG_UNREADABLE/);
});

test("--accept-missing-anchor-entries does not cover a wrong-owner attestation in the log", async (t) => {
  const { env, log } = await twoAnchors(t);
  const other = await twoAnchors(t);
  appendFileSync(log, readFileSync(other.log, "utf8").split("\n")[0] + "\n");
  const r = await json(["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked"], env);
  assert.equal(r.code, 1, r.stdout);
  assert.match(r.value.failures.join("\n"), /^ANCHOR_LOG_INVALID: /m);
});

test("--accept-missing-anchor-entries does not cover an entry present but different (another hash for the same head): LOCAL_ANCHOR_ENTRY_MISMATCH", async (t) => {
  const { env, log } = await twoAnchors(t);
  const lines = readFileSync(log, "utf8").split("\n");
  const first = JSON.parse(lines[0]);
  first.receivedAt += 1;
  lines[0] = JSON.stringify(first);
  writeFileSync(log, lines.join("\n"));
  for (const args of [["verify"], ["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked"]]) {
    const r = await json(args, env);
    assert.equal(r.code, 1, r.stdout);
    assert.equal(r.value.report.anchorLogStatus, "OK", "the changed entry is still a valid owner-signed prefix");
    assert.equal(failuresWith(r, "LOCAL_ANCHOR_ENTRY_MISMATCH").length, 1, JSON.stringify(r.value.failures));
    assert.match(failuresWith(r, "LOCAL_ANCHOR_ENTRY_MISMATCH")[0], /^LOCAL_ANCHOR_ENTRY_MISMATCH: the local anchor at position \d+: \S+h\.jsonl\.anchors holds an entry for the anchored head at position \d+, but not the one the receipt names \(hash 0x[0-9a-f]{64}\): the entry was changed or replaced$/);
    assert.deepEqual(summary(r), { verified: 1, notChecked: 0, failed: 1 });
  }
});

test("--accept-missing-anchor-entries does not cover rollback evidence (the log holds a head the file lacks)", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-tally-rb-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: anchored history without a next key"], env));
  ok(await json(["anchor"], env));
  copyFileSync(history, join(dir, "saved.jsonl"));
  copyFileSync(`${history}.head`, join(dir, "saved.head"));
  ok(await json(["agent", "create", "test-agent-1"], env));
  ok(await json(["anchor"], env));
  copyFileSync(join(dir, "saved.jsonl"), history);
  copyFileSync(join(dir, "saved.head"), `${history}.head`);
  const r = await json(["verify", "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked"], env);
  assert.equal(r.code, 1, r.stdout);
  assert.match(JSON.stringify(r.value), /ANCHOR_LOG_ROLLBACK|ROLLBACK_DETECTED/);
});

test("an archived log passed with --anchors-file counts only on the exact entry: the same file name holding another valid head does not", async (t) => {
  const { dir, env, log } = await twoAnchors(t);
  const lines = readFileSync(log, "utf8").split("\n");
  mkdirSync(join(dir, "other"));
  const decoy = join(dir, "other", "h.jsonl.anchors");
  writeFileSync(decoy, `${lines[1]}\n`);
  writeFileSync(log, `${lines[1]}\n`);
  const r = await json(["verify", "--anchors-file", decoy], env);
  assert.deepEqual(summary(r), { verified: 1, notChecked: 0, failed: 1 });
  entryMissing(r, 1);
  // --require-anchor fails even though the other anchor is valid (and with the flag too).
  const required = await json(["verify", "--anchors-file", decoy, "--accept-missing-anchor-entries", "--reason", "test: count missing local anchor entries as not checked", "--require-anchor"], env);
  assert.equal(required.code, 1, required.stdout);
  assert.ok(required.value.failures.includes("ANCHOR_REQUIRED: --require-anchor: 1 of 2 anchors are not verified (1 not checked, 0 failed)"), required.stdout);
});

// Astra on rc3p-37: an explicitly given --anchors-file is matched by the exact verified entry, whatever its file name.
test("a renamed archive given with --anchors-file: the exact entry verifies; a different valid head does not; another owner's log is refused", async (t) => {
  const { dir, env, log } = await twoAnchors(t);
  const lines = readFileSync(log, "utf8").split("\n");
  // The documented recovery, with the archive renamed.
  const renamed = join(dir, "h.jsonl.anchors.bak");
  renameSync(log, renamed);
  ok(await json(["anchor"], env), "a fresh log of the default name");
  const r = await json(["verify", "--anchors-file", renamed], env);
  ok(r);
  assert.deepEqual(summary(r), { verified: 3, notChecked: 0, failed: 0 });
  // A renamed file holding only another valid head of this history (the second anchor's exact entry): that anchor
  // verifies from it, and the first anchor's entry is still missing (it is not satisfied by the other head).
  const other = join(dir, "other.old");
  writeFileSync(other, `${lines[1]}\n`);
  const wrong = await json(["verify", "--anchors-file", other], env);
  assert.deepEqual(summary(wrong), { verified: 2, notChecked: 0, failed: 1 });
  entryMissing(wrong, 1);
  // A renamed file from another owner's history: refused (ANCHOR_LOG_INVALID), and it verifies nothing here.
  const stranger = await twoAnchors(t);
  const foreign = join(dir, "foreign.anchors.bak");
  copyFileSync(stranger.log, foreign);
  const refused = await json(["verify", "--anchors-file", foreign], env);
  assert.equal(refused.code, 1, refused.stdout);
  assert.match(refused.value.failures.join("\n"), /^ANCHOR_LOG_INVALID: /m);
  assert.deepEqual(summary(refused), { verified: 1, notChecked: 0, failed: 2 });
});

// Astra on rc3p-38: the default log archived by renaming and no fresh default log yet. ANCHOR_LOG_MISSING must not fire
// when every receipt naming the default log matched an exact, owner-verified entry in an explicit --anchors-file.
test("renamed archive, no default log: all receipts matched is exit 0; one missing is exit 1; nothing given is ANCHOR_LOG_MISSING as before", async (t) => {
  const { dir, env, log } = await twoAnchors(t);
  const renamed = join(dir, "h.jsonl.anchors.bak");
  renameSync(log, renamed);
  const matched = await json(["verify", "--anchors-file", renamed], env);
  ok(matched);
  assert.deepEqual(summary(matched), { verified: 2, notChecked: 0, failed: 0 });
  assert.equal(matched.value.failures.length, 0, JSON.stringify(matched.value.failures));
  assert.match(matched.value.notes.join("\n"), /^ANCHOR_LOG_RENAMED: no anchor log named "h\.jsonl\.anchors" was found, but every one of the 2 anchors that name it matches an exact owner-signed entry in a given anchor log$/m);
  // One receipt's entry missing from the archive: ANCHOR_LOG_MISSING stays (exit 1), and that anchor is not verified.
  const lines = readFileSync(renamed, "utf8").split("\n");
  const partial = join(dir, "partial.bak");
  writeFileSync(partial, `${lines[1]}\n`);
  const missing = await json(["verify", "--anchors-file", partial], env);
  assert.equal(missing.code, 1, missing.stdout);
  assert.match(missing.value.failures.join("\n"), /^ANCHOR_LOG_MISSING: the history records anchors in the local anchor log "h\.jsonl\.anchors"/m);
  assert.deepEqual(summary(missing), { verified: 1, notChecked: 1, failed: 0 });
  // No default log and nothing given: ANCHOR_LOG_MISSING as today.
  const none = await json(["verify"], env);
  assert.equal(none.code, 1, none.stdout);
  assert.match(none.value.failures.join("\n"), /^ANCHOR_LOG_MISSING: /m);
  assert.deepEqual(summary(none), { verified: 0, notChecked: 2, failed: 0 });
});

test("plain anchor checks the owner's recording threshold before selecting a target", async t => {
  const core = await import("@ramex-labs/irontrellis");
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-plain-anchor-policy-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl"), co = core.generateKeyPair("ed25519", "owner:2");
  const owner = await core.createLocalOwner({ historyFile: history, owner: "operations", controller: "operator",
    domain: core.createLocalDomain(), now: Date.now, witness: false,
    coOwnerKeys: [{ keyId: co.keyId, scheme: co.scheme, credential: co.credential }] });
  try { await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } }); }
  finally { owner.close(); }
  const before = readFileSync(history), pin = readFileSync(history + ".head");
  const approvals = join(dir, "approvals");
  mkdirSync(approvals, { mode: 0o700 });
  // The default invocation also checks that the refusal precedes validation of an unusable target.
  for (const [options, target] of [
    [[], join(history, "unused-log")],
    [["--kind", "local", "--cosign-dir", approvals], join(dir, "unused-log")],
  ]) {
    const reply = await json(["anchor", ...options, "--anchors-file", target, "--history", history]);
    assert.equal(reply.code, 1, reply.stdout);
    const error = reply.value.error;
    assert.equal(error.code, "CONTROL_AUTHORIZATION_INVALID");
    assert.equal(error.context.reason, "ANCHOR_SIGNATURES_REQUIRED");
    assert.equal(error.context.required, 2);
    assert.match(error.message, /local anchoring in this release supports only one owner signature, even with --cosign-dir/i);
    assert.deepEqual(readFileSync(history), before);
    assert.deepEqual(readFileSync(history + ".head"), pin);
    assert.equal(existsSync(target), false);
    assert.deepEqual(readdirSync(approvals), []);
  }
  const { fakeRekorV2 } = await import("../../core/test/helpers/fake-rekor.mjs");
  const { serve, pemOf } = await import("./support/rekor-fixture.mjs");
  const log = fakeRekorV2(), url = await serve(t, log), key = join(dir, "log.pem");
  writeFileSync(key, pemOf(log));
  const reply = await json(["anchor", "--kind", "rekor", "--url", url, "--log-origin", log.log.origin,
    "--log-key", key, "--history", history, "--cosign-dir", approvals]);
  assert.equal(reply.value.error.context.reason, "ANCHOR_SIGNATURES_REQUIRED");
  assert.match(reply.value.error.message, /plain loopback Rekor anchoring.*only one owner signature, even with --cosign-dir/i);
  assert.equal(log.requests.length, 0);
  assert.deepEqual(readFileSync(history), before);

});

for (const kind of ["AGENT", "stale"]) {
  test(`plain anchor refuses a ${kind} key before creating a target entry`, async t => {
    const core = await import("@ramex-labs/irontrellis");
    const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-anchor-key-")));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const history = join(dir, "history.jsonl"), other = join(dir, "other-key");
    const key = core.createOwnerKeyFile(other, "owner:other");
    const owner = await core.createLocalOwner({ historyFile: history, owner: "operations", controller: "operator", domain: core.createLocalDomain(), now: Date.now, witness: false,
      ...(kind === "AGENT" ? { coOwnerKeys: [{ keyId: key.keyId, scheme: key.scheme, credential: key.credential }],
        ownerPolicy: { threshold: 1, keyClasses: { [key.keyId]: "AGENT" } } } : {}) });
    owner.close();
    copyFileSync(other, core.ownerKeyPathFor(history));
    const before = readFileSync(history), target = join(dir, "local-anchors");
    const reply = await json(["anchor", "--anchors-file", target, "--history", history]);
    assert.equal(existsSync(target), false, "the target stays untouched");
    assert.deepEqual(readFileSync(history), before);
    assert.equal(reply.value.error.context.reason, "ANCHOR_SIGNER_INELIGIBLE");
  });
}

/** Copies the history with its pin and anchor log, as a backup taken now. */
const backup = (dir, history, name) => {
  const folder = join(dir, name), file = join(folder, "h.jsonl");
  mkdirSync(folder, { mode: 0o700 });
  for (const suffix of ["", ".head", ".anchors"]) if (existsSync(history + suffix)) copyFileSync(history + suffix, file + suffix);
  return { IRONTRELLIS_HISTORY: file };
};

test("verify's closing words: an anchor helps only a reader who holds a later one than the file; an older copy passes by itself and fails against the later anchor log", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-tally-c-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: anchored history without a next key"], env));
  const old = backup(dir, history, "old");
  ok(await json(["agent", "create", "test-agent-1"], env));
  ok(await json(["anchor"], env));
  const alone = await run(["verify"], old);
  ok(alone, "the older copy is flawless by itself, although the head was anchored later");
  assert.match(alone.stdout, /not that it is the latest copy\. To learn of a newer copy, ask a remote witness \(irontrellis witness add binds one\); an anchor helps only a reader who holds a later one than this file does\.$/m);
  assert.doesNotMatch(alone.stdout, /or anchor the head/);
  const held = await json(["verify", "--anchors-file", `${history}.anchors`], old);
  assert.equal(held.code, 1, held.stdout);
  assert.equal(held.value.error.code, "ROLLBACK_DETECTED", held.stdout);
});

test("--require-anchor judges the anchors in the file: an older copy passes with its older ones, and the option's help says so", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-tally-d-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: anchored history without a next key"], env));
  ok(await json(["anchor"], env));
  const old = backup(dir, history, "old");
  ok(await json(["agent", "create", "test-agent-1"], env));
  ok(await json(["anchor"], env));
  // What passes is unchanged: the older copy holds one anchor, and that one is verified.
  const copy = await json(["verify", "--require-anchor"], old);
  ok(copy);
  assert.deepEqual(summary(copy), { verified: 1, notChecked: 0, failed: 0 });
  // A later anchor log that the reader kept elsewhere shows it.
  const held = await json(["verify", "--require-anchor", "--anchors-file", `${history}.anchors`], old);
  assert.equal(held.code, 1, held.stdout);
  assert.equal(held.value.error.code, "ROLLBACK_DETECTED", held.stdout);
  const help = (await run(["verify", "--help"])).stdout.replace(/\s+/g, " ");
  assert.match(help, /none failed and none left not checked\. Only the anchors in this file count: an older copy passes with its older ones, so this does not show that the file is the latest copy/);
});
