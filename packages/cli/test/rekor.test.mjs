// `anchor --kind rekor` and `anchor verify` (docs/reference/anchoring-rekor.md). Offline: the CLI talks to an in-process Rekor v2
// log served on 127.0.0.1. Live: against a LOCAL rekor-tiles server only, when REKOR_LOCAL_URL, REKOR_LOCAL_LOG_PUB and
// REKOR_LOCAL_ORIGIN are set (the CLI refuses non-loopback hosts unless --allow-remote, so nothing public is reached).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { createServer } from "node:http";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { fakeRekorV2, fakeWitness } from "../../core/test/helpers/fake-rekor.mjs";
import { fakeTsa } from "../../core/test/helpers/fake-tsa.mjs";
import { tracked } from "./support/tmp.mjs";
import { printedAnchorCompletion } from "./support/anchor-advice.mjs";
import { expectedWord, runPrinted } from "./support/printed-command.mjs";
import { ownerOnlyModeEnforced } from "@ramex-labs/irontrellis/platform";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");

/** MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command). */
const run = (args, env = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", ...env } })
  .then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
const json = async (args, env) => {
  const r = await run([...args, "--json"], env);
  let value;
  try { value = JSON.parse(r.stdout); } catch (error) { assert.fail(`not one JSON document (${error.message}):\n${r.stdout}\n${r.stderr}`); }
  return { ...r, value };
};
const ok = (r, message) => assert.equal(r.code, 0, `${message ?? "expected exit 0"}\n${r.stdout}\n${r.stderr}`);
/**
 * MR-464 (Windows pass 1): owner-only (0600) where POSIX modes mean something (core's ownerOnlyModeEnforced). On Windows stat's
 * mode is synthesised (0666 for any writable file) and the product checks none there (the ACL, docs/PLATFORMS.md §3): the premise
 * is asserted, and the file is there.
 */
const assertOwnerOnly = (path) => {
  if (ownerOnlyModeEnforced()) { assert.equal(statSync(path).mode & 0o777, 0o600, path); return; }
  assert.equal(process.platform, "win32", "only Windows skips the mode"); assert.ok(statSync(path).isFile(), path);
};
const tempDir = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-rekor-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};

import { serve, pemOf } from "./support/rekor-fixture.mjs";

for (const legacy of [false, true]) test(legacy ? "fresh anchor after a legacy disposition import preserves the original receipt" : "anchor --allow-remote: the log accepted the attestation, then the local append failed: the intent stays open, never not-applied (Astra G3 R2 item 5)", { skip: process.getuid?.() === 0 ? "runs as root, which ignores the history's mode 0444 (the local append would not fail): proven by the non-root runs" : false }, async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const log = fakeRekorV2({ origin: "rekor-partial.irontrellis.test" });
  const url = await serve(t, log);
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin, "--allow-remote", "--reason", "test: a log on this machine, named as remote"];
  const lines = () => readFileSync(`${history}.dispositions.jsonl`, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  // The history cannot be appended to: the submission to the log succeeds first, the local append then fails.
  chmodSync(history, 0o444);
  let failed;
  try { failed = await json(args, env); } finally { chmodSync(history, 0o644); }
  assert.notEqual(failed.code, 0, failed.stdout);
  assert.match(failed.stderr, /The override failed after it partly took effect \(the head attestation was submitted to /);
  const intent = lines().filter((l) => l.kind === "intent").at(-1);
  assert.equal(intent.path, "anchor --allow-remote");
  assert.deepEqual(lines().filter((l) => l.kind === "outcome" && l.intentId === intent.intentId), [], "no outcome: the intent stays open for reconcile");
  const completeArgs = ["anchor", "--complete", intent.intentId];
  const evidencePath = `${history}.anchor-receipt.${intent.intentId}.json`;
  assertOwnerOnly(evidencePath);
  const original = readFileSync(evidencePath);
  if (legacy) {
    // Build a history written by the prior SDK, using the owner's real signed import.
    const core = await import("@ramex-labs/irontrellis");
    const store = core.openHistoryStore(history, { inspect: true, witness: false });
    const state = store.state();
    store.close();
    const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(history));
    const view = core.readDispositionLog(history + ".dispositions.jsonl");
    const imports = core.logImports(view, state.eventHistoryHashes[0], id => state.overrideDispositions.has(id),
      id => id === signer.keyId ? signer.credential : undefined).imports;
    assert.ok(imports.some(i => i.intentId === intent.intentId));
    const owner = core.openLocalOwner({ historyFile: history, domain: state.genesis.domain, owner: state.events[1].data.principalId, controller: state.events[1].data.principalId, now: Date.now });
    try { await owner.importDispositions(imports.map(i => i.data)); } finally { owner.close(); }
    ok(await json(args, env));
    assert.deepEqual(readFileSync(evidencePath), original);
    return;
  }
  ok(await json(["verify", "--no-remote", "--reason", "offline history inspection"], env));
  const preview = await json(["dispositions", "record", "--dry-run"], env);
  ok(preview);
  assert.deepEqual(preview.value.imports.map(i => i.path), ["verify --no-remote"]);
  const recorded = await json(["dispositions", "record", "--reviewed-head", preview.value.reviewToken], env);
  ok(recorded);
  assert.deepEqual(recorded.value.recorded.map(i => i.path), ["verify --no-remote"]);
  for (const result of [preview, recorded]) {
    assert.deepEqual(result.value.skipped.map(i => i.intentId), [intent.intentId]);
    assert.ok(result.value.skipped[0].advice.includes("anchor --complete " + intent.intentId));
    assert.ok(result.value.skipped[0].advice.includes("anchor --abandon " + intent.intentId));
  }
  assert.deepEqual(readFileSync(evidencePath), original);
  assert.match(failed.stderr, /anchor --complete/);
  assert.doesNotMatch(failed.stderr, /dispositions record/);
  const evidence = JSON.parse(original);
  evidence.packet.receipt.url += "/different";
  writeFileSync(evidencePath, JSON.stringify(evidence));
  const afterSubmit = log.requests.length;
  const shown = await json(["dispositions", "show"], env);
  ok(shown);
  assert.equal(shown.value.logs.flatMap(l => l.intents).find(i => i.intentId === intent.intentId).anchorReceipt.status, "INVALID");
  assert.notEqual((await json(completeArgs, env)).code, 0);
  assert.equal(log.requests.length, afterSubmit);
  writeFileSync(evidencePath, original);
  // Move the local head while the original remote receipt remains pending.
  ok(await json(["anchor"], env));
  const originalLog = history + ".dispositions.jsonl", copyLog = join(dir, "journal-copy");
  writeFileSync(copyLog, readFileSync(originalLog));
  assert.notEqual((await json([...completeArgs, "--disposition-log", copyLog], env)).code, 0);
  const ready = await json(["dispositions", "show"], env);
  ok(ready);
  assert.equal(ready.value.logs.flatMap(l => l.intents).find(i => i.intentId === intent.intentId).anchorReceipt.status, "VERIFIED");
  const completed = await json(completeArgs, env);
  ok(completed);
  assert.equal(completed.value.completedFromReceipt, true);
  assert.equal(completed.value.rekor.logIndex, 2);
  assert.ok(completed.value.head.position > completed.value.anchoredHead.position + 1);
  assert.deepEqual(completed.value.dispositionEventIds, [`event:disposition:${intent.intentId}`]);
  assert.equal(lines().filter(l => l.kind === "outcome" && l.intentId === intent.intentId).length, 1);
  const bytes = readFileSync(history);
  ok(await json(completeArgs, env));
  assert.deepEqual(readFileSync(history), bytes);
  assert.equal(log.requests.length, afterSubmit, "both completions used the original response offline");
  const next = await json(args, env);
  ok(next);
  assert.equal(next.value.rekor.logIndex, 3, "only a new submission creates another entry");
});

test("a refused connection closes the attempt and one corrected command submits", async t => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test connection failure"], env));
  const log = fakeRekorV2(), key = join(dir, "log.pem"), good = await serve(t, log);
  writeFileSync(key, pemOf(log));
  const closed = createServer();
  await new Promise(resolve => closed.listen(0, "127.0.0.1", resolve));
  const bad = "http://127.0.0.1:" + closed.address().port;
  await new Promise(resolve => closed.close(resolve));
  const args = url => ["anchor", "--kind", "rekor", "--url", url, "--log-key", key, "--log-origin", log.log.origin,
    "--allow-remote", "--reason", "test delivery"];
  const failed = await json(args(bad), env);
  assert.equal(failed.value?.error?.context?.externalOutcome, "not-delivered", failed.stdout);
  assert.match(failed.stdout, /not delivered and the attempt is closed/);
  assert.doesNotMatch(failed.stdout + failed.stderr, /uncertain|may already be public/i);
  ok(await json(args(good), env));
  assert.equal(log.requests.length, 1);
});

for (const [status, body, conflict, headers] of [
  [400, '{"code":3,"message":"invalid argument"}'], [408, ""], [429, "rate limited"], [499, "client closed"], [503, ""],
  [409, '{"code":6,"message":"already exists"}', true], [409, "proxy error"], [409, '{"code":6,"message":"relayed conflict"}', false, { via: "test-proxy" }], [409, '{"code":10,"message":"aborted"}'],
]) test(`Rekor POST HTTP ${status} with ${body || "empty body"} has specific recovery`, async t => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test log answer"], env));
  const log = fakeRekorV2(), key = join(dir, "log.pem");
  writeFileSync(key, pemOf(log));
  let calls = 0;
  const url = await serve(t, { fetch: async () => { calls++; return new Response(body, { status, headers: { "content-type": "application/json", ...headers } }); } });
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", key, "--log-origin", log.log.origin,
    "--allow-remote", "--reason", "test response"];
  const failed = await json(args, env), attempt = failed.value.error.context.attempt;
  const blocked = await json(args, env);
  assert.equal(blocked.value.error.code, "ANCHOR_ATTEMPT_PENDING");
  assert.equal(calls, 1);
  if (conflict) {
    for (const r of [failed, blocked]) assert.ok(r.value.error.message.includes("entry may already exist"));
  } else {
    assert.match(failed.value.error.message, /delivery is uncertain/i);
    for (const r of [failed, blocked]) assert.match(r.value.error.message, /entry may already be public/i);
    const abandoned = await json(["anchor", "--abandon", attempt, "--reason", "closing local recovery"], env);
    ok(abandoned);
    assert.equal(abandoned.value.externalOutcome, "unknown");
  }

});

for (const foreign of [false, true]) test(`owner records a lost dispatch journal and preserves the publication warning across retry (foreign writer: ${foreign})`, async t => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test journal loss"], env));
  const log = fakeRekorV2(), key = join(dir, "log.pem"), journal = join(dir, "dispatch");
  writeFileSync(key, pemOf(log));
  let calls = 0;
  const url = await serve(t, { fetch: async (...args) => {
    const reply = await log.fetch(...args);
    return ++calls === 1 ? new Response("lost reply", { status: 503 }) : reply;
  } });
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", key, "--log-origin", log.log.origin,
    "--disposition-log", journal, "--allow-remote", "--reason", "test loss"];
  const first = await json(args, env), attempt = first.value.error.context.attempt;
  const close = ["anchor", "--abandon", attempt, "--lost-journal", "--reason", "operator confirmed loss", "--disposition-log", journal];
  assert.notEqual((await json(close, env)).code, 0, "an intact dispatch has ordinary recovery");
  renameSync(journal, journal + ".backup");
  const blocked = await json(args, env);
  assert.match(blocked.value.error.message, /lost-journal.*may already be public/);
  assert.equal(calls, 1);
  if (foreign) {
    const file = history + ".anchor-pending.json", pointer = JSON.parse(readFileSync(file));
    pointer.writer.host = "retired-test-host.invalid";
    writeFileSync(file, JSON.stringify(pointer));
    const missing = await json(close, env);
    assert.equal(missing.value.error.code, "ANCHOR_WRITER_CONFIRMATION_REQUIRED");
    assert.ok(missing.value.error.message.includes("--writer-gone"));
    close.push("--writer-gone");
  }
  const closed = await json(close, env);
  ok(closed);
  assert.match(closed.value.warning, /may already be public/);
  const evidence = history + ".anchor-abandoned." + attempt + ".json", original = readFileSync(evidence);
  ok(await json(close, env));
  assert.deepEqual(readFileSync(evidence), original);
  const changed = JSON.parse(original);
  if (foreign) { assert.equal(changed.writerGone, true); delete changed.writerGone; }
  else changed.reason = "changed";
  writeFileSync(evidence, JSON.stringify(changed));
  assert.notEqual((await json(args, env)).code, 0);
  assert.equal(calls, 1);
  writeFileSync(evidence, original);
  renameSync(journal + ".backup", journal);
  ok(await json(args, env));
  assert.equal(calls, 2);
  assert.deepEqual(readFileSync(evidence), original);
});

// MR-512: the pending pointer names the journal by its canonical path; a lost journal named through a LINKED parent folder (as macOS's
// /var -> /private/var, or any linked folder) must still match it. Runs on every platform: the link is made here (a junction on
// Windows, which needs no privilege). Negative control: a DIFFERENT journal under the same linked folder is still refused.
test("journal-loss recovery with the journal named through a linked parent folder matches the canonical pending reference; another journal there is refused (MR-512)", async t => {
  const dir = realpathSync(tempDir(t)), real = join(dir, "real"), linked = join(dir, "linked");
  mkdirSync(real);
  symlinkSync(real, linked, process.platform === "win32" ? "junction" : "dir");
  // MR-464 (Windows Redirection Guard): a standard user cannot go through a junction it made itself. The premise is asserted; the
  // case then runs where the account can follow its junction (an administrator: GitHub's runner, itagent).
  if (process.platform === "win32") { try { readdirSync(linked); } catch (error) { assert.ok(["UNKNOWN", "EPERM", "EACCES"].includes(error?.code), "premise: only the account's junction rule stops it (" + error?.code + ")"); t.skip("WINDOWS-ACCOUNT: this account cannot go through its own junction"); return; } }
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test journal loss via a linked folder"], env));
  const log = fakeRekorV2(), key = join(dir, "log.pem"), journal = join(linked, "dispatch");
  writeFileSync(key, pemOf(log));
  let calls = 0;
  const url = await serve(t, { fetch: async (...args) => { const reply = await log.fetch(...args); return ++calls === 1 ? new Response("lost reply", { status: 503 }) : reply; } });
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", key, "--log-origin", log.log.origin, "--disposition-log", journal, "--allow-remote", "--reason", "test loss"];
  const attempt = (await json(args, env)).value.error.context.attempt;
  assert.equal(JSON.parse(readFileSync(history + ".anchor-pending.json", "utf8")).journal, join(real, "dispatch"), "the pointer holds the canonical path");
  renameSync(join(real, "dispatch"), join(real, "dispatch.backup"));
  // negative control first: another journal under the linked folder is refused, and nothing is recorded
  const other = await json(["anchor", "--abandon", attempt, "--lost-journal", "--reason", "wrong journal", "--disposition-log", join(linked, "other")], env);
  assert.notEqual(other.code, 0, "a different journal is refused");
  assert.equal(other.value.error.code, "CONTROL_AUTHORIZATION_INVALID");
  assert.equal(existsSync(history + ".anchor-abandoned." + attempt + ".json"), false);
  // the original journal, named through the link: accepted, recorded with the canonical path
  const closed = await json(["anchor", "--abandon", attempt, "--lost-journal", "--reason", "operator confirmed loss", "--disposition-log", journal], env);
  ok(closed, "the journal named through the linked folder is the original one");
  assert.match(closed.value.warning, /may already be public/);
  assert.equal(JSON.parse(readFileSync(history + ".anchor-abandoned." + attempt + ".json", "utf8")).journal, join(real, "dispatch"));
});

test("an accepted Rekor POST with a lost response keeps its original override open", async t => {
  // The resolved folder: the advice names the journal by its resolved path (on macOS the temporary folder is behind a link).
  const dir = realpathSync(tempDir(t)), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test local receipt loss"], env));
  const log = fakeRekorV2({ origin: "lost-response.irontrellis.test" });
  const key = join(dir, "log.pem");
  writeFileSync(key, pemOf(log));
  const lib = await import("@ramex-labs/irontrellis");
  const publisherFile = join(dir, "publisher.pem");
  const publisher = lib.createRekorPublisherKey(publisherFile);
  let archive;
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const response = await log.fetch("http://x" + req.url, { method: req.method, body });
    archive = { entry: JSON.parse(await response.text()) };
    res.destroy();
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const before = readFileSync(history);
  const args = ["anchor", "--kind", "rekor", "--url", `http://127.0.0.1:${server.address().port}`,
    "--log-key", key, "--log-origin", log.log.origin, "--publisher-key", publisherFile, "--allow-remote", "--reason", "test uncertain delivery"];
  const failed = await json(args, env);
  assert.notEqual(failed.code, 0);
  assert.match(failed.stderr, /delivery is uncertain/);
  assert.equal(log.requests.length, 1);
  const view = await json(["dispositions", "show"], env);
  ok(view);
  const intent = view.value.logs.flatMap(l => l.intents).find(i => i.path === "anchor --allow-remote");
  assert.equal(intent.outcome, null);
  assert.equal(intent.anchorReceipt, undefined);
  // The printed command, each word quoted by this platform's rule, with the archive's path in the placeholder. It is run below.
  const file = join(dir, "log-archive.json");
  const printedIn = message => printedAnchorCompletion(message, { attempt: intent.intentId, history, journal: history + ".dispositions.jsonl", archive: file });
  const printed = printedIn(failed.value.error.message);
  assert.equal(printedIn(failed.stderr).line, printed.line);
  assert.equal(failed.value.error.context.attempt, intent.intentId);
  // A pre-fix dispatch has the same armed journal line, with no history-side reference.
  rmSync(history + ".anchor-pending.json");
  const retry = await json([...args, "--disposition-log", join(dir, "different-log")], env);
  assert.equal(retry.value?.error?.code, "ANCHOR_ATTEMPT_PENDING", retry.stdout);
  assert.equal(printedIn(retry.value.error.message).line, printed.line);
  assert.ok(retry.value.error.message.includes("anchor --abandon " + expectedWord(intent.intentId)));
  assert.equal(log.requests.length, 1, "no request on the refused retry");

  assert.deepEqual(readFileSync(history), before);
  const complete = printed.argv;
  assert.notEqual((await json(complete, env)).code, 0);
  const other = structuredClone(archive);
  other.entry.logIndex = Number(other.entry.logIndex) + 1;
  writeFileSync(file, JSON.stringify(other));
  assert.notEqual((await json(complete, env)).code, 0);
  const journal = readFileSync(history + ".dispositions.jsonl", "utf8").trim().split("\n").map(line => JSON.parse(line));
  const armed = journal.find(line => line.kind === "anchor-disclosure-armed");
  const { hashedRekordV2Request } = await import("../../core/dist/rekor.js");
  const sameHead = hashedRekordV2Request(lib.rekorArtifactOf(armed.disclosure.input.attestation), publisher);
  const otherEntry = log.append(log.bodyOf(sameHead.hashedRekordRequestV002));
  writeFileSync(file, JSON.stringify({ entry: otherEntry }));
  const differentSignature = await json(complete, env);
  assert.equal(differentSignature.code, 1);
  assert.match(differentSignature.stdout, /exact signed submission/);
  assert.equal(existsSync(history + ".anchor-receipt." + intent.intentId + ".json"), false);
  assert.deepEqual(readFileSync(history), before);
  ok(await json(["anchor"], env));
  writeFileSync(file, JSON.stringify(archive));
  // Through this platform's shell, as a reader would paste it: it names the history itself.
  const pasted = runPrinted(printed.runnable + " --json", { env: { ...process.env, NO_COLOR: "1", IT_NODE: process.execPath, IT_BIN: BIN }, define: { irontrellis: "bin" } });
  assert.equal(pasted.status, 0, pasted.stdout + pasted.stderr);
  const recovered = { value: JSON.parse(pasted.stdout) };
  assert.equal(recovered.value.completedFromReceipt, true);
  assert.equal(recovered.value.rekor.logIndex, Number(archive.entry.logIndex));
  const completed = readFileSync(history);
  ok(await json(complete, env));
  ok(await json(["anchor", "--complete", intent.intentId], env));
  assert.deepEqual(readFileSync(history), completed);
  assert.equal(log.requests.length, 1);
});

test("an in-flight public attempt excludes a second journal; explicit abandonment permits one fresh POST", async t => {
  const dir = tempDir(t), history = join(dir, "history file.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test explicit abandonment"], env));
  const before = readFileSync(history);
  const log = fakeRekorV2({ origin: "one-post.irontrellis.test" });
  const key = join(dir, "log.pem"), journal = join(dir, "first journal"), other = join(dir, "second journal");
  writeFileSync(key, pemOf(log));
  let received, release;
  const accepted = new Promise(resolve => { received = resolve; });
  const held = new Promise(resolve => { release = resolve; });
  let posts = 0;
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    const reply = await log.fetch("http://x" + req.url, { method: req.method, body });
    if (req.method === "POST" && ++posts === 1) {
      received();
      await held;
      res.destroy();
    } else {
      res.writeHead(reply.status);
      res.end(await reply.text());
    }
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { release(); server.close(); });
  const args = ["anchor", "--kind", "rekor", "--url", `http://127.0.0.1:${server.address().port}`,
    "--log-key", key, "--log-origin", log.log.origin, "--allow-remote", "--allow-public-log", "--reason", "test pending attempt"];
  const first = json([...args, "--disposition-log", journal], env);
  await Promise.race([accepted, first.then(r => assert.fail(r.stdout + r.stderr))]);
  const count = log.requests.length;
  let attempt;
  try {
    const concurrent = await json([...args, "--disposition-log", other], env);
    assert.equal(concurrent.value?.error?.code, "ANCHOR_ATTEMPT_PENDING", concurrent.stdout);
    attempt = concurrent.value.error.context.attempt;
    const active = await json(["anchor", "--abandon", attempt, "--reason", "still active", "--disposition-log", journal], env);
    assert.equal(active.value?.error?.code, "ANCHOR_WRITER_ACTIVE", active.stdout);
    assert.equal(concurrent.value.error.context.journal, realpathSync(journal)); // the pending reference names it canonically (macOS: /var -> /private/var)
    assert.equal(log.requests.length, count);
  } finally { release(); }
  const lost = await first;
  assert.equal(lost.value.error.context.attempt, attempt);
  const abandon = ["anchor", "--abandon", attempt, "--reason", "Operator accepts that the original entry may exist", "--disposition-log", journal];
  const wrong = await json(["anchor", "--abandon", attempt, "--disposition-log", other, "--reason", "wrong journal"], env);
  assert.notEqual(wrong.code, 0);
  ok(await json(abandon, env));
  const lines = () => readFileSync(journal, "utf8").trim().split("\n").map(line => JSON.parse(line));
  assert.deepEqual(lines().filter(l => l.kind === "outcome").map(l => l.result), ["reconciled-unknown", "reconciled-unknown"]);
  const journalBytes = readFileSync(journal);
  ok(await json(abandon, env));
  assert.deepEqual(readFileSync(journal), journalBytes);
  assert.deepEqual(readFileSync(history), before);
  assert.equal(log.requests.length, count);
  ok(await json([...args, "--disposition-log", other], env));
  assert.equal(posts, 2);
});

test("anchor --kind rekor: submits to a Rekor v2 log, verifies and records the receipt; anchor verify checks it offline", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const log = fakeRekorV2({ origin: "rekor-cli.irontrellis.test" });
  const url = await serve(t, log);
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const anchored = await json(["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin], env);
  ok(anchored);
  assert.equal(anchored.value.anchor, "rekor-v2");
  assert.equal(anchored.value.receipt.version, "irontrellis-rekor-v2-receipt/1");
  assert.equal(anchored.value.rekor.logIndex, 2);
  assert.equal(anchored.value.rekor.checkpointSize, 3);
  // By default each entry is signed by a fresh publisher key that is not kept: no key file, and no key in common.
  assert.equal(anchored.value.rekor.publisherKeyFresh, true);
  assert.equal(anchored.value.rekor.publisherKey, anchored.value.receipt.publisher.publicKey, "the receipt keeps the public key");
  assert.equal(existsSync(`${history}.rekor-publisher.pem`), false, "no publisher key file is written");
  const again = await json(["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin], env);
  ok(again);
  assert.equal(again.value.rekor.publisherKeyFresh, true);
  assert.notEqual(again.value.rekor.publisherKey, anchored.value.rekor.publisherKey, "a second anchor is not linkable to the first by its key");
  const human = await run(["anchor", "verify", "--log-key", logPem, "--log-origin", log.log.origin], env);
  ok(human);
  assert.match(human.stdout, /VERIFIED\s+2 Rekor anchors/);
  assert.match(human.stdout, /The log signs no time; verified RFC 3161 timestamps show the TSA's: the attestation existed by T1, and the log contained the entry by T2\. None of this shows anything about the history's content/);
  const checked = await json(["anchor", "verify", "--log-key", logPem, "--log-origin", log.log.origin], env);
  ok(checked);
  assert.deepEqual(checked.value.anchors.map((a) => [a.status, a.format, a.logIndex]), [["VERIFIED", "rekor-v2", 2], ["VERIFIED", "rekor-v2", 3]]);
  // The note verifier key form names the origin itself.
  const vkey = `${log.log.origin}+${log.log.keyId.subarray(0, 4).toString("hex")}+${Buffer.concat([Buffer.from([1]), log.publicKey.export({ type: "spki", format: "der" }).subarray(12)]).toString("base64")}`;
  ok(await json(["anchor", "verify", "--log-key", vkey], env));
  // verify (the history check) is unchanged and passes.
  const verified = await json(["verify", "--no-remote", "--reason", "test: offline verify of a rekor-anchored history"], env);
  ok(verified);
  assert.deepEqual(verified.value.report.anchors.map((a) => [a.anchor, a.status]), [["rekor-v2", "PREFIX_OK"], ["rekor-v2", "PREFIX_OK"]]);
  // The wrong log key: exit 1, and the failure names the reason.
  const other = fakeRekorV2({ origin: log.log.origin });
  writeFileSync(join(dir, "other.pem"), pemOf(other));
  const wrong = await json(["anchor", "verify", "--log-key", join(dir, "other.pem"), "--log-origin", log.log.origin], env);
  assert.equal(wrong.code, 1);
  assert.equal(wrong.value.error.code, "REKOR_ANCHOR_UNVERIFIED");
  assert.ok(wrong.value.anchors.every((a) => a.status === "FAILED" && a.failures[0].startsWith("REKOR_LOG_NOT_PINNED")));
  // Fail closed on submit: the log's answer under another key than the pinned one is not recorded.
  const before = readFileSync(history, "utf8");
  const refused = await json(["anchor", "--kind", "rekor", "--url", url, "--log-key", join(dir, "other.pem"), "--log-origin", log.log.origin], env);
  assert.equal(refused.code, 1);
  assert.equal(refused.value.error.code, "ANCHOR_RECEIPT_INVALID");
  assert.equal(readFileSync(history, "utf8"), before, "nothing was recorded");
});

test("anchor --kind rekor: usage errors, the write guard, and a v1-only endpoint", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const log = fakeRekorV2({ origin: "rekor-cli.irontrellis.test" });
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const usage = async (args, pattern) => {
    const r = await json(args, env);
    assert.equal(r.code, 1, `${args.join(" ")}\n${r.stdout}`);
    assert.equal(r.value.error.code, "USAGE");
    assert.match(r.value.error.message, pattern);
  };
  await usage(["anchor", "--kind", "rekor", "--log-key", logPem, "--log-origin", log.log.origin], /needs --url/);
  await usage(["anchor", "--kind", "rekor", "--url", "http://127.0.0.1:9"], /needs --log-key/);
  await usage(["anchor", "--kind", "rekor", "--url", "http://127.0.0.1:9", "--log-key", logPem], /origin/);
  await usage(["anchor", "--url", "http://127.0.0.1:9"], /--url goes with --kind rekor/);
  await usage(["anchor", "--kind", "chain"], /unknown anchor kind/);
  await usage(["anchor", "verify"], /needs --log-key/);
  await usage(["anchor", "verify", "--log-key", logPem, "--log-origin", "a,b"], /one origin per --log-key/);
  const rejected = async (url, extra, pattern) => {
    const r = await json(["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin, ...extra], env);
    assert.equal(r.code, 1, r.stdout);
    assert.equal(r.value.error.code, "ANCHOR_LOG_REJECTED");
    assert.match(r.value.error.message, pattern);
  };
  await rejected("https://rekor.sigstore.dev", ["--allow-public-log", "--reason", "test: reach the Rekor v1 refusal; nothing is sent"], /Rekor v1 API/);
  await rejected("https://log2025-1.rekor.sigstore.dev", ["--allow-remote", "--reason", "test: reach the public-log refusal; nothing is sent"], /public Sigstore log/);
  await rejected("https://rekor.example.org", [], /--allow-remote/);
  // A server without the Rekor v2 write API (here: the v2 path under a prefix that 404s, as a Rekor v1 server answers).
  const url = await serve(t, log);
  await rejected(`${url}/v1-only`, [], /does not serve the Rekor v2 write API .*404/);
  assert.equal(log.requests.length, 1);
  // anchor verify on a history with no Rekor anchor.
  const none = await json(["anchor", "verify", "--log-key", logPem, "--log-origin", log.log.origin], env);
  assert.equal(none.code, 1);
  assert.equal(none.value.error.code, "NO_REKOR_ANCHORS");
});

const env = process.env;
const live = !(env.REKOR_LOCAL_URL && env.REKOR_LOCAL_LOG_PUB && env.REKOR_LOCAL_ORIGIN) && "REKOR_LOCAL_URL / REKOR_LOCAL_LOG_PUB / REKOR_LOCAL_ORIGIN not set (needs a local rekor-tiles log); docs/TESTING.md says when it last ran";

test("live, local rekor-tiles: anchor --kind rekor, then anchor verify", { skip: live }, async (t) => {
  assert.match(new URL(env.REKOR_LOCAL_URL).hostname, /^(127\.\d+\.\d+\.\d+|localhost|\[::1\])$/, "live tests run against a loopback server only");
  const dir = tempDir(t), history = join(dir, "h.jsonl"), e = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], e));
  const args = ["--log-key", env.REKOR_LOCAL_LOG_PUB, "--log-origin", env.REKOR_LOCAL_ORIGIN];
  const anchored = await json(["anchor", "--kind", "rekor", "--url", env.REKOR_LOCAL_URL, ...args], e);
  ok(anchored);
  assert.ok(anchored.value.rekor.checkpointSize > anchored.value.rekor.logIndex);
  const checked = await json(["anchor", "verify", ...args], e);
  ok(checked);
  assert.deepEqual(checked.value.anchors.map((a) => a.status), ["VERIFIED"]);
  ok(await json(["verify", "--no-remote", "--reason", "test: offline verify of a rekor-anchored history"], e));
});

test("anchor --kind rekor --publisher-key <file>: a fixed key, created on first use (0600), reused, and pinned by anchor verify --publisher-key", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const log = fakeRekorV2({ origin: "rekor-cli-fixed.irontrellis.test" });
  const url = await serve(t, log);
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const fixed = join(dir, "publisher.pem");
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin, "--publisher-key", fixed];
  const first = await json(args, env);
  ok(first);
  assert.deepEqual([first.value.rekor.publisherKeyCreated, first.value.rekor.publisherKeyFile, first.value.rekor.publisherKeyFresh], [true, fixed, undefined]);
  if (process.platform !== "win32") assert.equal(statSync(fixed).mode & 0o777, 0o600);
  const second = await json(args, env);
  ok(second);
  assert.equal(second.value.rekor.publisherKeyCreated, undefined);
  assert.equal(second.value.rekor.publisherKey, first.value.rekor.publisherKey, "the fixed key signs both (they are linkable, by choice)");
  const pinned = await json(["anchor", "verify", "--log-key", logPem, "--log-origin", log.log.origin, "--publisher-key", fixed], env);
  ok(pinned);
  assert.deepEqual(pinned.value.anchors.map((a) => a.status), ["VERIFIED", "VERIFIED"]);
  // An entry with a fresh key is not signed by the pinned one: anchor verify --publisher-key fails it.
  ok(await json(["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin], env));
  const mixed = await json(["anchor", "verify", "--log-key", logPem, "--log-origin", log.log.origin, "--publisher-key", fixed], env);
  assert.equal(mixed.code, 1);
  assert.deepEqual(mixed.value.anchors.map((a) => a.status), ["VERIFIED", "VERIFIED", "FAILED"]);
});

test("anchor --kind rekor says what a fresh publisher key hides and what stays public", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const log = fakeRekorV2({ origin: "rekor-cli-wording.irontrellis.test" });
  const url = await serve(t, log);
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const human = await run(["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin], env);
  ok(human);
  assert.match(human.stdout, /a fresh key for this write \(not kept\), so the key doesn't link your entries; the anchored digest and when you anchor are still visible in the public log/);
  assert.doesNotMatch(human.stdout, /nothing links/);
  const help = await run(["anchor", "--help"], env);
  ok(help);
  assert.match((help.stdout + help.stderr).replace(/\s+/g, " "), /the key doesn't link your entries; the anchored digest and when you anchor are still visible/);
  assert.match((help.stdout + help.stderr).replace(/\s+/g, " "), /Entries in the public log are permanent and visible to anyone\. By default a fresh key is used for each write \(--publisher-key reuses one\), but the anchored digest, when entries arrive, and the network address you send from can still be observed\. Rekor v2 itself signs no time/);
  assert.doesNotMatch(help.stdout + help.stderr, /how often this history is anchored/);
  // The TSA disclosure (Astra's wiring review 01): the host, two requests, and what each sends.
  const flat = (help.stdout + help.stderr).replace(/\s+/g, " ");
  const disclosure = "anchor sends the timestamp authority two requests, each only a SHA-256 digest and a random nonce: one over the head attestation (it existed by that time) and one, once the log has included the entry, over the log's signed checkpoint (the log contained the entry by that time)";
  assert.ok(flat.includes(`With --log sigstore or sigstore-staging, anchor also contacts that environment's timestamp authority (timestamp.sigstore.dev, or timestamp.sigstage.dev for sigstore-staging): ${disclosure}`), "the --allow-public-log notice");
  assert.ok(flat.includes(`the default is that environment's TSA (timestamp.sigstore.dev, or timestamp.sigstage.dev for sigstore-staging), from the pinned signing config. A${disclosure.slice(1)}`), "the --tsa-url help");
});

// Rekor part (c): --log names a public Sigstore log; its URL and key come from the pinned TUF documents. No network
// request is made here: the public-log guard refuses before any connection, and verification is offline.
test("--log sigstore|sigstore-staging: the URL and key come from the pinned documents; the public-log guard still applies; anchor verify pins every Rekor v2 shard", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const usage = async (args, pattern) => {
    const r = await json(args, env);
    assert.equal(r.value.error.code, "USAGE", r.stdout);
    assert.match(r.value.error.message, pattern);
  };
  await usage(["anchor", "--kind", "rekor", "--log", "sigstore", "--url", "https://log2025-1.rekor.sigstore.dev"], /--log names the log; --url cannot be given with it/);
  await usage(["anchor", "--kind", "rekor", "--log", "sigstore", "--log-key", "x"], /--log-key cannot be given with it/);
  await usage(["anchor", "--kind", "rekor", "--log", "rekor"], /unknown log "rekor" \(sigstore or sigstore-staging\)/);
  await usage(["anchor", "--log", "sigstore"], /--log goes with --kind rekor/);
  // Without --allow-public-log the resolved public log is refused before anything is sent.
  for (const [name, host] of [["sigstore", "log2025-1.rekor.sigstore.dev"], ["sigstore-staging", "log2025-alpha3.rekor.sigstage.dev"]]) {
    const r = await json(["anchor", "--kind", "rekor", "--log", name], env);
    assert.equal(r.code, 1, r.stdout);
    assert.equal(r.value.error.code, "ANCHOR_LOG_REJECTED");
    assert.match(r.value.error.message, new RegExp(`${host.replace(/\./g, "\\.")}.*public Sigstore log|public Sigstore log.*${host.replace(/\./g, "\\.")}`));
  }
  // anchor verify --log: every Rekor v2 log of the trusted root is pinned (here the history has no anchor yet).
  const v = await json(["anchor", "verify", "--log", "sigstore", "--log", "sigstore-staging"], env);
  assert.equal(v.value.error.code, "NO_REKOR_ANCHORS", v.stdout);
  assert.deepEqual(v.value.logs.map((l) => l.origin).sort(), ["log2025-1.rekor.sigstore.dev", "log2025-alpha1.rekor.sigstage.dev", "log2025-alpha2.rekor.sigstage.dev",
    "log2025-alpha3.rekor.sigstage.dev", "log2026-1.us-east4.rekor.sigstage.dev"]);
  assert.equal(v.value.logs.find((l) => l.origin === "log2025-1.rekor.sigstore.dev").checkpointKeyId.slice(0, 10), "0xcf119915");
  await usage(["anchor", "verify", "--log", "sigstore-prod"], /unknown log "sigstore-prod"/);
  const help = await run(["anchor", "--help"], env);
  assert.match((help.stdout + help.stderr).replace(/\s+/g, " "), /sigstore or sigstore-staging: its URL and key come from the Sigstore TUF documents this release pins/);
});

// Rekor part (d): each later anchor in a log carries a consistency proof from the previous anchor's checkpoint.
test("anchor --kind rekor twice: the second receipt's consistency proof verifies at anchor time and in anchor verify; a forked log is refused and nothing is recorded; unreadable tiles are said", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const log = fakeRekorV2({ origin: "rekor-cli-consistency.irontrellis.test", prefill: 700 });
  const url = await serve(t, log);
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin];
  const first = await json(args, env);
  ok(first);
  assert.equal(first.value.rekor.consistency.status, "NONE", "the first anchor in a log");
  for (let i = 0; i < 300; i += 1) log.append(Buffer.from(`others ${i}`));
  const second = await json(args, env);
  ok(second);
  assert.deepEqual([second.value.rekor.consistency.status, second.value.rekor.consistency.fromLogIndex], ["VERIFIED", first.value.rekor.logIndex]);
  const human = await run(args, env);
  ok(human);
  assert.match(human.stdout, /consistent with the previous anchor in this log \(entry \d+, tree size \d+\): an RFC 9162 proof from its tiles verifies/);
  const verified = await json(["anchor", "verify", "--log-key", logPem, "--log-origin", log.log.origin], env);
  ok(verified);
  assert.deepEqual(verified.value.anchors.map((a) => a.consistency.status), ["NONE", "VERIFIED", "VERIFIED"]);
  // Tiles that cannot be read: the anchor is recorded, and its receipt and anchor verify say the proof is missing.
  log.tiles.off = true;
  const unread = await json(args, env);
  ok(unread);
  assert.equal(unread.value.rekor.consistency.status, "UNAVAILABLE");
  log.tiles.off = false;
  const again = await json(["anchor", "verify", "--log-key", logPem, "--log-origin", log.log.origin], env);
  ok(again, "a missing proof is reported, not failed");
  assert.equal(again.value.anchors.at(-1).consistency.status, "UNAVAILABLE");
  // A log that rewrote an earlier entry: refused, and the history records nothing for it.
  const before = readFileSync(history);
  log.fork(10, Buffer.alloc(32, 3));
  const forked = await json(args, env);
  assert.equal(forked.code, 1, forked.stdout);
  assert.equal(forked.value.error.code, "REKOR_CONSISTENCY_INVALID", forked.stdout);
  assert.deepEqual(readFileSync(history), before, "nothing recorded");
});

// Rekor part (e): --witness names the witnesses to look for; anchor keeps the log's latest checkpoint with its cosigners;
// anchor verify reports "cosigned by N of the configured witnesses" and applies --witness-threshold (default 0).
test("--witness and --witness-threshold: the receipt keeps the cosigned latest checkpoint; anchor verify counts the configured witnesses and applies the threshold", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const [a, b, c] = ["wa", "wb", "wc"].map((n) => fakeWitness(`${n}.irontrellis.test`));
  const log = fakeRekorV2({ origin: "rekor-cli-witness.irontrellis.test", prefill: 40, witnesses: [a, b] });
  const url = await serve(t, log);
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const pinned = ["--log-key", logPem, "--log-origin", log.log.origin];
  const anchored = await json(["anchor", "--kind", "rekor", "--url", url, ...pinned, "--witness", a.verifierKey, "--witness", b.verifierKey], env);
  ok(anchored);
  assert.deepEqual([anchored.value.rekor.witnessed.status, anchored.value.rekor.witnessed.cosigners], ["CHECKED", [a.name, b.name]]);
  const human = await run(["anchor", "verify", ...pinned, "--witness", a.verifierKey, "--witness", b.verifierKey], env);
  ok(human);
  assert.match(human.stdout, /cosigned by 2 of the 2 configured witnesses: wa\.irontrellis\.test, wb\.irontrellis\.test/);
  ok(await json(["anchor", "verify", ...pinned, "--witness", a.verifierKey, "--witness", b.verifierKey, "--witness-threshold", "2"], env));
  // A witness that did not cosign counts nothing: with a threshold of 2, the anchor fails.
  const short = await json(["anchor", "verify", ...pinned, "--witness", a.verifierKey, "--witness", c.verifierKey, "--witness-threshold", "2"], env);
  assert.equal(short.code, 1, short.stdout);
  assert.match(short.value.anchors[0].failures.join(" "), /REKOR_WITNESS_THRESHOLD: cosigned by 1 of the configured witnesses, fewer than the 2 required/);
  // No threshold by default: no configured witness is still a verified anchor (the count says 0).
  const none = await json(["anchor", "verify", ...pinned], env);
  ok(none);
  assert.deepEqual([none.value.anchors[0].witness.status, none.value.anchors[0].witness.cosignedBy], ["CHECKED", []]);
  const usage = async (args, pattern) => { const r = await json(args, env); assert.equal(r.value.error.code, "USAGE", r.stdout); assert.match(r.value.error.message, pattern); };
  await usage(["anchor", "verify", ...pinned, "--witness", a.verifierKey, "--witness-threshold", "2"], /only 1 witnesses are configured/);
  await usage(["anchor", "verify", ...pinned, "--witness-threshold", "two"], /a whole number/);
  await usage(["anchor", "verify", ...pinned, "--witness", "not-a-key"], /--witness: not a witness verifier key/);
  await usage(["anchor", "--witness", a.verifierKey], /--witness goes with --kind rekor/);
});

// Rekor part (f): --tsa-url and --tsa-chain ask an RFC 3161 TSA for a time over the same digest; anchor verify checks
// the kept token against the pinned chain, and --require-timestamp fails an anchor without one.
test("--tsa-url and --tsa-chain: the TSA's time is kept and verified; anchor verify --tsa-chain checks it; --require-timestamp fails an anchor without one", async (t) => {
  const { X509Certificate } = await import("node:crypto");
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  const log = fakeRekorV2({ origin: "rekor-cli-tsa.irontrellis.test" });
  const url = await serve(t, log);
  const tsa = fakeTsa({ now: Date.parse("2026-11-04T10:00:00Z") });
  const tsaServer = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const answer = await tsa.fetch(`http://x${req.url}`, { method: req.method, body: Buffer.concat(chunks) });
    res.writeHead(answer.status, { "content-type": "application/timestamp-reply" });
    res.end(Buffer.from(await answer.arrayBuffer()));
  });
  await new Promise((r) => tsaServer.listen(0, "127.0.0.1", r));
  t.after(() => tsaServer.close());
  const tsaUrl = `http://127.0.0.1:${tsaServer.address().port}/api/v1/timestamp`;
  const chainFile = join(dir, "tsa-chain.pem");
  writeFileSync(chainFile, tsa.chain.map((c) => new X509Certificate(c).toString()).join(""));
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const pinned = ["--log-key", logPem, "--log-origin", log.log.origin];
  // One anchor without a timestamp, then one with.
  ok(await json(["anchor", "--kind", "rekor", "--url", url, ...pinned], env));
  const stamped = await json(["anchor", "--kind", "rekor", "--url", url, ...pinned, "--tsa-url", tsaUrl, "--tsa-chain", chainFile], env);
  ok(stamped);
  const st = stamped.value.rekor;
  assert.deepEqual([st.attestationTimestamp.status, st.attestationTimestamp.genTime, st.checkpointTimestamp.status, st.checkpointTimestamp.genTime], ["VERIFIED", "2026-11-04T10:00:00Z", "VERIFIED", "2026-11-04T10:00:00Z"]);
  assert.deepEqual(st.tsa, { url: tsaUrl, requests: 2, sent: "a SHA-256 digest and a nonce per request" });
  assert.equal(tsa.requests.length, 2, "two requests went to the TSA");
  const stampedHuman = await run(["anchor", "--kind", "rekor", "--url", url, ...pinned, "--tsa-url", tsaUrl, "--tsa-chain", chainFile], env);
  ok(stampedHuman);
  assert.match(stampedHuman.stdout, /tsa\s+127\.0\.0\.1:\d+: sent two requests, each only a SHA-256 digest and a random nonce/);
  assert.match(stampedHuman.stdout, /attestation existed by: 2026-11-04T10:00:00Z \(TSA's time\), from http:\/\/127\.0\.0\.1:\d+\/api\/v1\/timestamp \(RFC 3161, verified to the pinned chain; the TSA's time, not the log's\)/);
  assert.match(stampedHuman.stdout, /log contained the entry by: 2026-11-04T10:00:00Z \(TSA's time over the checkpoint\)/);
  const human = await run(["anchor", "verify", ...pinned, "--tsa-chain", chainFile], env);
  ok(human);
  assert.match(human.stdout, /attestation existed by: 2026-11-04T10:00:00Z \(TSA's time\), from http:\/\/127\.0\.0\.1:\d+\/api\/v1\/timestamp \(RFC 3161, verified to the pinned chain; the TSA's time, not the log's\)/);
  assert.match(human.stdout, /log contained the entry by: 2026-11-04T10:00:00Z \(TSA's time over the checkpoint\)/);
  assert.doesNotMatch(human.stdout, /timestamped \d|logged at|time of logging/);
  const checked = await json(["anchor", "verify", ...pinned, "--tsa-chain", chainFile], env);
  assert.deepEqual(checked.value.anchors.map((a) => [a.attestationTimestamp.status, a.checkpointTimestamp.status]), [["NONE", "NONE"], ["VERIFIED", "VERIFIED"], ["VERIFIED", "VERIFIED"]]);
  // Without a chain the tokens are not checked, and that is said; --require-timestamp fails the anchors without them.
  const unchecked = await json(["anchor", "verify", ...pinned], env);
  ok(unchecked);
  assert.match(unchecked.value.anchors[1].checkpointTimestamp.reason, /not checked: no timestamp authority chain is configured/);
  const required = await json(["anchor", "verify", ...pinned, "--tsa-chain", chainFile, "--require-timestamp"], env);
  assert.equal(required.code, 1, required.stdout);
  assert.deepEqual(required.value.anchors.map((a) => a.status), ["FAILED", "VERIFIED", "VERIFIED"]);
  assert.match(required.value.anchors[0].failures.join(" "), /REKOR_TIMESTAMP_REQUIRED/);
  // Usage: the two TSA options go together, and a chain must be a real TSA chain.
  const usage = async (args, pattern) => { const r = await json(args, env); assert.equal(r.value.error.code, "USAGE", r.stdout); assert.match(r.value.error.message, pattern); };
  await usage(["anchor", "--kind", "rekor", "--url", url, ...pinned, "--tsa-url", tsaUrl], /--tsa-url and --tsa-chain go together/);
  writeFileSync(join(dir, "one.pem"), new X509Certificate(tsa.chain[0]).toString());
  await usage(["anchor", "verify", ...pinned, "--tsa-chain", join(dir, "one.pem")], /needs the TSA's leaf certificate and its root/);
});

// Everyday verify reads the history's Rekor receipts and checks them offline with anchor verify's code, against
// the Sigstore trust this release pins (plus any --log-key / --tsa-chain given). Others are "not checked", said.
test("everyday verify: Rekor receipts checked offline in the same wording; an untrusted log is not checked; a trusted origin under another key fails; no receipts, no change", async (t) => {
  const { X509Certificate } = await import("node:crypto");
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await json(["init", "--no-next-key", "--reason", "test: rekor anchor history without a next key"], env));
  // No Rekor anchor: verify exactly as before (no rekor field, no Rekor lines, no notes about it).
  const before = await json(["verify"], env);
  ok(before);
  assert.equal(before.value.rekor, undefined);
  assert.doesNotMatch(JSON.stringify(before.value.notes), /REKOR/);
  const beforeHuman = await run(["verify"], env);
  assert.doesNotMatch(beforeHuman.stdout, /Rekor|anchors: \d/);
  assert.equal(before.value.anchorSummary, undefined);
  // --require-anchor with no anchor at all: fails, pinned.
  const noAnchor = await json(["verify", "--require-anchor"], env);
  assert.equal(noAnchor.code, 1, noAnchor.stdout);
  assert.deepEqual(noAnchor.value.failures, ["ANCHOR_REQUIRED: --require-anchor: the history records no anchor"]);
  const log = fakeRekorV2({ origin: "rekor-cli-verify.irontrellis.test" });
  const url = await serve(t, log);
  const tsa = fakeTsa({ now: Date.parse("2026-11-04T10:00:00Z") });
  const tsaServer = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const answer = await tsa.fetch(`http://x${req.url}`, { method: req.method, body: Buffer.concat(chunks) });
    res.writeHead(answer.status, { "content-type": "application/timestamp-reply" });
    res.end(Buffer.from(await answer.arrayBuffer()));
  });
  await new Promise((r) => tsaServer.listen(0, "127.0.0.1", r));
  t.after(() => tsaServer.close());
  const tsaUrl = `http://127.0.0.1:${tsaServer.address().port}/api/v1/timestamp`;
  const chainFile = join(dir, "tsa-chain.pem");
  writeFileSync(chainFile, tsa.chain.map((c) => new X509Certificate(c).toString()).join(""));
  const logPem = join(dir, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const pinned = ["--log-key", logPem, "--log-origin", log.log.origin];
  ok(await json(["anchor", "--kind", "rekor", "--url", url, ...pinned, "--tsa-url", tsaUrl, "--tsa-chain", chainFile], env));
  // Plain verify: this local log is not one the release pins: not checked, said plainly; verify still passes.
  const plain = await json(["verify"], env);
  ok(plain);
  assert.deepEqual(plain.value.rekor.anchors.map((a) => [a.checked, a.reason]), [[false, `not checked: the receipt's log ${log.log.origin} is not one of the Sigstore logs this release pins, nor one given with --log-key`]]);
  assert.match(plain.value.notes.join("\n"), /REKOR_NOT_CHECKED: the Rekor anchor at position \d+: the receipt's log rekor-cli-verify\.irontrellis\.test is not one of the Sigstore logs/);
  const plainHuman = await run(["verify"], env);
  assert.match(plainHuman.stdout, /NOT CHECKED\s+position \d+ · rekor-v2/);
  assert.match(plainHuman.stdout, /^  anchors: 0 verified, 1 not checked, 0 failed$/m);
  assert.deepEqual(plain.value.anchorSummary, { verified: 0, notChecked: 1, failed: 0 });
  // --require-anchor: "not checked" is not verified.
  const required = await json(["verify", "--require-anchor"], env);
  assert.equal(required.code, 1, required.stdout);
  assert.ok(required.value.failures.includes("ANCHOR_REQUIRED: --require-anchor: 1 of 1 anchors are not verified (1 not checked, 0 failed)"), required.stdout);
  // Given the log and the TSA: checked, in anchor verify's wording.
  const human = await run(["verify", ...pinned, "--tsa-chain", chainFile], env);
  ok(human);
  assert.match(human.stdout, /Rekor anchors, checked offline against the Sigstore trust this release pins and the logs and authorities given:/);
  assert.match(human.stdout, /VERIFIED\s+position \d+ · rekor-v2 · entry \d+ in rekor-cli-verify\.irontrellis\.test/);
  assert.match(human.stdout, /attestation existed by: 2026-11-04T10:00:00Z \(TSA's time\), from http:\/\/127\.0\.0\.1:\d+\/api\/v1\/timestamp \(RFC 3161, verified to the pinned chain; the TSA's time, not the log's\)/);
  assert.match(human.stdout, /log contained the entry by: 2026-11-04T10:00:00Z \(TSA's time over the checkpoint\)/);
  assert.match(human.stdout, /^  anchors: 1 verified, 0 not checked, 0 failed$/m);
  ok(await json(["verify", ...pinned, "--tsa-chain", chainFile, "--require-anchor"], env), "--require-anchor passes when every anchor verifies");
  ok(await json(["verify", ...pinned, "--tsa-chain", chainFile, "--require-anchor", "--require-timestamp"], env), "--require-timestamp passes with T1 and T2 verified");
  const checked = await json(["verify", ...pinned, "--tsa-chain", chainFile], env);
  ok(checked);
  assert.deepEqual(checked.value.rekor.anchors.map((a) => [a.checked, a.status, a.attestationTimestamp.status, a.checkpointTimestamp.status]), [[true, "VERIFIED", "VERIFIED", "VERIFIED"]]);
  // The log trusted, the TSA not: its tokens are not checked (another authority), said; verify passes.
  const noTsa = await json(["verify", ...pinned], env);
  ok(noTsa);
  // --require-timestamp: not checked is not verified (REKOR_TIMESTAMP_REQUIRED), and an unchecked receipt fails it too.
  const noTsaRequired = await json(["verify", ...pinned, "--require-timestamp"], env);
  assert.equal(noTsaRequired.code, 1, noTsaRequired.stdout);
  assert.match(noTsaRequired.value.failures.join("\n"), /^REKOR_TIMESTAMP_REQUIRED: --require-timestamp: the Rekor anchor at position \d+: no verified timestamp over the attestation \(UNAVAILABLE\); no verified timestamp over the checkpoint \(UNAVAILABLE\)$/m);
  const uncheckedRequired = await json(["verify", "--require-timestamp"], env);
  assert.equal(uncheckedRequired.code, 1, uncheckedRequired.stdout);
  assert.match(uncheckedRequired.value.failures.join("\n"), /^REKOR_TIMESTAMP_REQUIRED: --require-timestamp: the Rekor anchor at position \d+: the receipt was not checked$/m);
  for (const t of [noTsa.value.rekor.anchors[0].attestationTimestamp, noTsa.value.rekor.anchors[0].checkpointTimestamp]) {
    assert.equal(t.status, "UNAVAILABLE");
    assert.match(t.reason, /^not checked: the token is from a timestamp authority that is not configured here \(CERTIFICATE_NOT_PINNED /);
  }
  // The receipt's origin trusted under another key: judged, and it fails (exit 1, REKOR_ANCHOR_UNVERIFIED).
  const imposter = fakeRekorV2({ origin: log.log.origin });
  const imposterPem = join(dir, "imposter.pem");
  writeFileSync(imposterPem, pemOf(imposter));
  const failed = await json(["verify", "--log-key", imposterPem, "--log-origin", log.log.origin], env);
  assert.equal(failed.code, 1, failed.stdout);
  assert.equal(failed.value.ok, false);
  assert.equal(failed.value.error.code, "VERIFICATION_FAILED");
  assert.match(failed.value.failures.join("\n"), /^REKOR_ANCHOR_UNVERIFIED: the Rekor anchor at position \d+ \(entry \d+\) does not verify: REKOR_LOG_NOT_PINNED: /m);
  // --accept-missing-anchor-entries covers local entries only: a failing Rekor receipt still fails, an untrusted one stays not checked.
  const flagged = await json(["verify", "--log-key", imposterPem, "--log-origin", log.log.origin, "--accept-missing-anchor-entries", "--reason", "test: the flag covers local entries only"], env);
  assert.equal(flagged.code, 1, flagged.stdout);
  assert.match(flagged.value.failures.join("\n"), /^REKOR_ANCHOR_UNVERIFIED: /m);
  assert.deepEqual(flagged.value.acceptMissingAnchorEntries, { given: true, accepted: 0 });
  const untrustedFlagged = await json(["verify", "--accept-missing-anchor-entries", "--reason", "test: the flag covers local entries only", "--require-anchor"], env);
  assert.equal(untrustedFlagged.code, 1, untrustedFlagged.stdout);
  assert.deepEqual(untrustedFlagged.value.anchorSummary, { verified: 0, notChecked: 1, failed: 0 });
  const failedHuman = await run(["verify", "--log-key", imposterPem, "--log-origin", log.log.origin], env);
  assert.equal(failedHuman.code, 1);
  assert.match(failedHuman.stdout, /FAILED\s+position \d+ · rekor-v2/);
  assert.match(failedHuman.stdout, /^  anchors: 0 verified, 0 not checked, 1 failed$/m);
  // Usage: --log-origin pairs with --log-key.
  const usage = await json(["verify", "--log-key", logPem, "--log-origin", "a", "--log-origin", "b"], env);
  assert.equal(usage.value.error.code, "USAGE", usage.stdout);
  // A stored receipt cannot be edited into "not checked" (or anything else): the receipt is inside the owner-signed
  // ANCHOR_RECORDED event of the persisted history. Each edit keeps the original owner signature; verify fails.
  const pristine = readFileSync(history, "utf8");
  const { eventHashBytes, recordHashBytes } = await import("../../core/src/hash.ts");
  // `rechain`: also recompute every record hash from the edited event on (no secret is needed for that), so only the
  // owner's control signature over the receipt can catch the edit.
  const tamper = async (label, edit, rechain = false) => {
    const lines = pristine.split("\n");
    const at = lines.findIndex((l) => l.includes('"ANCHOR_RECORDED"'));
    assert.ok(at > 0, "the anchor event is in the file");
    const record = JSON.parse(lines[at]);
    const event = record.event ?? record;
    const signature = JSON.stringify(event.data.controlAuthorization);
    edit(event.data.receipt);
    assert.equal(JSON.stringify(event.data.controlAuthorization), signature, `${label}: the original owner signature is kept`);
    lines[at] = JSON.stringify(record);
    if (rechain) {
      for (let q = at; q < lines.length && lines[q] !== ""; q += 1) {
        const line = JSON.parse(lines[q]);
        assert.equal(line.version, "irontrellis-portable-file-store/2", "a format-2 store line");
        line.previousHash = JSON.parse(lines[q - 1]).recordHash;
        line.recordHash = `0x${Buffer.from(recordHashBytes(Buffer.from(line.previousHash.slice(2), "hex"), eventHashBytes(line.event), q)).toString("hex")}`;
        lines[q] = JSON.stringify(line);
      }
    }
    writeFileSync(history, lines.join("\n"));
    const r = await json(["verify"], env);
    assert.equal(r.code, 1, `${label}: ${r.stdout}`);
    assert.notEqual(r.value.ok, true, label);
    assert.equal(r.value.rekor, undefined, `${label}: nothing is classified, the history does not open`);
    writeFileSync(history, pristine);
    const e = r.value.error;
    return [e.code, e.context?.position === at, e.context?.code ?? (/record integrity check failed/.test(e.message) ? "record integrity" : e.message)];
  };
  // (a) only the log origin, to an untrusted one.
  // The record hash fires first (INVALID_HISTORY, record integrity, at the anchor's position); with the chain recomputed,
  // the owner signature does (CONTROL_AUTHORIZATION_INVALID).
  const toOrigin = (receipt) => { assert.equal(receipt.log.origin, log.log.origin); receipt.log.origin = "untrusted.irontrellis.test"; };
  const toProof = (receipt) => { receipt.entry.inclusionProof.hashes[0] = Buffer.alloc(32, 7).toString("base64"); };
  assert.deepEqual(await tamper("origin", toOrigin), ["INVALID_HISTORY", true, "record integrity"]);
  assert.deepEqual(await tamper("proof hash", toProof), ["INVALID_HISTORY", true, "record integrity"]);
  assert.deepEqual(await tamper("origin, rechained", toOrigin, true), ["INVALID_HISTORY", true, "CONTROL_AUTHORIZATION_INVALID"]);
  assert.deepEqual(await tamper("proof hash, rechained", toProof, true), ["INVALID_HISTORY", true, "CONTROL_AUTHORIZATION_INVALID"]);
  // The restored file verifies again.
  ok(await json(["verify"], env));
});
