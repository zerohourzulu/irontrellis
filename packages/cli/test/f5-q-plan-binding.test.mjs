// The override's planned head binds the authoritative write and the anchor handoff (the Coordinator's rulings
// 20261123T044914Z, O1 and O2; 20261123T065313Z, P1-P3; 20261123T072701Z, Q1-Q3; 20261123T083826Z, R1-R2). The guarantee,
// word for word:
// "A moved head refuses before any effect-bearing history signature is sent or stored, before any mutation,
// registration or publication send, and before any history change. A signed local audit intent, an ordinary read-only
// witness freshness request, and a signature made in memory but never sent or stored may come before the refusal. In a
// co-signing ceremony, approvals that other owners sign while the command waits may already be stored when the move is
// detected; the command then refuses and marks the ceremony's prepared request superseded, so none of its approvals can
// be used. If it cannot write that mark, it says so and names the file to remove."
// Each control runs the real command in this process (main), and a test seam (OVERRIDE_PLAN) moves the history, or
// changes its target, with a second CLI process or a file operation at the named point. The ceremony controls are in
// f5-q-plan-ceremony.test.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { runBounded } from "./support/bounded-child.mjs";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { approveHelperForTest } from "./support/windows-helper.mjs";
import { canSymlink } from "./support/links.mjs";
import { serve, pemOf } from "./support/rekor-fixture.mjs";
import { fakeRekorV2 } from "../../core/test/helpers/fake-rekor.mjs";
import { baseHistory, copyFixture } from "../../core/test/support/f5-fixture.mjs";
import { witnessedBackup } from "./support/cosign-fixture.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const core = await import("@ramex-labs/irontrellis");
const { main } = await import("../dist/cli.js");
const { OVERRIDE_PLAN } = await import("#test-seams");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
const cli = async (args) => {
  let stdout = "", stderr = "";
  const code = await main([...args, "--json"], { stdout: (s) => { stdout += s; }, stderr: (s) => { stderr += s; } });
  let value; try { value = JSON.parse(stdout); } catch { value = undefined; }
  return { code, value, text: stdout + stderr };
};
let movers = 0;
/** A second CLI process, asynchronous so that a witness in this process can answer it. */
// MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
const cliChild = (args) => runBounded(process.execPath, [BIN, ...args, "--json"], { env, stdio: ["ignore", "pipe", "pipe"] })
  .then(({ code, stdout, stderr }) => { const out = stdout + stderr; if (code !== 0) throw new Error(args.join(" ") + " failed: " + out); return out; });
/** Another writer appends an event. */
const move = (history) => cliChild(["agent", "create", "mover-" + (movers += 1), "--history", history]);
const listing = (dir) => readdirSync(dir).sort().map((name) => { const s = statSync(join(dir, name)); return [name, s.size, createHash("sha256").update(readFileSync(join(dir, name))).digest("hex")]; });
const without = (rows, name) => rows.filter((r) => r[0] !== name);
const logLines = (file) => readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
let clock = Date.now();
const now = () => (clock += 1);
const WITNESS_CACHE_PATH = /^witnesses\.[^.]+\.(latest|checkpoint|fetchedAt|seal)(\.|$)/;
/** The paths (a.b.c) at which two JSON values differ. */
const changedPaths = (a, b, at = "") => {
  if (JSON.stringify(a) === JSON.stringify(b)) return [];
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object" || Array.isArray(a) !== Array.isArray(b)) return [at.slice(1)];
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((k) => changedPaths(a[k], b[k], at + "." + k));
};
const tempRoot = (name) => tracked(mkdtempSync(join(realpathSync(tmpdir()), "f5-q-plan-" + name + "-")));

/** The override's disposition log: its one intent is signed by the owner key, and closed not-applied; nothing else in it. */
function assertStaleIntent(logFile, path, ownerKey, earlier = 0) {
  const lines = logLines(logFile).slice(earlier); // the lines this command wrote
  const intents = lines.filter((l) => l.kind === "intent" && l.path === path);
  assert.equal(intents.length, 1, JSON.stringify(lines.map((l) => l.kind)));
  assert.deepEqual(intents[0].key, { id: ownerKey.keyId, role: "owner", scheme: ownerKey.scheme }, "the intent names the owner key");
  const outcomes = lines.filter((l) => l.kind === "outcome" && l.intentId === intents[0].intentId);
  assert.deepEqual(outcomes.map((o) => o.result), ["not-applied"]);
  assert.equal(lines.length, 2, "the intent and its outcome, nothing else: " + JSON.stringify(lines.map((l) => l.kind)));
  // The signature verifies against the owner key (the disposition log's own check, as dispositions record uses it).
  const credential = (keyId, role) => role === "owner" && keyId === ownerKey.keyId ? ownerKey.credential : undefined;
  const imported = core.logImports(core.readDispositionLog(logFile), intents[0].history.historyId, () => false, credential, { acceptUnbound: true }).imports
    .filter((i) => i.intentId === intents[0].intentId);
  assert.deepEqual(imported.map((i) => [i.outcome, i.intentSignature, i.outcomeSignature]), [["not-applied", "VERIFIED", "VERIFIED"]]);
}

test("O1: with the owner key file as a synchronous intent signer, a moved head refuses; the stale intent is signed and closed not-applied, nothing else is signed or sent", async (t) => {
  const root = tempRoot("o1");
  const base = await baseHistory(join(root, "h"), 0, { now });
  const historyFile = base.historyFile, dir = join(root, "h");
  const witness = await startFakeWitness({ name: "f5-q-plan-o1", seed: 931 });
  t.after(() => witness.close());
  // Bound with requireOnOpen, so the writer's reader asks the witness for its signed latest head before it reads: the one
  // read-only freshness request the guarantee allows before the refusal.
  await cliChild(["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--mode", "sync", "--require-on-open", "--cache-ms", "0", "--history", historyFile]);
  const ownerKey = core.loadOwnerKeyFile(core.ownerKeyPathFor(historyFile));
  const atStart = witness.state.requests.length;
  let afterMove, sentBeforeMove, moved;
  OVERRIDE_PLAN.afterPlan = async () => {
    delete OVERRIDE_PLAN.afterPlan;
    sentBeforeMove = witness.state.requests.slice(atStart);
    await move(historyFile);
    afterMove = witness.state.requests.length;
    moved = { bytes: readFileSync(historyFile), pin: readFileSync(historyFile + ".head"), files: listing(dir), witnessState: JSON.parse(readFileSync(historyFile + ".witness.json", "utf8")) };
  };
  t.after(() => { delete OVERRIDE_PLAN.afterPlan; });
  const r = await cli(["owner", "rotate-key", "--reset-policy", "--reason", "o1 control: the history moves", "--history", historyFile]);
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  // MR-170/MR-173 (f22 step 4; FLIPS-02: cli owner rotate-key rows, d): the override's intent was written, so the refusal of this
  // multi-step command says files may have been written (LAYER-DESIGN-02 §3), after the sentence the site authored.
  assert.match(r.value.error.message, /The requested operation was not applied\. Run the command again\. Some files may have been written; check irontrellis owner status\.$/);
  assert.deepEqual(sentBeforeMove, [], "the planning and the intent asked no witness");
  const after = witness.state.requests.slice(afterMove);
  t.diagnostic("witness requests after the move: " + JSON.stringify(after));
  assert.deepEqual(after.filter((q) => !q.startsWith("GET ")), [], "no mutation, registration or publication send: only read-only requests");
  // The freshness check (openReader's store.checkWitnesses()): the witness's signed checkpoint and its signed latest head
  // for this history (witness-client.ts checkpoint() and history()), both GETs.
  assert.deepEqual(after.map((q) => q.replace(/0x[0-9a-f]{64}$/, "<id>")).sort(), ["GET /v1/checkpoint", "GET /v1/histories/<id>"], "the only requests are the read-only freshness check");
  assert.deepEqual(readFileSync(historyFile), moved.bytes, "no history change");
  assert.deepEqual(readFileSync(historyFile + ".head"), moved.pin, "no pin signed");
  assert.equal(existsSync(core.pendingRotationPathFor(historyFile)), false, "no rotation prepared");
  const log = historyFile + ".dispositions.jsonl";
  // The freshness answer is cached beside the history under the owner's cache seal (witness-state.ts sealCachedLatest), as
  // every reader under requireOnOpen caches it: only that cache changes in the witness state file.
  const state = JSON.parse(readFileSync(historyFile + ".witness.json", "utf8"));
  const changed = changedPaths(moved.witnessState, state);
  t.diagnostic("witness state fields changed by the freshness check: " + JSON.stringify(changed));
  assert.deepEqual(changed.filter((p) => !WITNESS_CACHE_PATH.test(p)), [], "only the cached witness answer changed (nothing queued to send): " + JSON.stringify(changed));
  const others = (rows) => without(without(rows, log.slice(dir.length + 1)), "history.jsonl.witness.json");
  assert.deepEqual(others(listing(dir)), others(moved.files), "no other file written");
  assertStaleIntent(log, "owner rotate-key --reset-policy", ownerKey);
});

test("O2 (a): the history moves between planning and the anchor handoff: refused, no submission to the log, nothing signed beyond the intent", async (t) => {
  const root = tempRoot("anchor"), historyFile = join(root, "h.jsonl");
  const init = spawnSyncBounded(process.execPath, [BIN, "init", "--no-next-key", "--reason", "test: anchor plan binding history", "--history", historyFile, "--json"], { encoding: "utf8", env }, 60_000);
  assert.equal(init.status, 0, init.stdout + init.stderr);
  const log = fakeRekorV2({ origin: "plan-binding.irontrellis.test" });
  const url = await serve(t, log);
  const logPem = join(root, "log.pem");
  writeFileSync(logPem, pemOf(log));
  const ownerKey = core.loadOwnerKeyFile(core.ownerKeyPathFor(historyFile));
  const disp = historyFile + ".dispositions.jsonl";
  const earlier = existsSync(disp) ? logLines(disp).length : 0; // init's own override lines
  let moved, requestsAtMove, signedAtMove;
  // Count what the anchor's owner signer is asked to sign (the Coordinator's ruling 20261123T055453Z): every signHash call
  // with its purpose ("head-attestation" for attestHead), and every signHashSync call.
  const asked = [];
  OVERRIDE_PLAN.anchorSigner = (signer) => ({
    ...signer,
    signHash: (hash, options) => { asked.push(options?.purpose ?? "signHash"); return signer.signHash(hash, options); },
    ...(signer.signHashSync === undefined ? {} : { signHashSync: (hash) => { asked.push("signHashSync"); return signer.signHashSync(hash); } }),
  });
  OVERRIDE_PLAN.afterPlan = async () => {
    delete OVERRIDE_PLAN.afterPlan;
    await move(historyFile);
    signedAtMove = asked.length;
    requestsAtMove = log.requests.length;
    moved = { bytes: readFileSync(historyFile), pin: readFileSync(historyFile + ".head"), files: listing(root) };
  };
  t.after(() => { delete OVERRIDE_PLAN.afterPlan; delete OVERRIDE_PLAN.anchorSigner; });
  const r = await cli(["anchor", "--kind", "rekor", "--url", url, "--log-key", logPem, "--log-origin", log.log.origin, "--allow-remote", "--reason", "a control: the history moves", "--history", historyFile]);
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  assert.ok(moved, "the history moved after planning");
  t.diagnostic("the anchor's owner signer was asked: " + JSON.stringify(asked));
  assert.deepEqual(asked.filter((purpose) => purpose === "head-attestation"), [], "zero head-attestation signatures: the signer is never asked to sign the stale head");
  assert.deepEqual(asked.slice(signedAtMove), [], "after the move the anchor's owner signer is asked for nothing");
  assert.equal(log.requests.length, requestsAtMove, "nothing was sent to the log after the move");
  assert.deepEqual(log.requests.filter((q) => (q.init?.method ?? "GET") === "POST"), [], "no submission to the log");
  assert.deepEqual(readFileSync(historyFile), moved.bytes, "no history change");
  assert.deepEqual(readFileSync(historyFile + ".head"), moved.pin, "no pin signed");
  assert.deepEqual(without(listing(root), "h.jsonl.dispositions.jsonl"), without(moved.files, "h.jsonl.dispositions.jsonl"), "no anchor receipt, attestation or other file written");
  assertStaleIntent(disp, "anchor --allow-remote", ownerKey, earlier);
});

test("O2 (b): the history moves before openWriter's authoritative open: refused, nothing written", async (t) => {
  const root = tempRoot("writer");
  const base = await baseHistory(join(root, "h"), 0, { now });
  const historyFile = base.historyFile, dir = join(root, "h");
  let moved;
  OVERRIDE_PLAN.beforeAuthoritativeOpen = async () => {
    delete OVERRIDE_PLAN.beforeAuthoritativeOpen;
    await move(historyFile);
    moved = { bytes: readFileSync(historyFile), files: listing(dir) };
  };
  t.after(() => { delete OVERRIDE_PLAN.beforeAuthoritativeOpen; });
  const r = await cli(["owner", "rotate-key", "--reset-policy", "--reason", "b control: the history moves", "--history", historyFile]);
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  assert.ok(moved, "the history moved after the reader's check, before the authoritative open");
  assert.deepEqual(readFileSync(historyFile), moved.bytes, "the history bytes are unchanged");
  const disp = "history.jsonl.dispositions.jsonl";
  assert.deepEqual(without(listing(dir), disp), without(moved.files, disp), "every side file is unchanged");
  assert.equal(existsSync(core.pendingRotationPathFor(historyFile)), false);
  assertStaleIntent(join(dir, disp), "owner rotate-key --reset-policy", core.loadOwnerKeyFile(core.ownerKeyPathFor(historyFile)));
});

test("P1: the planned target changes before the writer opens it (another file through the same path; another history at the same path): refused, nothing written or sent", async (t) => {
  // (i) Another file: the command names the history through a link; after planning the link names an exact copy (the same
  // history id and head), so only the resolved path differs from the plan. MR-464: an account that cannot make a link (a standard
  // Windows account; premise asserted in canSymlink) cannot make this move either; (ii) needs no link and runs everywhere.
  const disp = "history.jsonl.dispositions.jsonl";
  if (canSymlink()) {
  const root = tempRoot("target");
  const base = await baseHistory(join(root, "a"), 0, { now });
  const planned = base.historyFile, dirA = join(root, "a");
  const copy = copyFixture(dirA, join(root, "b")), dirB = join(root, "b");
  const link = join(root, "history-link.jsonl");
  symlinkSync(planned, link);
  let afterHook;
  OVERRIDE_PLAN.afterPlan = async () => {
    delete OVERRIDE_PLAN.afterPlan;
    unlinkSync(link);
    symlinkSync(copy, link);
    afterHook = { a: listing(dirA), b: listing(dirB) };
  };
  t.after(() => { delete OVERRIDE_PLAN.afterPlan; });
  const r = await cli(["owner", "rotate-key", "--reset-policy", "--reason", "p1 control: the path names another file", "--history", link]);
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  assert.equal(r.value.error.context?.reason, "TARGET_CHANGED", r.text);
  // MR-170/MR-173 (f22 step 4; FLIPS-02: cli owner rotate-key rows, d): the override's intent was written, so the refusal of this
  // multi-step command says files may have been written (LAYER-DESIGN-02 §3), after the sentence the site authored.
  assert.match(r.value.error.message, /The requested operation was not applied\. Run the command again\. Some files may have been written; check irontrellis owner status\.$/);
  assert.ok(afterHook, "the target changed after planning");
  const disp = "history.jsonl.dispositions.jsonl";
  assert.deepEqual(listing(dirB), afterHook.b, "the other file and its side files are unchanged");
  assert.deepEqual(without(listing(dirA), disp), without(afterHook.a, disp), "the planned history is unchanged");
  assert.equal(existsSync(core.pendingRotationPathFor(copy)), false);
  assertStaleIntent(join(dirA, disp), "owner rotate-key --reset-policy", core.loadOwnerKeyFile(core.ownerKeyPathFor(planned)));
  }

  // (ii) Another history at the same path: after planning, another history's files replace the planned one's.
  const root2 = tempRoot("identity");
  const first = await baseHistory(join(root2, "h"), 0, { now });
  const other = await baseHistory(join(root2, "other"), 0, { now });
  const dirH = join(root2, "h"), ownerKey = core.loadOwnerKeyFile(core.ownerKeyPathFor(first.historyFile));
  let replaced;
  OVERRIDE_PLAN.afterPlan = async () => {
    delete OVERRIDE_PLAN.afterPlan;
    for (const name of readdirSync(join(root2, "other"))) copyFileSync(join(root2, "other", name), join(dirH, name));
    replaced = listing(dirH);
  };
  const r2 = await cli(["owner", "rotate-key", "--reset-policy", "--reason", "p1 control: another history at the path", "--history", first.historyFile]);
  assert.equal(r2.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r2.text);
  assert.equal(r2.value.error.context?.reason, "HISTORY_REPLACED", r2.text);
  assert.ok(replaced, "the history was replaced after planning");
  assert.deepEqual(without(listing(dirH), disp), without(replaced, disp), "the history now at the path, and its side files, are unchanged");
  assert.notEqual(core.openHistoryStore(other.historyFile, { inspect: true, witness: false }).state().eventHistoryHashes[0], undefined);
  assertStaleIntent(join(dirH, disp), "owner rotate-key --reset-policy", ownerKey);
});

test("Q1: after planning, a link in the planned canonical path names another history with the same id and head: refused, nothing written", async (t) => {
  // MR-464: the control makes a folder link; an account that cannot (a standard Windows account) cannot make this move either.
  if (!canSymlink()) return;
  const root = tempRoot("q1");
  const base = await baseHistory(join(root, "a"), 0, { now });
  const planned = realpathSync(base.historyFile); // the canonical path the plan keeps
  const copy = copyFixture(join(root, "a"), join(root, "b"));
  let afterHook;
  OVERRIDE_PLAN.afterPlan = async () => {
    delete OVERRIDE_PLAN.afterPlan;
    // The folder in the planned path becomes a link to the copy: the planned path now resolves to another file.
    renameSync(join(root, "a"), join(root, "a-planned"));
    symlinkSync(join(root, "b"), join(root, "a"));
    afterHook = { planned: listing(join(root, "a-planned")), copy: listing(join(root, "b")) };
  };
  t.after(() => { delete OVERRIDE_PLAN.afterPlan; });
  const r = await cli(["owner", "rotate-key", "--reset-policy", "--reason", "q1 control: the planned path resolves elsewhere", "--history", planned]);
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  assert.equal(r.value.error.context?.reason, "TARGET_CHANGED", r.text);
  assert.equal(r.value.error.context?.plannedPath, planned);
  assert.equal(r.value.error.context?.foundPath, realpathSync(copy));
  assert.ok(afterHook, "the planned path changed resolution after planning");
  const disp = "history.jsonl.dispositions.jsonl";
  t.diagnostic("files beside the copy after the refusal: " + JSON.stringify(listing(join(root, "b")).map((f) => f[0])));
  assert.deepEqual(without(listing(join(root, "b")), disp), without(afterHook.copy, disp), "the other history and its side files are unchanged");
  assert.deepEqual(readFileSync(copy), readFileSync(join(root, "a-planned", "history.jsonl")), "neither history was written");
  assert.equal(existsSync(core.pendingRotationPathFor(copy)), false);
  assert.deepEqual(without(listing(join(root, "a-planned")), disp), without(afterHook.planned, disp), "the planned history is unchanged");
});

test("Q2: witness remove --accept-loss, the history moves between the inspection and the recovery handle: refused, nothing removed or sent", async (t) => {
  // Two copies behind the witness: the one planned on (one event behind) and an older one (two behind). After the
  // inspection, the older copy replaces the planned one: the same history id, another head, still a loss to accept.
  const { h, backup: older, w } = await witnessedBackup(t, { ownerPolicy: { threshold: 1 } });
  const planned = join(h.dir, "planned.jsonl");
  const copyHistory = (from, to) => {
    for (const suffix of ["", ".head", ".witness.json", ".anchors"]) if (existsSync(from + suffix)) writeFileSync(to + suffix, readFileSync(from + suffix), { mode: 0o600 });
    writeFileSync(core.ownerKeyPathFor(to), readFileSync(core.ownerKeyPathFor(from)), { mode: 0o600 });
  };
  copyHistory(h.history, planned);
  await cliChild(["agent", "create", "after-planned-copy", "--history", h.history]); // the witness moves on past the planned copy
  let moved, sentAtMove;
  OVERRIDE_PLAN.beforeRecoveryOpen = async () => {
    delete OVERRIDE_PLAN.beforeRecoveryOpen;
    copyHistory(older, planned);
    sentAtMove = w.state.requests.length;
    moved = { bytes: readFileSync(planned), head: readFileSync(planned + ".head"), witness: readFileSync(planned + ".witness.json") };
  };
  t.after(() => { delete OVERRIDE_PLAN.beforeRecoveryOpen; });
  const r = await cli(["witness", "remove", w.url, "--accept-loss", "--reason", "q2 control: the history moves", "--history", planned]);
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  assert.ok(moved, "the history moved between the inspection and the recovery handle");
  assert.deepEqual(readFileSync(planned), moved.bytes, "no WITNESSES_UNBOUND written");
  assert.deepEqual(readFileSync(planned + ".head"), moved.head);
  assert.deepEqual(readFileSync(planned + ".witness.json"), moved.witness, "the witness binding state is unchanged");
  assert.deepEqual(w.state.requests.slice(sentAtMove).filter((q) => !q.startsWith("GET ")), [], "nothing sent to the witness");
  const bound = core.openHistoryStore(planned, { inspect: true, witness: false }).state().boundWitnesses.map((b) => b.url);
  assert.ok(bound.includes(w.url), "the witness is still bound");
});

test("a planned write on a requireOnOpen history with no cached witness answer (cacheMs 0) still runs when nothing moved", async (t) => {
  const root = tempRoot("gate");
  const base = await baseHistory(join(root, "h"), 0, { now });
  const witness = await startFakeWitness({ name: "f5-q-plan-gate", seed: 937 });
  t.after(() => witness.close());
  await cliChild(["witness", "add", witness.url, "--verifier-key", witness.verifierKey, "--mode", "sync", "--require-on-open", "--cache-ms", "0", "--history", base.historyFile]);
  approveHelperForTest(t); // MR-464: on Windows the rotation publishes through the f24 helper, approved for the test
  const r = await cli(["owner", "rotate-key", "--reset-policy", "--reason", "gate control: nothing moves", "--history", base.historyFile]);
  assert.equal(r.code, 0, r.text);
  assert.equal(r.value?.rotated, true, r.text);
});
