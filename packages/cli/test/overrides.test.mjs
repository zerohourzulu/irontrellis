// 4ge G3, the CLI side of an override (counterparty register/rotate --allow-key-rebind): the notice is shown, one comment
// is taken (--reason; off a terminal without it the command is refused before anything is done), the intent is written
// to the disposition log before the override, the event and its OVERRIDE_DISPOSITION_RECORDED land in ONE append, and
// the outcome follows. Below version set 2.3 the override is refused before any notice or intent. Build first.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { runBounded } from "./support/bounded-child.mjs";
import { chmodSync, closeSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { icacls, mySid } from "../../core/test/support/win32-acl.mjs";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const core = await import("@ramex-labs/irontrellis");
const { ownerOnlyModeEnforced, windowsFileRules } = await import(pathToFileURL(resolve(here, "../../core/dist/platform.js")).href);
function assertWindowsPremise() {
  assert.equal(process.platform, "win32");
  assert.equal(ownerOnlyModeEnforced(), false);
  assert.equal(windowsFileRules(), true);
}

function denyWindowsWrites(t, dir, file) {
  assertWindowsPremise();
  const sid = mySid();
  assert.match(sid, /^S-1-[0-9-]+$/);
  const principal = `*${sid}`;
  // Deny only write-data/add-file and append-data/add-subdirectory. Reads and ACL restoration still work.
  for (const path of [dir, file].filter(Boolean)) {
    t.after(() => icacls([path, "/remove:d", principal]));
    icacls([path, "/deny", `${principal}:(WD,AD)`]);
  }
  const probe = join(dir, "write-probe");
  assert.throws(() => closeSync(openSync(probe, "wx")), { code: /^(EACCES|EPERM)$/ });
  if (file !== undefined) assert.throws(() => closeSync(openSync(file, "a")), { code: /^(EACCES|EPERM)$/ });
}

function assertWindowsKill(result, step) {
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  assert.ok(Number.isInteger(result.status) && result.status !== 0, result.stderr);
  assert.match(result.stdout, new RegExp(`^CUT ${step}$`, "m"));
}

// Use file URLs for the Windows worker imports and write the cut marker before the real kill.
const windowsMigrationWorker = `
  import { writeSync } from "node:fs";
  const [seamsUrl, cliUrl, ...args] = process.argv.slice(1);
  const { setMigrationCutHookForTests } = await import(seamsUrl);
  const { main } = await import(cliUrl);
  // MR-302 (3): cleared even when the command ends without reaching the cut (the kill normally ends this child first).
  try {
    setMigrationCutHookForTests(name => {
      if (name !== "plan-written") return;
      writeSync(1, "CUT plan-written\\n");
      process.kill(process.pid, "SIGKILL");
    });
    process.exitCode = await main(args);
  } finally { setMigrationCutHookForTests(undefined); }
`;
const run = (args, env = {}) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } }, 60_000);
  let value; try { value = JSON.parse(r.stdout); } catch { value = undefined; }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, value };
};
const events = (history) => core.openHistoryStore(history, { inspect: true, witness: false }).state().events;
const logLines = (path) => existsSync(path) ? readFileSync(path, "utf8").split("\n").filter((l) => l !== "").map((l) => JSON.parse(l)) : [];
const COMMENT = "the shop restored its old key after a failed rotation";
/** 4ge R7: an intent line carries the full notice text of its path (from the catalog), hashing to its noticeSha256. */
const noticeFields = (path) => { const n = core.noticeForPath(path); return { noticeId: n.noticeId, noticeSha256: core.noticeSha256(n.text), noticeText: n.text }; };
const historyIdOf = (history) => core.openHistoryStore(history, { inspect: true, witness: false }).state().eventHistoryHashes[0];

async function retiredCounterparty(t, versionSet) {
// The CLI names a history by its canonical path (cli/src/history.ts:159, by design), so every temp folder here is taken canonical too:
// on macOS tmpdir() is /var/folders/..., a link to /private/var/folders/... (GitHub's macOS runners included).
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-override-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, ...(versionSet === undefined ? {} : { versionSet }) });
  owner.close();
  const key = core.generateKeyPair("ed25519", "acme:1");
  const keyArg = `acme:1=${key.credential}`;
  assert.equal(run(["counterparty", "register", "acme", "--key", keyArg, "--history", history, "--json"]).code, 0);
  assert.equal(run(["counterparty", "retire", "acme", "--history", history, "--json"]).code, 0);
  return { dir, history, keyArg, log: `${history}.dispositions.jsonl` };
}

test("register --allow-key-rebind: off a terminal --reason is required, and nothing is done without it", async (t) => {
  const h = await retiredCounterparty(t);
  const before = events(h.history).length;
  const r = run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--history", h.history, "--json"]);
  assert.equal(events(h.history).length, before, "no event written");
  assert.equal(existsSync(h.log), false, "no intent written");
  assert.equal(r.code, 1);
  assert.equal(r.value.error.code, "OVERRIDE_REASON_REQUIRED");
  assert.match(r.stderr, /^NOTICE counterparty\.allow-key-rebind\/1$/m, "the notice is shown first");
});

test("register --allow-key-rebind --reason: the event and its disposition in ONE append; the log holds the intent, then done", async (t) => {
  const h = await retiredCounterparty(t);
  const before = events(h.history).length;
  const r = run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]);
  const all = events(h.history);
  assert.equal(all.length, before + 2, r.stderr);
  const [registered, record] = all.slice(-2);
  assert.deepEqual([registered.type, record.type], ["COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.deepEqual(record.data.coveredEventIds, [registered.id]);
  assert.deepEqual([record.data.path, record.data.noticeId, record.data.reason], ["counterparty register --allow-key-rebind", "counterparty.allow-key-rebind/1", COMMENT]);
  assert.equal(r.code, 0, r.stderr);
  const lines = logLines(h.log);
  assert.deepEqual(lines.map((l) => l.kind), ["intent", "outcome"]);
  assert.equal(lines[0].intentId, record.data.intentId, "the record carries the log's intent id");
  assert.deepEqual([lines[0].path, lines[0].reason, lines[0].noticeSha256], [record.data.path, COMMENT, record.data.noticeSha256]);
  assert.equal(lines[0].key?.role, "owner", "the owner key at hand signs the line");
  assert.equal(lines[1].result, "done");
  assert.deepEqual(lines[1].details.eventIds, [registered.id, record.id]);
  assert.equal(r.value.disposition.eventId, record.id);
  assert.ok(lines[0].args.every((a) => a.value !== COMMENT), "the comment is not repeated in args");
  assert.equal(core.replay(all).status, "ACCEPTED");
});

test("an override the engine refuses: the intent gets not-applied, nothing is written to the history", async (t) => {
  const h = await retiredCounterparty(t);
  assert.equal(run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]).code, 0);
  const before = events(h.history).length;
  // acme is ACTIVE again: registering it again is refused by the engine, after the intent was written.
  const r = run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]);
  assert.equal(events(h.history).length, before);
  assert.notEqual(r.code, 0);
  const lines = logLines(h.log);
  assert.deepEqual(lines.slice(-2).map((l) => [l.kind, l.result]), [["intent", undefined], ["outcome", "not-applied"]]);
});

test("a bad comment is refused before anything is done", async (t) => {
  const h = await retiredCounterparty(t);
  const before = events(h.history).length;
  for (const bad of ["", "x".repeat(201), "two\nlines"]) {
    const r = run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", bad, "--history", h.history, "--json"]);
    assert.equal(events(h.history).length, before);
    assert.equal(existsSync(h.log), false);
    // An empty value is refused by the argument parser itself (USAGE); the others by the comment rule.
    assert.equal(r.value.error.code, bad === "" ? "USAGE" : "OVERRIDE_REASON_INVALID", JSON.stringify(bad));
  }
});

test("below version set 2.3 the override is refused before any notice or intent (upgrade first)", async (t) => {
  const h = await retiredCounterparty(t, "2.2");
  const before = events(h.history).length;
  const r = run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]);
  assert.equal(events(h.history).length, before);
  assert.equal(existsSync(h.log), false);
  assert.equal(r.value.error.code, "OVERRIDE_NEEDS_VERSION_2_3");
  assert.match(r.value.error.message, /irontrellis upgrade --to 2\.4/);
  assert.doesNotMatch(r.stderr, /^NOTICE /m);
});

test("rotate --allow-key-rebind: the retirement and the registration are both covered; --disposition-log names the log", async (t) => {
  const h = await retiredCounterparty(t);
  assert.equal(run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]).code, 0);
  const elsewhere = join(h.dir, "elsewhere.jsonl");
  const r = run(["counterparty", "rotate", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--disposition-log", elsewhere, "--history", h.history, "--json"]);
  assert.equal(r.code, 0, r.stderr);
  const all = events(h.history);
  const [retired, registered, record] = all.slice(-3);
  assert.deepEqual([retired.type, registered.type, record.type], ["COUNTERPARTY_RETIRED", "COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED"]);
  assert.deepEqual(record.data.coveredEventIds, [retired.id, registered.id]);
  assert.deepEqual(logLines(elsewhere).map((l) => l.kind), ["intent", "outcome"], "--disposition-log names the log");
  assert.equal(r.value.dispositionEventId, record.id);
});

test("rotate --allow-key-rebind with a bad replacement (malformed credential; a key in use by another role): refused, nothing retired, nothing written (Astra G3 R2 item 3)", async (t) => {
  const h = await retiredCounterparty(t);
  assert.equal(run(["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]).code, 0);
  const ownerKey = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
  for (const bad of ["acme:2=0xnot-a-key", `acme:2=${ownerKey.credential}`]) {
    const before = events(h.history), logBefore = logLines(h.log);
    const r = run(["counterparty", "rotate", "acme", "--key", bad, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]);
    assert.equal(r.code, 1, `${bad}: ${r.stdout}`);
    assert.deepEqual(events(h.history), before, `${bad}: nothing written, the old keys not retired`);
    assert.equal(core.openHistoryStore(h.history, { inspect: true, witness: false }).state().counterparties.get("acme").status, "ACTIVE");
    const added = logLines(h.log).slice(logBefore.length);
    // Nothing took effect, so "not-applied" is the honest outcome (a usage refusal before the notice logs nothing at all).
    assert.ok(added.length === 0 || (added.length === 2 && added[0].kind === "intent" && added[1].result === "not-applied"), JSON.stringify(added));
  }
  // A good replacement: retirement, registration and record in ONE append.
  const fresh = core.generateKeyPair("ed25519", "acme:3");
  const ok = run(["counterparty", "rotate", "acme", "--key", `acme:3=${fresh.credential}`, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"]);
  assert.equal(ok.code, 0, ok.stderr);
  const [retired, registered, record] = events(h.history).slice(-3);
  assert.deepEqual([retired.type, registered.type, record.type, record.data.coveredEventIds], ["COUNTERPARTY_RETIRED", "COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED", [retired.id, registered.id]]);
});

test("owner rotate-key --emergency --reason: the comment is also the event's reason; the rotation and its disposition in ONE append", async (t) => {
  const h = await retiredCounterparty(t);
  const before = events(h.history).length;
  const comment = "the old owner key was on a laptop that was lost";
  const unconfirmed = run(["owner", "rotate-key", "--emergency", "--history", h.history, "--json"]);
  assert.equal(events(h.history).length, before, "nothing written without a comment off a terminal");
  assert.equal(unconfirmed.value.error.code, "OVERRIDE_REASON_REQUIRED");
  const r = run(["owner", "rotate-key", "--emergency", "--reason", comment, "--history", h.history, "--json"]);
  assert.equal(r.code, 0, r.stderr);
  const all = events(h.history);
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.equal(all.length, before + 3);
  assert.deepEqual([all.at(-1).type, all.at(-1).id], ["STATE_CHECKPOINT", r.value.checkpointEventId]);
  const [rotated, record] = all.slice(-3, -1);
  assert.deepEqual([rotated.type, record.type, rotated.data.reason, record.data.reason], ["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED", comment, comment]);
  assert.deepEqual([record.data.path, record.data.coveredEventIds], ["owner rotate-key --emergency", [rotated.id]]);
  assert.deepEqual(r.value.dispositionEventIds, [record.id]);
  assert.equal(r.value.reason, comment);
  assert.deepEqual(logLines(h.log).slice(-2).map((l) => [l.kind, l.path ?? l.result]), [["intent", "owner rotate-key --emergency"], ["outcome", "done"]]);
  assert.equal(core.replay(all).status, "ACCEPTED");
});

test("owner commit-next-key --emergency: historyHead is the disposition record's head; head stays the rotation's own (Astra G3 R2 item 4)", async (t) => {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-commit-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  assert.equal(run(["init", "--history", history, "--no-next-key", "--reason", "test: a history without a next key, committed later", "--json"]).code, 0);
  const r = run(["owner", "commit-next-key", "--emergency", "--reason", "test: commit with the witnesses down", "--history", history, "--json"]);
  assert.equal(r.code, 0, r.stderr);
  const all = events(history);
  const [rotated, record] = all.slice(-2);
  assert.deepEqual([rotated.type, record.type, record.data.path, record.data.coveredEventIds], ["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED", "owner commit-next-key --emergency", [rotated.id]]);
  assert.deepEqual([r.value.head.position, r.value.historyHead.position, r.value.historyHead.hash], [all.length - 2, all.length - 1, core.openHistoryStore(history, { inspect: true, witness: false }).state().head.hash]);
  const outcome = logLines(`${history}.dispositions.jsonl`).filter((l) => l.kind === "outcome").at(-1);
  assert.equal(outcome.details.head.position, all.length - 1, "the log's outcome names the history head");
});

test("--no-next-key: what notice edition 2 says is what happens, and a history that recorded edition 1 is still read", async (t) => {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-no-next-key-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const COMMENT = "test: a history without a next key", at = (name) => join(dir, `${name}.jsonl`), policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }));
  for (const name of ["planned", "enabled"]) {
    const init = run(["init", "--history", at(name), "--no-next-key", "--reason", COMMENT, "--json"]);
    assert.equal(init.code, 0, init.stderr);
    assert.match(init.stderr, /^NOTICE new-history\.no-next-key\/2$/m);
    assert.equal(events(at(name)).at(-1).data.noticeId, "new-history.no-next-key/2");
  }
  // "The owner key alone can then replace the owner key."
  const rotated = run(["owner", "rotate-key", "--history", at("planned"), "--json"]);
  assert.equal(rotated.code, 0, rotated.stderr);
  assert.equal(events(at("planned")).at(-1).data.nextKeyAuthorizations, undefined, "no next key took part");
  // "To enable recovery in the same step"
  const next = `${at("enabled")}.owner-next-key.json`;
  const recover = (name) => run(["owner", "recover", "--history", at(name), "--next-key", next, "--new-next-public-key", core.generateKeyPair("ed25519", "key:later").credential, "--yes", "--reason", COMMENT, "--json"]);
  const commit = run(["owner", "commit-next-key", "--owner-policy", policy, "--history", at("enabled"), "--json"]);
  assert.equal(commit.code, 0, commit.stderr);
  // Edition 1 in a signed history without a next key, as an earlier release wrote it.
  const first = core.OVERRIDE_NOTICES.find((n) => n.noticeId === "new-history.no-next-key/1");
  const owner = await core.createLocalOwner({ historyFile: at("earlier"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false, nextKey: false,
    genesisDispositions: [{ intentId: "1".repeat(32), path: "init --no-next-key", noticeId: first.noticeId, noticeSha256: core.noticeSha256(first.text), reason: COMMENT, intentAt: Date.now() - 1000, operator: { osUser: "ops", uid: 501, host: "build-1" } }] });
  owner.close();
  const verified = run(["verify", "--history", at("earlier"), "--json"]), shown = run(["dispositions", "show", "--history", at("earlier")]);
  assert.equal(verified.code, 0, verified.stderr);
  assert.match(shown.stdout, /notice new-history\.no-next-key\/1 \(FOUND in this release's catalog\)/);
  // "a lost owner key can't be replaced", unless recovery was enabled before
  for (const name of ["earlier", "enabled"]) rmSync(`${at(name)}.owner-key.json`);
  const lost = recover("earlier"), regained = recover("enabled");
  assert.notEqual(lost.code, 0); assert.equal(lost.value?.error?.context?.reason, "RECOVERY_NOT_ENABLED", lost.stdout);
  assert.equal(regained.code, 0, regained.stderr);
});

test("migrate killed (SIGKILL) at plan-written, then re-run with a NEW override: refused, nothing written; the plan's own overrides resume (Astra G3 R2 item 2)", async (t) => {
  const fixture = resolve(here, "../../reference-0.2/tests/fixtures/handover-history.jsonl");
  if (windowsFileRules()) {
    assertWindowsPremise();
    assert.ok(existsSync(fixture), `the vendored legacy fixture ${fixture} is required`);
  } else if (!existsSync(fixture)) { t.skip(`the vendored legacy fixture ${fixture} is absent`); return; }
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-migrate-kill-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const source = join(dir, "legacy.jsonl"), target = join(dir, "target.jsonl"), plan = `${target}.migration-plan.json`, log = `${target}.dispositions.jsonl`;
  copyFileSync(fixture, source);
  const comment = "test: the legacy fixture has no pinned head";
  const worker = windowsFileRules()
    ? ["--input-type=module", "-e", windowsMigrationWorker, pathToFileURL(resolve(here, "../../core/test/support/seams-live.mjs")).href, pathToFileURL(resolve(here, "../dist/cli.js")).href]
    : [resolve(here, "migrate-kill-worker.mjs"), "plan-written"];
  const killed = spawnSyncBounded(process.execPath, [...worker, "migrate", source, target, "--accept-unpinned-source", "--reason", comment, "--json"],
    { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } }, 120_000);
  if (windowsFileRules()) assertWindowsKill(killed, "plan-written");
  else assert.equal(killed.signal, "SIGKILL", killed.stderr);
  assert.match(killed.stdout, /^CUT plan-written$/m);
  assert.deepEqual([existsSync(plan), existsSync(target)], [true, false], "the plan is written, the target is not");
  const planned = JSON.parse(readFileSync(plan, "utf8"));
  assert.deepEqual(planned.overrides, ["migrate --accept-unpinned-source"]);
  const intentsBefore = logLines(log);
  // A new override on the re-run: refused before anything is written (no target, no new intent, the plan unchanged).
  const added = run(["migrate", source, target, "--accept-unpinned-source", "--no-next-key", "--reason", comment, "--json"]);
  assert.equal(added.code, 1, added.stdout);
  assert.deepEqual([added.value.error.code, added.value.error.context.reason], ["MIGRATION_UNSUPPORTED", "PLAN_MISMATCH"]);
  assert.match(added.value.error.message, /was made with migrate --accept-unpinned-source; this run uses migrate --accept-unpinned-source, migrate --no-next-key/);
  assert.equal(existsSync(target), false);
  assert.deepEqual(logLines(log), intentsBefore, "no new intent or outcome");
  assert.deepEqual(JSON.parse(readFileSync(plan, "utf8")), planned);
  // Dropping the plan's override is refused too (this source is also refused without it: it has no pin).
  const dropped = run(["migrate", source, target, "--json"]);
  assert.equal(dropped.code, 1, dropped.stdout);
  assert.equal(existsSync(target), false);
  // The plan's own override resumes: the target carries the plan's disposition (no new comment is taken).
  const resumed = run(["migrate", source, target, "--accept-unpinned-source", "--reason", comment, "--json"]);
  assert.equal(resumed.code, 0, resumed.stderr);
  const record = events(target).at(-1);
  // 4ge R7: the plan holds only the intent id and line hash; the record's id follows from the intent.
  assert.deepEqual([record.type, record.data.path, record.id], ["OVERRIDE_DISPOSITION_RECORDED", "migrate --accept-unpinned-source", `event:disposition:${planned.dispositions[0].intentId}`]);
});

test("migrate fails after its target was written (the fence beside the source cannot be written): the intent stays open, never not-applied (Astra G3 R2 item 5)", async (t) => {
  const fixture = resolve(here, "../../reference-0.2/tests/fixtures/handover-history.jsonl");
  if (windowsFileRules()) {
    assertWindowsPremise();
    assert.ok(existsSync(fixture), `the vendored legacy fixture ${fixture} is required`);
  } else if (!existsSync(fixture)) { t.skip(`the vendored legacy fixture ${fixture} is absent`); return; }
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-migrate-partial-"))));
  if (!windowsFileRules()) t.after(() => rmSync(dir, { recursive: true, force: true }));
  // The source sits in a folder this user cannot write to: the fence beside it, the last step, fails after the target.
  const archive = join(dir, "archive"); mkdirSync(archive);
  const source = join(archive, "legacy.jsonl"), target = join(dir, "target.jsonl"), log = `${target}.dispositions.jsonl`;
  copyFileSync(fixture, source);
  if (windowsFileRules()) denyWindowsWrites(t, archive);
  else chmodSync(archive, 0o555);
  let r;
  try { r = run(["migrate", source, target, "--accept-unpinned-source", "--reason", "test: the legacy fixture has no pinned head", "--json"]); } finally { if (!windowsFileRules()) chmodSync(archive, 0o755); }
  assert.notEqual(r.code, 0, r.stdout);
  assert.equal(existsSync(target), true, `the target file was written before the failure: ${r.stdout}`);
  if (windowsFileRules()) assert.equal(existsSync(`${source}.migrated`), false, "the source fence was never written");
  assert.match(r.stderr, /The override failed after it partly took effect \(the target history .* was written\)/);
  const advice = r.stderr.match(/Review eligible intents with (irontrellis dispositions record --dry-run [^\n]+)/)?.[1];
  assert.ok(advice, r.stderr);
  const { shellWord } = await import("../dist/output.js");
  const files = ` --history ${shellWord(target)} --disposition-log ${shellWord(log)}`;
  assert.ok(advice.endsWith(files), advice);
  const args = advice.slice("irontrellis ".length, -files.length).split(" ");
  const preview = run([...args, "--history", target, "--disposition-log", log]);
  assert.equal(preview.code, 0, preview.stderr);
  assert.match(preview.stdout, /NOTHING TO IMPORT/);
  assert.ok(events(target).some(e => e.type === "OVERRIDE_DISPOSITION_RECORDED" && e.data.path === "migrate --accept-unpinned-source"));
  const intent = logLines(log).find((l) => l.kind === "intent");
  assert.equal(intent.path, "migrate --accept-unpinned-source");
  assert.deepEqual(logLines(log).filter((l) => l.kind === "outcome"), [], "no outcome: the intent stays open for reconcile");
});

test("an unwritten outcome prints working advice for a history and for a history-free log", async (t) => {
  const h = await retiredCounterparty(t);
  const { withOverrides } = await import("../dist/overrides.js");
  const { shellWord } = await import("../dist/output.js");
  for (const historyBound of [true, false]) {
    const log = join(h.dir, historyBound ? "history advice.log" : "per-user advice.log");
    const before = readFileSync(h.history);
    const path = historyBound ? "verify --no-remote" : "export verify --allow-unauthenticated-start";
    const ctx = { uses: [{ path, readOnly: true }], explicitLog: log, args: [],
      comment: { given: "check incomplete outcomes", isTTY: false }, keyUnavailable: "test", show: () => {},
      ...(historyBound ? { historyPath: h.history, history: { historyId: historyIdOf(h.history) } } : {}) };
    const result = await withOverrides(ctx, async () => {
      // Keep the real intent bytes. An unavailable log at finish makes the outcome append fail.
      renameSync(log, log + ".saved");
      mkdirSync(log);
    });
    rmSync(log, { recursive: true });
    renameSync(log + ".saved", log);
    const warning = result.warnings.find(w => w.includes("the outcome could not be written"));
    assert.ok(warning, result.warnings.join("\n"));
    const advice = warning.slice(warning.lastIndexOf("irontrellis ") + "irontrellis ".length);
    const files = (historyBound ? ` --history ${shellWord(h.history)}` : "") + ` --disposition-log ${shellWord(log)}`;
    assert.ok(advice.endsWith(files), advice);
    const args = advice.slice(0, -files.length).split(" ");
    const shown = run([...args, ...(historyBound ? ["--history", h.history] : []), "--disposition-log", log, "--json"]);
    assert.equal(shown.code, 0, shown.stderr);
    if (historyBound) assert.ok(shown.value.imports.some(row => row.path === path));
    else assert.deepEqual(shown.value.open, [core.openIntents(core.readDispositionLog(log))[0].intentId]);
    assert.deepEqual(readFileSync(h.history), before);
  }
});

test("dispositions show and record: the log's settled intents are imported once as LOG_IMPORT records; a dry run writes nothing", async (t) => {
  const h = await retiredCounterparty(t);
  const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
  const intent = core.appendIntent(h.log, { ...noticeFields("verify --accept-rollback"), path: "verify --accept-rollback", readOnly: false, reason: COMMENT, args: [], history: { historyId: historyIdOf(h.history) } }, { signer: { signer, role: "owner" } });
  core.appendOutcome(h.log, intent.intentId, "done", {}, { signer: { signer, role: "owner" } });
  const shown = run(["dispositions", "show", "--history", h.history, "--json"]);
  assert.equal(shown.code, 0, shown.stderr);
  assert.deepEqual([shown.value.notImported, shown.value.logs[0].intents[0].outcome, shown.value.log], [1, "done", h.log]);
  assert.equal(shown.value.logs[0].intents[0].notice.status, "FOUND", "the notice resolves in this release's catalog (4ge R7)");
  const before = events(h.history).length;
  const dry = run(["dispositions", "record", "--dry-run", "--history", h.history, "--json"]);
  assert.equal(events(h.history).length, before, "the dry run wrote nothing");
  assert.deepEqual(dry.value.imports.map((i) => i.intentId), [intent.intentId]);
  const r = run(["dispositions", "record", "--history", h.history, "--json"]);
  assert.equal(r.code, 0, r.stderr);
  const record = events(h.history).at(-1);
  assert.deepEqual([record.type, record.data.recordedFrom, record.data.intentId, record.data.log.intentSignature], ["OVERRIDE_DISPOSITION_RECORDED", "LOG_IMPORT", intent.intentId, "VERIFIED"]);
  assert.equal(r.value.recorded[0].eventId, record.id);
  const again = run(["dispositions", "record", "--history", h.history, "--json"]);
  assert.deepEqual([again.code, again.value.recorded.length, events(h.history).length], [0, 0, before + 1], "nothing imported twice");
  assert.equal(run(["dispositions", "show", "--history", h.history, "--json"]).value.notImported, 0);
});

test("status and verify name the disposition log and how many dispositions are not yet in the signed history", async (t) => {
  const h = await retiredCounterparty(t);
  const quiet = run(["status", "--history", h.history, "--json"]);
  assert.equal(quiet.value.dispositions.exists, false);
  assert.doesNotMatch(run(["status", "--history", h.history]).stdout, /dispositions /, "no log, no line");
  core.appendIntent(h.log, { ...noticeFields("verify --no-remote"), path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: historyIdOf(h.history) } }, { keyUnavailable: "test" });
  const st = run(["status", "--history", h.history, "--json"]);
  assert.deepEqual([st.value.dispositions.log, st.value.dispositions.notImported], [h.log, 1]);
  assert.match(run(["status", "--history", h.history]).stdout, /1 disposition is not yet in the signed history: irontrellis dispositions record/);
  const v = run(["verify", "--history", h.history, "--json"]);
  assert.equal(v.value.dispositions.notImported, 1);
});

test("concurrent embedded invocations: each override notice reaches only the io of the invocation that caused it (Astra G3 R5 item 3)", async (t) => {
  const { main } = await import("../dist/cli.js");
  const a = await retiredCounterparty(t), b = await retiredCounterparty(t), c = await retiredCounterparty(t);
  const capture = () => { const io = { out: "", err: "" }; return [io, { stdout: (s) => { io.out += s; }, stderr: (s) => { io.err += s; } }]; };
  const [ioA, sinkA] = capture(), [ioB, sinkB] = capture(), [ioC, sinkC] = capture();
  const override = (h) => ["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"];
  // Started together; the status call starts last (with one module-level sink, every notice went to the last caller's io).
  const codes = await Promise.all([main(override(a), sinkA), main(override(b), sinkB), main(["status", "--history", c.history, "--json"], sinkC)]);
  assert.deepEqual(codes, [0, 0, 0], ioA.err + ioB.err + ioC.err);
  const notices = (text) => text.split("NOTICE counterparty.allow-key-rebind/1").length - 1;
  assert.deepEqual([notices(ioA.err), notices(ioB.err), notices(ioC.err)], [1, 1, 0], JSON.stringify([ioA.err, ioB.err, ioC.err]));
  for (const h of [a, b]) assert.deepEqual(logLines(h.log).map((l) => l.kind), ["intent", "outcome"]);
});

// ---------------------------------------------------------------- 4ge G3 R7 (Astra-Sec's findings; the real CLI and core)

test("R7 (D1): show and verify resolve every notice: the text when FOUND, a prominent UNKNOWN or HASH_MISMATCH otherwise", async (t) => {
  const h = await retiredCounterparty(t);
  const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
  const owner = { signer: { signer, role: "owner" } };
  const hid = historyIdOf(h.history);
  const sha = (text) => core.noticeSha256(text);
  const unknownText = "A notice this release never shipped.";
  const found = core.appendIntent(h.log, { ...noticeFields("verify --no-remote"), path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, owner);
  const unknown = core.appendIntent(h.log, { noticeId: "test.never-shipped/1", noticeSha256: sha(unknownText), noticeText: unknownText, path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, owner);
  const otherText = `${core.noticeForPath("verify --no-remote").text} (an older wording)`;
  const mismatch = core.appendIntent(h.log, { noticeId: core.noticeForPath("verify --no-remote").noticeId, noticeSha256: sha(otherText), noticeText: otherText, path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, owner);
  for (const i of [found, unknown, mismatch]) core.appendOutcome(h.log, i.intentId, "done", {}, owner);
  const shown = run(["dispositions", "show", "--history", h.history]);
  assert.equal(shown.code, 0, shown.stderr);
  assert.match(shown.stdout, /notice verify\.no-remote\/1 \(FOUND in this release's catalog\):/);
  assert.match(shown.stdout, /!! NOTICE UNKNOWN: test\.never-shipped\/1 is not in this release's catalog/);
  assert.match(shown.stdout, /A notice this release never shipped\./, "the text the line carried, its hash matching");
  assert.match(shown.stdout, /!! NOTICE HASH_MISMATCH: the text of verify\.no-remote\/1 in this release differs from the text shown/);
  const json = run(["dispositions", "show", "--history", h.history, "--json"]).value;
  assert.deepEqual(json.logs[0].intents.map((i) => i.notice.status), ["FOUND", "UNKNOWN", "HASH_MISMATCH"]);
  assert.equal(run(["dispositions", "record", "--history", h.history, "--json"]).code, 0);
  const v = run(["verify", "--history", h.history, "--json"]);
  assert.deepEqual(v.value.recordedDispositions.map((r) => r.notice.status), ["FOUND", "UNKNOWN", "HASH_MISMATCH"]);
  const vh = run(["verify", "--history", h.history]).stdout;
  assert.match(vh, /!! NOTICE UNKNOWN/);
  assert.match(vh, /!! NOTICE HASH_MISMATCH/);
});

test("R7: a command that returns a nonzero exit closes its intent as failed, never done (the real withOverrides)", async (t) => {
  const { withOverrides } = await import("../dist/overrides.js");
  const h = await retiredCounterparty(t);
  const ctx = { uses: [{ path: "verify --no-remote", readOnly: true }], comment: { given: COMMENT, isTTY: false, ask: async () => "" }, args: [],
    historyPath: h.history, history: { historyId: historyIdOf(h.history) }, keyUnavailable: "a test", show: () => {} };
  await withOverrides(ctx, async () => ({ exit: 1, json: {}, render: () => {} }));
  await withOverrides(ctx, async () => ({ exit: 0, json: {}, render: () => {} }));
  const outcomes = logLines(h.log).filter((l) => l.kind === "outcome");
  assert.deepEqual(outcomes.map((o) => [o.result, o.details.exit]), [["failed", 1], ["done", undefined]]);
});

test("R7 (sticky log): after the history's folder turns read-only, a write is refused, not moved to the per-user log; status still counts the first log", async (t) => {
  const h = await retiredCounterparty(t);
  const home = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-home-"))));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const env = { IRONTRELLIS_HOME: home };
  const first = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], env);
  assert.equal(first.code, 0, first.stderr);
  assert.equal(existsSync(`${h.history}.dispositions-binding.json`), true, "the log is recorded at first use");
  if (windowsFileRules()) {
    await t.test("bound log write is denied by the Windows ACL", (acl) => {
      denyWindowsWrites(acl, dirname(h.history), h.log);
      const before = readFileSync(h.log);
      checkRefusal();
      assert.deepEqual(readFileSync(h.log), before);
    });
    return;
  }
  chmodSync(dirname(h.history), 0o555);
  try {
    checkRefusal();
  } finally { chmodSync(dirname(h.history), 0o755); }

  function checkRefusal() {
    const second = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], env);
    assert.equal(second.code, 1, second.stdout);
    assert.match(second.stdout + second.stderr, /DISPOSITION_LOG_UNAVAILABLE|could not be written/);
    const perUser = join(home, "dispositions", `${historyIdOf(h.history).replace(/^0x/, "")}.jsonl`);
    assert.equal(existsSync(perUser), false, "nothing moved to the per-user log");
    const st = run(["status", "--history", h.history, "--json"], env).value.dispositions;
    assert.deepEqual([st.logs.length, st.logs[0].log, st.logs[0].notImported], [1, h.log, 1]);
  }
});

test("R7 (sticky log): two logs holding lines with none chosen: a write refuses until --disposition-log chooses; status lists both", async (t) => {
  const h = await retiredCounterparty(t);
  const home = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-home-"))));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const env = { IRONTRELLIS_HOME: home };
  const hid = historyIdOf(h.history);
  const perUser = join(home, "dispositions", `${hid.replace(/^0x/, "")}.jsonl`);
  mkdirSync(dirname(perUser), { recursive: true });
  for (const log of [h.log, perUser]) core.appendIntent(log, { ...noticeFields("verify --no-remote"), path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, { keyUnavailable: "a test" });
  const refused = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], env);
  assert.equal(refused.code, 1);
  assert.match(refused.stdout + refused.stderr, /DISPOSITION_LOG_AMBIGUOUS/);
  const st = run(["status", "--history", h.history, "--json"], env).value.dispositions;
  assert.deepEqual([st.logs.length, st.notImportedTotal], [2, 2]);
  assert.match(run(["status", "--history", h.history], env).stdout, /2 logs hold this history's dispositions/);
  const chosen = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--disposition-log", perUser, "--json"], env);
  assert.equal(chosen.code, 0, chosen.stderr);
  const after = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], env);
  assert.equal(after.code, 0, after.stderr);
  assert.equal(logLines(perUser).filter((l) => l.kind === "intent").length, 3, "the chosen log is used from then on");
  assert.equal(logLines(h.log).filter((l) => l.kind === "intent").length, 1);
});

test("R7: record shows each line's signature and binding and the log head change; unsigned lines and unbound intents need explicit flags", async (t) => {
  const h = await retiredCounterparty(t);
  const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
  const hid = historyIdOf(h.history);
  const unsigned = core.appendIntent(h.log, { ...noticeFields("verify --no-remote"), path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, { keyUnavailable: "a test" });
  core.appendOutcome(h.log, unsigned.intentId, "done", {}, { keyUnavailable: "a test" });
  const dry = run(["dispositions", "record", "--dry-run", "--history", h.history, "--json"]);
  assert.equal(dry.code, 0, dry.stderr);
  assert.deepEqual([dry.value.imports[0].intentSignature, dry.value.imports[0].historyBinding, dry.value.logHead.from, dry.value.needsConfirmation], ["UNSIGNED", "MATCHES", null, [unsigned.intentId]]);
  const refused = run(["dispositions", "record", "--history", h.history, "--json"]);
  assert.equal(refused.code, 1);
  assert.match(refused.stdout + refused.stderr, /DISPOSITION_IMPORT_UNCONFIRMED/);
  const accepted = run(["dispositions", "record", "--accept-unsigned", "--reviewed-head", dry.value.reviewToken, "--history", h.history, "--json"]);
  assert.equal(accepted.code, 0, accepted.stderr);
  assert.deepEqual([events(h.history).at(-1).data.log.intentSignature, events(h.history).at(-1).data.originHistoryId], ["UNSIGNED", hid]);
  // An intent written before the history existed names no history id: it needs --include-unbound.
  const unbound = core.appendIntent(h.log, { ...noticeFields("verify --no-remote"), path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [] }, { signer: { signer, role: "owner" } });
  core.appendOutcome(h.log, unbound.intentId, "done", {}, { signer: { signer, role: "owner" } });
  const noFlag = run(["dispositions", "record", "--history", h.history, "--json"]);
  assert.equal(noFlag.code, 1);
  assert.match(noFlag.stdout + noFlag.stderr, /DISPOSITION_LINE_UNBOUND/);
  const dry2 = run(["dispositions", "record", "--dry-run", "--history", h.history, "--json"]).value;
  assert.deepEqual([dry2.imports[0].historyBinding, dry2.logHead.from !== null], ["OWNER_CONFIRMED_UNBOUND", true]);
  const included = run(["dispositions", "record", "--include-unbound", "--reviewed-head", dry2.reviewToken, "--history", h.history, "--json"]);
  assert.equal(included.code, 0, included.stderr);
  assert.equal(events(h.history).at(-1).data.historyBinding, "OWNER_CONFIRMED_UNBOUND");
});

test("R7: a comment holding a direction-changing character is refused, naming it", async (t) => {
  const h = await retiredCounterparty(t);
  const r = run(["verify", "--no-remote", "--reason", "approved ‮denied", "--history", h.history, "--json"]);
  assert.equal(r.code, 1);
  assert.match(r.stdout + r.stderr, /U\+202E/);
  assert.equal(logLines(h.log).length, 0, "nothing recorded");
});

// ---- 4ge R8 (Astra's G3 R7 points 3 and 4; Astra-Sec's R7 delta, findings 3 and 4)

test("R8 (Astra point 3): the dry run's reviewed head binds a later record; a log changed in between is refused in plain words", async (t) => {
  const h = await retiredCounterparty(t);
  const hid = historyIdOf(h.history);
  const unsigned = () => {
    const i = core.appendIntent(h.log, { ...noticeFields("verify --no-remote"), path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, { keyUnavailable: "a test" });
    core.appendOutcome(h.log, i.intentId, "done", {}, { keyUnavailable: "a test" });
  };
  unsigned();
  // Invocation 1: the dry run prints the head it reviewed and the exact command.
  const dry = run(["dispositions", "record", "--dry-run", "--history", h.history]);
  assert.equal(dry.code, 0, dry.stderr);
  const m = dry.stdout.match(/To record exactly this list: irontrellis dispositions record --history '.*' --disposition-log '.*' --reviewed-head (rt1-[0-9a-f]{64}) --accept-unsigned/);
  assert.ok(m, dry.stdout);
  const reviewed = m[1];
  // A confirmation flag without the reviewed head is refused (nothing written).
  const before = events(h.history).length;
  const noHead = run(["dispositions", "record", "--accept-unsigned", "--history", h.history, "--json"]);
  assert.notEqual(noHead.code, 0);
  assert.match(noHead.stdout + noHead.stderr, /--accept-unsigned and --include-unbound confirm lines you reviewed: run irontrellis dispositions record --dry-run, then record with the command it prints/);
  // Another invocation changes the log between the review and the record.
  unsigned();
  const changed = run(["dispositions", "record", "--accept-unsigned", "--reviewed-head", reviewed, "--history", h.history, "--json"]);
  assert.equal(changed.code, 1);
  assert.equal(changed.value.error.code, "DISPOSITION_LOG_CHANGED");
  assert.match(changed.value.error.message, new RegExp(`what you reviewed has changed \\(review token ${reviewed}, now rt1-[0-9a-f]{64}\\): the history, its disposition log .* or the list to import is not the one the dry run showed\\. Run irontrellis dispositions record --dry-run again`));
  assert.equal(events(h.history).length, before, "nothing recorded");
  // Reviewed again: the new head records both.
  const dry2 = run(["dispositions", "record", "--dry-run", "--history", h.history, "--json"]).value;
  assert.equal(dry2.imports.length, 2);
  const ok = run(["dispositions", "record", "--accept-unsigned", "--reviewed-head", dry2.reviewToken, "--history", h.history, "--json"]);
  assert.equal(ok.code, 0, ok.stderr);
  assert.equal(events(h.history).length, before + 2);
});

test("R8 (Astra-Sec finding 3): verify and the signed part of dispositions show print the text the log line carried, for UNKNOWN and HASH_MISMATCH", async (t) => {
  const h = await retiredCounterparty(t);
  const signer = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
  const owner = { signer: { signer, role: "owner" } };
  const hid = historyIdOf(h.history);
  const unknownText = "A notice this release never shipped: keep the receipt.";
  const otherText = `${core.noticeForPath("verify --no-remote").text} (an older wording)`;
  const unknown = core.appendIntent(h.log, { noticeId: "test.never-shipped/1", noticeSha256: core.noticeSha256(unknownText), noticeText: unknownText, path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, owner);
  const mismatch = core.appendIntent(h.log, { noticeId: core.noticeForPath("verify --no-remote").noticeId, noticeSha256: core.noticeSha256(otherText), noticeText: otherText, path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [], history: { historyId: hid } }, owner);
  for (const i of [unknown, mismatch]) core.appendOutcome(h.log, i.intentId, "done", {}, owner);
  assert.equal(run(["dispositions", "record", "--history", h.history, "--json"]).code, 0);
  const v = run(["verify", "--history", h.history, "--json"]).value.recordedDispositions;
  assert.deepEqual(v.map((r) => [r.notice.status, r.notice.carriedText]), [["UNKNOWN", unknownText], ["HASH_MISMATCH", otherText]]);
  const vt = run(["verify", "--history", h.history]).stdout;
  assert.match(vt, /!! NOTICE UNKNOWN: test\.never-shipped\/1 is not in this release's catalog[^\n]*\n\s+the text the log line carried \(its sha256 matches the recorded one\):\n\s+A notice this release never shipped: keep the receipt\./);
  assert.match(vt, /!! NOTICE HASH_MISMATCH[^\n]*\n\s+the text the log line carried \(its sha256 matches the recorded one\):\n[\s\S]*\(an older wording\)/);
  const shown = run(["dispositions", "show", "--history", h.history, "--json"]).value;
  assert.deepEqual(shown.recorded.map((r) => r.notice.carriedText), [unknownText, otherText]);
  // The log gone: verify says plainly that no local log holds the line.
  rmSync(h.log);
  const gone = run(["verify", "--history", h.history]).stdout;
  assert.match(gone, /no local disposition log holds this intent's line, so the text shown cannot be displayed here/);
});

test("R8 (Astra-Sec finding 4(i)): init with a custom --disposition-log records it as the new history's log; later commands and status find it", async (t) => {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-r8-bind-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const home = join(dir, "home"); const env = { IRONTRELLIS_HOME: home };
  const history = join(dir, "h.jsonl"), custom = join(dir, "custom-log.jsonl");
  const init = run(["init", "--history", history, "--no-next-key", "--reason", COMMENT, "--disposition-log", custom, "--json"], env);
  assert.equal(init.code, 0, init.stderr);
  const binding = JSON.parse(readFileSync(`${history}.dispositions-binding.json`, "utf8"));
  assert.deepEqual([binding.version, binding.historyId, binding.log], ["irontrellis-disposition-binding/1", historyIdOf(history), custom]);
  assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith(".tmp")), [], "no temporary file left");
  // Without the option, a later override writes to the custom log, and status lists it as the bound log.
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", history, "--json"], env).code, 0);
  assert.equal(logLines(custom).filter((l) => l.kind === "intent").length, 2);
  assert.equal(existsSync(`${history}.dispositions.jsonl`), false, "no second chain beside the history");
  const st = run(["status", "--history", history, "--json"], env).value.dispositions;
  assert.deepEqual([st.logs[0].log, st.logs[0].kind], [custom, "bound"]);
});

test("R8 (Astra point 4, Astra-Sec 4(iii)): an unreadable binding is reported by status, verify and doctor; --disposition-log recovers it, keeping the bad record aside", async (t) => {
  const h = await retiredCounterparty(t);
  const home = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-home-"))));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const env = { IRONTRELLIS_HOME: home };
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], env).code, 0);
  const bindingFile = `${h.history}.dispositions-binding.json`;
  writeFileSync(bindingFile, "{ not json");
  const st = run(["status", "--history", h.history, "--json"], env).value.dispositions;
  assert.equal(st.binding.binding, bindingFile);
  assert.match(st.binding.error, /cannot be read/);
  assert.match(run(["status", "--history", h.history], env).stdout, /the record of this history's disposition log \(.*dispositions-binding\.json\) cannot be read/);
  assert.match(run(["verify", "--history", h.history], env).stdout, /the record of this history's disposition log \(.*\) cannot be read/);
  const doctor = run(["doctor", "--history", h.history, "--json"], env).value;
  assert.ok(JSON.stringify(doctor).includes("DISPOSITION_LOG_BINDING_UNREADABLE"), "doctor reports it");
  // A write without --disposition-log fails closed.
  const refused = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], env);
  assert.equal(refused.code, 1);
  assert.match(refused.stdout + refused.stderr, /DISPOSITION_LOG_BINDING_UNREADABLE/);
  // --disposition-log recovers: a plain notice, the record rewritten, the unreadable one kept aside.
  const recovered = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--disposition-log", h.log, "--json"], env);
  assert.equal(recovered.code, 0, recovered.stderr);
  assert.match(recovered.stderr, /could not be read; --disposition-log .* is used, and the record is rewritten to name it/);
  assert.equal(JSON.parse(readFileSync(bindingFile, "utf8")).log, h.log);
  assert.equal(readdirSync(dirname(bindingFile)).filter((f) => f.startsWith("history.jsonl.dispositions-binding.json.unreadable-")).length, 1);
  assert.equal(run(["status", "--history", h.history, "--json"], env).value.dispositions.binding.error, null);
});

// ---- 4ge R9 (S2): every write of the log binding completes durably, or leaves a durable, discoverable incomplete state
// with a nonzero result. Faults and kills are injected at named steps (test mode only: IRONTRELLIS_TEST_BINDING_*).
const windowsBindingWorker = `
  import { writeSync } from "node:fs";
  import { pathToFileURL } from "node:url";
  const kill = process.kill;
  process.kill = function (pid, signal) {
    if (pid === process.pid && signal === "SIGKILL") {
      writeSync(1, "CUT " + process.env.IRONTRELLIS_TEST_BINDING_KILL + "\\n");
    }
    return kill.call(this, pid, signal);
  };
  await import(pathToFileURL(process.argv[1]).href);
`;
function runRaw(args, env) {
  const worker = windowsFileRules() ? ["--input-type=module", "-e", windowsBindingWorker, BIN] : [BIN];
  return spawnSyncBounded(process.execPath, [...worker, ...args], { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } }, 60_000);
}
async function newHistoryCase(t) {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-r9-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { dir, home: join(dir, "home"), history: join(dir, "h.jsonl"), custom: join(dir, "custom-log.jsonl"), binding: join(dir, "h.jsonl.dispositions-binding.json") };
}
const initArgs = (c) => ["init", "--history", c.history, "--no-next-key", "--reason", COMMENT, "--disposition-log", c.custom, "--json"];

test("R9 (S2): the binding cannot be finalized after init's effect: a nonzero result, and the PENDING record names the log; status finds it; the next override finalizes it", async (t) => {
  const c = await newHistoryCase(t);
  const r = run(initArgs(c), { IRONTRELLIS_HOME: c.home, IRONTRELLIS_TEST_BINDING_FAULT: "finalize" });
  assert.notEqual(r.code, 0, "never a warning plus success");
  assert.match(r.stdout + r.stderr, /DISPOSITION_LOG_BINDING_INCOMPLETE/);
  assert.equal(existsSync(c.history), true, "the history was written");
  const b = JSON.parse(readFileSync(c.binding, "utf8"));
  assert.deepEqual([b.pending, b.historyId, b.log], [true, null, c.custom]);
  const st = run(["status", "--history", c.history, "--json"], { IRONTRELLIS_HOME: c.home }).value.dispositions;
  assert.deepEqual([st.binding.pending, st.binding.log, st.logs[0].log], [true, c.custom, c.custom]);
  assert.match(run(["status", "--history", c.history], { IRONTRELLIS_HOME: c.home }).stdout, /is PENDING .* it names .*custom-log\.jsonl/);
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", c.history, "--json"], { IRONTRELLIS_HOME: c.home }).code, 0);
  const after = JSON.parse(readFileSync(c.binding, "utf8"));
  assert.deepEqual([after.pending, after.historyId, after.log], [undefined, historyIdOf(c.history), c.custom], "finalized by the next override");
  assert.equal(logLines(c.custom).filter((l) => l.kind === "intent").length, 2, "both intents in the custom log");
});

// MR-512 sweep (cli/src/overrides.ts readLogBinding): the PENDING record holds the history path as init was given it; the next
// override names the history canonically. Named through a LINKED parent folder (macOS's /var is one), the next override must still
// find and finalize it. Every platform: the link is made here (a junction on Windows).
test("MR-512 sweep: a PENDING binding written for a history named through a linked folder is found and finalized by the next override", async (t) => {
  const c = await newHistoryCase(t), real = join(c.dir, "real"), linked = join(c.dir, "linked");
  mkdirSync(real); symlinkSync(real, linked, process.platform === "win32" ? "junction" : "dir");
  // MR-464 (Windows Redirection Guard): a standard user cannot go through a junction it made itself. The premise is asserted; the
  // case then runs where the account can follow its junction (an administrator: GitHub's runner, itagent).
  if (process.platform === "win32") { try { readdirSync(linked); } catch (error) { assert.ok(["UNKNOWN", "EPERM", "EACCES"].includes(error?.code), "premise: only the account's junction rule stops it (" + error?.code + ")"); t.skip("WINDOWS-ACCOUNT: this account cannot go through its own junction"); return; } }
  const l = { ...c, history: join(linked, "h.jsonl"), custom: join(linked, "custom-log.jsonl"), binding: join(real, "h.jsonl.dispositions-binding.json") };
  const r = run(initArgs(l), { IRONTRELLIS_HOME: l.home, IRONTRELLIS_TEST_BINDING_FAULT: "finalize" });
  assert.notEqual(r.code, 0); assert.match(r.stdout + r.stderr, /DISPOSITION_LOG_BINDING_INCOMPLETE/);
  const b = JSON.parse(readFileSync(l.binding, "utf8"));
  assert.deepEqual([b.pending, b.historyId], [true, null]);
  assert.equal(b.historyPath, l.history, "the PENDING record names the history as init was given it (through the link)");
  const v = run(["verify", "--no-remote", "--reason", COMMENT, "--history", l.history, "--json"], { IRONTRELLIS_HOME: l.home });
  assert.equal(v.code, 0, JSON.stringify(v.value));
  const after = JSON.parse(readFileSync(l.binding, "utf8"));
  assert.deepEqual([after.pending, after.historyId], [undefined, historyIdOf(l.history)], "finalized by the next override");
});

test("R9 (S2): kill points: before the PENDING record nothing happened; after the effect the PENDING record is there and found", async (t) => {
  if (windowsFileRules()) assertWindowsPremise();
  const c = await newHistoryCase(t);
  const before = runRaw(initArgs(c), { IRONTRELLIS_HOME: c.home, IRONTRELLIS_TEST_BINDING_KILL: "pending" });
  if (windowsFileRules()) assertWindowsKill(before, "pending");
  else assert.equal(before.signal, "SIGKILL");
  assert.deepEqual([existsSync(c.history), existsSync(c.custom), existsSync(c.binding)], [false, false, false], "killed before the PENDING record: nothing written");
  const mid = runRaw(initArgs(c), { IRONTRELLIS_HOME: c.home, IRONTRELLIS_TEST_BINDING_KILL: "after-effect" });
  if (windowsFileRules()) assertWindowsKill(mid, "after-effect");
  else assert.equal(mid.signal, "SIGKILL");
  assert.equal(existsSync(c.history), true, "the history was written before the kill");
  assert.deepEqual([JSON.parse(readFileSync(c.binding, "utf8")).pending, JSON.parse(readFileSync(c.binding, "utf8")).log], [true, c.custom]);
  const doctor = run(["doctor", "--history", c.history, "--json"], { IRONTRELLIS_HOME: c.home }).value;
  assert.ok(JSON.stringify(doctor).includes("DISPOSITION_LOG_BINDING_PENDING"), "doctor finds it");
  for (const step of ["binding-write", "binding-fsync", "binding-rename", "binding-dirfsync"]) {
    const c2 = await newHistoryCase(t);
    const k = runRaw(initArgs(c2), { IRONTRELLIS_HOME: c2.home, IRONTRELLIS_TEST_BINDING_KILL: step });
    if (windowsFileRules()) assertWindowsKill(k, step);
    else assert.equal(k.signal, "SIGKILL", step);
    // The first binding write is the PENDING one, before any intent: killed there, a later run starts cleanly.
    assert.equal(existsSync(c2.history), false, `${step}: killed before the history`);
    assert.equal(run(initArgs(c2), { IRONTRELLIS_HOME: c2.home }).code, 0, `${step}: a fresh run completes`);
    assert.equal(JSON.parse(readFileSync(c2.binding, "utf8")).historyId, historyIdOf(c2.history), `${step}: finalized`);
  }
});

test("R9 (S2): a failed write at the preferred place is an error, never a silent move to the per-user record", async (t) => {
  for (const step of ["binding-write", "binding-fsync", "binding-rename", "binding-dirfsync"]) {
    const h = await retiredCounterparty(t);
    const home = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-home-"))));
    t.after(() => rmSync(home, { recursive: true, force: true }));
    const r = run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], { IRONTRELLIS_HOME: home, IRONTRELLIS_TEST_BINDING_FAULT: step });
    assert.notEqual(r.code, 0, step);
    // 4ge R10 (Astra point 3): before the rename the old record stays; after it (the folder's fsync) the state is uncertain.
    if (step === "binding-dirfsync") assert.match(r.stdout + r.stderr, /DISPOSITION_LOG_BINDING_UNCERTAIN[\s\S]*was replaced by the new one[\s\S]*Inspect/, step);
    else assert.match(r.stdout + r.stderr, /could not be written durably/, step);
    assert.equal(existsSync(join(home, "dispositions", "bindings")), false, `${step}: no per-user record`);
    assert.equal(readdirSync(dirname(h.history)).some((f) => f.endsWith(".tmp")), false, `${step}: no temporary file left`);
  }
});

test("R9 (S2): recovery keeps an active record at every moment: killed mid-recovery, the unreadable record is still there; the copy aside is made first", async (t) => {
  if (windowsFileRules()) assertWindowsPremise();
  const h = await retiredCounterparty(t);
  const home = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-home-"))));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const env = { IRONTRELLIS_HOME: home };
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], env).code, 0);
  const bindingFile = `${h.history}.dispositions-binding.json`;
  writeFileSync(bindingFile, "{ not json");
  const k = runRaw(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--disposition-log", h.log, "--json"], { ...env, IRONTRELLIS_TEST_BINDING_KILL: "binding-rename" });
  if (windowsFileRules()) assertWindowsKill(k, "binding-rename");
  else assert.equal(k.signal, "SIGKILL");
  assert.equal(readFileSync(bindingFile, "utf8"), "{ not json", "the unreadable record is still the active one");
  assert.equal(readdirSync(dirname(bindingFile)).filter((f) => f.includes(".unreadable-")).length, 1, "its copy aside was made first");
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--disposition-log", h.log, "--json"], env).code, 0);
  assert.equal(JSON.parse(readFileSync(bindingFile, "utf8")).log, h.log);
});

// ---- 4ge R9 (E1): the dry run's token binds the history, the log head and the list; its printed command names both paths.
test("R9 (E1): the printed command names the history and the log (nondefault paths); the token refuses another history with the same log head", async (t) => {
  if (windowsFileRules()) assertWindowsPremise();
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis cli r9 'e1' "))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const mk = async (name) => { const history = join(dir, name); const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: false }); owner.close(); return history; };
  const a = await mk("a.jsonl"), b = await mk("b.jsonl");
  const log = join(dir, "shared log.jsonl");
  // An intent that names no history: either history could import it with --include-unbound.
  const i = core.appendIntent(log, { ...noticeFields("verify --no-remote"), path: "verify --no-remote", readOnly: true, reason: COMMENT, args: [] }, { keyUnavailable: "a test" });
  core.appendOutcome(log, i.intentId, "done", {}, { keyUnavailable: "a test" });
  const dry = run(["dispositions", "record", "--dry-run", "--history", a, "--disposition-log", log]);
  assert.equal(dry.code, 0, dry.stderr);
  const line = dry.stdout.split("\n").find((l) => l.startsWith("To record exactly this list: "));
  assert.ok(line, dry.stdout);
  if (windowsFileRules()) {
    assert.ok(line.includes(`--history '${a.replace(/'/g, "''")}'`) && line.includes(`--disposition-log '${log.replace(/'/g, "''")}'`), line);
  } else assert.ok(line.includes(`--history '${a.replace(/'/g, "'\\''")}'`) && line.includes(`--disposition-log '${log.replace(/'/g, "'\\''")}'`), line);
  const token = line.match(/--reviewed-head (rt1-[0-9a-f]{64})/)[1];
  assert.equal(run(["dispositions", "record", "--dry-run", "--history", a, "--disposition-log", log, "--json"]).value.reviewToken, token);
  // The same log, the same head, another history: refused.
  const other = run(["dispositions", "record", "--history", b, "--disposition-log", log, "--reviewed-head", token, "--accept-unsigned", "--include-unbound", "--json"]);
  assert.equal(other.code, 1);
  assert.equal(other.value.error.code, "DISPOSITION_LOG_CHANGED");
  assert.match(other.value.error.message, /what you reviewed has changed .* the history, its disposition log .* or the list to import is not the one the dry run showed/);
  // The printed command, run as printed (its words), records in history a.
  const words = ["dispositions", "record", "--history", a, "--disposition-log", log, "--reviewed-head", token, "--accept-unsigned", "--include-unbound", "--json"];
  const ok = run(words);
  assert.equal(ok.code, 0, ok.stderr);
  assert.equal(events(a).at(-1).data.intentId, i.intentId);
});

// ---- 4ge R9 (E2): a FOUND notice still shows, in text, what JSON says about the local log lines.
test("R9 (E2): text mode shows the note about the log lines for a FOUND notice (the log gone)", async (t) => {
  const h = await retiredCounterparty(t);
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"]).code, 0);
  assert.equal(run(["dispositions", "record", "--history", h.history, "--json"]).code, 0);
  rmSync(h.log);
  const text = run(["verify", "--history", h.history]).stdout;
  assert.match(text, /notice verify\.no-remote\/1 \(FOUND in this release's catalog\):[\s\S]*no local disposition log holds this intent's line/);
  const json = run(["verify", "--history", h.history, "--json"]).value.recordedDispositions.at(-1).notice;
  assert.deepEqual([json.status, /no local disposition log holds/.test(json.carriedNote)], ["FOUND", true]);
});

// ---- 4ge R10 (Astra's R9 points 1–3, Astra-Sec's R9 F4): the binding of a history being created, an unreadable one,
// finalize, and short writes. The real withOverrides is called with no history id in hand (as init and migrate do).
const creatingCtx = (historyPath, extra = {}) => ({ uses: [{ path: "verify --no-remote", readOnly: true }], comment: { given: COMMENT, isTTY: false, ask: async () => "" },
  args: [], historyPath, keyUnavailable: "a test", show: () => {}, ...extra });
const fail = async () => { throw Object.assign(new Error("the command failed (test)"), { code: "TEST_FAILED" }); };

test("R10 (Astra 1): an existing history that cannot be read keeps its record byte for byte, with or without --disposition-log", async (t) => {
  const { withOverrides } = await import("../dist/overrides.js");
  const h = await retiredCounterparty(t);
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"]).code, 0);
  const bindingFile = `${h.history}.dispositions-binding.json`, before = readFileSync(bindingFile, "utf8");
  writeFileSync(h.history, "this is not a history\n");
  const other = join(dirname(h.history), "other-log.jsonl");
  const a = await withOverrides(creatingCtx(h.history, { explicitLog: other }), async () => ({ exit: 0 }));
  assert.equal(a.run.logPath, other, "the explicit log is used");
  assert.equal(readFileSync(bindingFile, "utf8"), before, "the record is untouched (not PENDING, not rewritten)");
  const b = await withOverrides(creatingCtx(h.history), async () => ({ exit: 0 }));
  assert.equal(b.run.logPath, h.log, "without the option: the log the record names");
  assert.equal(readFileSync(bindingFile, "utf8"), before);
  assert.equal(readdirSync(dirname(h.history)).filter((f) => f.includes(".unreadable-")).length, 0, "nothing was replaced, so nothing was copied aside");
});

test("R10 (Astra 1): a retry of a creation with another log keeps the first in the chain; the final record keeps it too", async (t) => {
  const { withOverrides } = await import("../dist/overrides.js");
  const src = await retiredCounterparty(t);
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-r10-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "new.jsonl"), A = join(dir, "log-a.jsonl"), B = join(dir, "log-b.jsonl"), bindingFile = `${history}.dispositions-binding.json`;
  await assert.rejects(withOverrides(creatingCtx(history, { explicitLog: A }), fail), /the command failed/);
  const p1 = JSON.parse(readFileSync(bindingFile, "utf8"));
  assert.deepEqual([p1.pending, p1.log, p1.previous], [true, A, []]);
  const done = await withOverrides(creatingCtx(history, { explicitLog: B }), async () => { copyFileSync(src.history, history); return { exit: 0 }; });
  assert.deepEqual(done.warnings.filter((w) => /INCOMPLETE/.test(w)), []);
  const fin = JSON.parse(readFileSync(bindingFile, "utf8"));
  assert.deepEqual([fin.pending, fin.historyId, fin.log, fin.previous], [undefined, historyIdOf(history), B, [A]], "B is the log, A is kept among the earlier logs");
});

test("R10 (Astra 1): a record that cannot be read as the new history's is copied aside durably before a PENDING record replaces it", async (t) => {
  const { withOverrides } = await import("../dist/overrides.js");
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-r10-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "new.jsonl"), bindingFile = `${history}.dispositions-binding.json`;
  for (const [what, body] of [["garbage", "{ not json"], ["a final record of a history no longer there", JSON.stringify({ version: "irontrellis-disposition-binding/1", historyId: `0x${"ab".repeat(32)}`, log: join(dir, "old.jsonl"), chosenAt: "2026-11-06T00:00:00Z", previous: [] }) + "\n"]]) {
    for (const f of readdirSync(dir)) rmSync(join(dir, f), { recursive: true, force: true });
    writeFileSync(bindingFile, body);
    await assert.rejects(withOverrides(creatingCtx(history), fail), /the command failed/);
    const aside = readdirSync(dir).filter((f) => f.startsWith("new.jsonl.dispositions-binding.json.unreadable-"));
    assert.equal(aside.length, 1, what);
    assert.equal(readFileSync(join(dir, aside[0]), "utf8"), body, `${what}: the copy aside is the old record, byte for byte`);
    assert.equal(JSON.parse(readFileSync(bindingFile, "utf8")).pending, true, `${what}: then the PENDING record`);
  }
});

test("R10 (Astra 2): finalize with a history whose id cannot be read (garbage, or empty) is DISPOSITION_LOG_BINDING_INCOMPLETE; the PENDING record stays", async (t) => {
  const { withOverrides } = await import("../dist/overrides.js");
  for (const [what, content] of [["garbage", "not a history\n"], ["empty", ""]]) {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-r10-")));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const history = join(dir, "new.jsonl"), bindingFile = `${history}.dispositions-binding.json`;
    await assert.rejects(withOverrides(creatingCtx(history), async () => { writeFileSync(history, content); return { exit: 0 }; }),
      (e) => e.code === "DISPOSITION_LOG_BINDING_INCOMPLETE" && /its id cannot be read/.test(e.message) && /repair or restore the history/.test(e.message), what);
    assert.equal(JSON.parse(readFileSync(bindingFile, "utf8")).pending, true, `${what}: the PENDING record stays`);
  }
});

test("R10 (Astra-Sec F4): a binding written in one-byte writes is whole; a write that returns 0 is an error and nothing is half-written", async (t) => {
  const c = await newHistoryCase(t);
  const short = run(initArgs(c), { IRONTRELLIS_HOME: c.home, IRONTRELLIS_TEST_BINDING_WRITE: "short" });
  assert.equal(short.code, 0, short.stderr);
  const b = JSON.parse(readFileSync(c.binding, "utf8"));
  assert.deepEqual([b.historyId, b.log], [historyIdOf(c.history), c.custom], "short writes complete the whole record");
  const c2 = await newHistoryCase(t);
  const zero = run(initArgs(c2), { IRONTRELLIS_HOME: c2.home, IRONTRELLIS_TEST_BINDING_WRITE: "zero" });
  assert.notEqual(zero.code, 0);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(zero.stdout + zero.stderr, /could not be written durably \(EIO\)/);
  assert.deepEqual([existsSync(c2.history), existsSync(c2.binding)], [false, false], "refused before anything: no history, no record");
  assert.equal(readdirSync(c2.dir).some((f) => f.endsWith(".tmp")), false, "no temporary file left");
  // The copy aside (recovery of an unreadable record) is whole under one-byte writes too.
  const h = await retiredCounterparty(t);
  const home = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-home-")));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--json"], { IRONTRELLIS_HOME: home }).code, 0);
  const bindingFile = `${h.history}.dispositions-binding.json`, bad = "{ not json, a little longer than one byte";
  writeFileSync(bindingFile, bad);
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", h.history, "--disposition-log", h.log, "--json"], { IRONTRELLIS_HOME: home, IRONTRELLIS_TEST_BINDING_WRITE: "short" }).code, 0);
  const aside = readdirSync(dirname(bindingFile)).filter((f) => f.includes(".unreadable-"));
  assert.equal(readFileSync(join(dirname(bindingFile), aside[0]), "utf8"), bad);
  assert.equal(JSON.parse(readFileSync(bindingFile, "utf8")).log, h.log);
});

// ---- 4ge R11 (Astra's R10 points 1–2): finalize's own folder-sync failure is UNCERTAIN end to end; a planned migration's
// re-run completes the PENDING record its first attempt left.
test("R11 (Astra 1): a folder sync failure while finalizing is DISPOSITION_LOG_BINDING_UNCERTAIN, telling the operator to inspect and copy the active record", async (t) => {
  const c = await newHistoryCase(t);
  const r = run(initArgs(c), { IRONTRELLIS_HOME: c.home, IRONTRELLIS_TEST_BINDING_FAULT: "finalize:binding-dirfsync" });
  assert.notEqual(r.code, 0);
  assert.match(r.stdout + r.stderr, /DISPOSITION_LOG_BINDING_UNCERTAIN/);
  assert.match(r.stdout + r.stderr, /Inspect .*keep a copy of the active record/);
  assert.doesNotMatch(r.stdout + r.stderr, /still names/, "never 'the pending record still names' once it was replaced");
  const b = JSON.parse(readFileSync(c.binding, "utf8"));
  assert.deepEqual([b.pending, b.historyId, b.log], [undefined, historyIdOf(c.history), c.custom], "the active record is the final one");
  // R12 (Astra's R11 review): the guidance is what works. A crash that brings the PENDING record back is repaired by the
  // next override on the history, which finalizes it (an identical final record would be left as it is).
  assert.match(r.stdout + r.stderr, /if it is PENDING again, the next override on the history finalizes it/);
  assert.doesNotMatch(r.stdout + r.stderr, /run any override on the history to rewrite it/);
  writeFileSync(c.binding, `${JSON.stringify({ version: "irontrellis-disposition-binding/1", historyId: null, log: c.custom, chosenAt: "2026-11-06T00:00:00Z", previous: [], pending: true, historyPath: resolve(c.history) })}\n`);
  assert.equal(run(["verify", "--no-remote", "--reason", COMMENT, "--history", c.history, "--json"], { IRONTRELLIS_HOME: c.home }).code, 0);
  const repaired = JSON.parse(readFileSync(c.binding, "utf8"));
  assert.deepEqual([repaired.pending, repaired.historyId, repaired.log], [undefined, historyIdOf(c.history), c.custom], "the next override finalized the reverted record");
});

test("R11 (Astra 2): a migration whose first attempt left a PENDING record: the planned re-run finalizes it", async (t) => {
  const fixture = resolve(here, "../../reference-0.2/tests/fixtures/handover-history.jsonl");
  if (!existsSync(fixture)) { t.skip(`the vendored legacy fixture ${fixture} is absent`); return; }
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-cli-r11-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const home = join(dir, "home"), source = join(dir, "legacy.jsonl"), target = join(dir, "migrated.jsonl"), bindingFile = `${target}.dispositions-binding.json`;
  copyFileSync(fixture, source);
  const args = ["migrate", source, target, "--accept-unpinned-source", "--reason", COMMENT, "--json"];
  const first = run(args, { IRONTRELLIS_HOME: home, IRONTRELLIS_TEST_BINDING_FAULT: "finalize" });
  assert.notEqual(first.code, 0);
  assert.match(first.stdout + first.stderr, /DISPOSITION_LOG_BINDING_INCOMPLETE/);
  assert.equal(JSON.parse(readFileSync(bindingFile, "utf8")).pending, true, "the first attempt left PENDING");
  const rerun = run(args, { IRONTRELLIS_HOME: home });
  assert.equal(rerun.code, 0, rerun.stderr);
  const b = JSON.parse(readFileSync(bindingFile, "utf8"));
  assert.deepEqual([b.pending, b.historyId], [undefined, historyIdOf(target)], "the re-run finalized it");
  const again = readFileSync(bindingFile, "utf8");
  assert.equal(run(args, { IRONTRELLIS_HOME: home }).code, 0);
  assert.equal(readFileSync(bindingFile, "utf8"), again, "a later re-run leaves the final record as it is");
});

test("R13 (Astra's R12 note): an explicit --disposition-log naming the PENDING record's own log finalizes it, keeping its earlier logs", async (t) => {
  const c = await newHistoryCase(t);
  const r = run(initArgs(c), { IRONTRELLIS_HOME: c.home, IRONTRELLIS_TEST_BINDING_FAULT: "finalize" });
  assert.notEqual(r.code, 0);
  assert.equal(JSON.parse(readFileSync(c.binding, "utf8")).pending, true, "PENDING left by the faulted finalize");
  const v = run(["verify", "--no-remote", "--reason", COMMENT, "--history", c.history, "--disposition-log", c.custom, "--json"], { IRONTRELLIS_HOME: c.home });
  assert.equal(v.code, 0, v.stderr);
  const b = JSON.parse(readFileSync(c.binding, "utf8"));
  assert.deepEqual([b.pending, b.historyId, b.log, b.previous], [undefined, historyIdOf(c.history), c.custom, []], "finalized by the same-path option, not a no-op");
});

test("an unknown witness outcome leaves rotation intents open while a confirmed abort closes them", async () => {
  const { outcomeOfError } = await import("../dist/overrides.js");
  const error = reason => ({ code: "WITNESS_UNAVAILABLE", detail: { reason } });
  assert.equal(outcomeOfError(error("ROTATION_OUTCOME_UNKNOWN")), undefined);
  assert.equal(outcomeOfError(error("ROTATION_ABORTED")), "not-applied");
});

for (const verb of ["register", "rotate"]) {
  test(`single eligible owner can ${verb} with --allow-key-rebind and --cosign-dir`, async t => {
    const h = await retiredCounterparty(t);
    const base = ["counterparty", "register", "acme", "--key", h.keyArg, "--allow-key-rebind", "--reason", COMMENT, "--history", h.history, "--json"];
    if (verb === "rotate") assert.equal(run(base).code, 0);
    const dir = join(h.dir, "cosign");
    mkdirSync(dir, { mode: 0o700 });
    const before = events(h.history).length;
    const r = run(["counterparty", verb, ...base.slice(2), "--cosign-dir", dir, "--cosign-timeout", "20s"]);
    assert.equal(r.code, 0, r.stdout + r.stderr);
    const added = events(h.history).slice(before);
    assert.deepEqual(added.map(e => e.type), [...(verb === "rotate" ? ["COUNTERPARTY_RETIRED"] : []), "COUNTERPARTY_REGISTERED", "OVERRIDE_DISPOSITION_RECORDED"]);
    assert.deepEqual(added.at(-1).data.coveredEventIds, added.slice(0, -1).map(e => e.id));
    assert.equal(added.at(-1).data.path, `counterparty ${verb} --allow-key-rebind`);
    assert.equal(logLines(h.log).at(-1).result, "done");
    assert.deepEqual(readdirSync(dir), []);
    assert.equal(core.replay(events(h.history)).status, "ACCEPTED");
  });
}

function unapprovedWindowsRotation(history, witness) {
  assertWindowsPremise();
  assert.notEqual(process.env.IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED, "1", "the fresh history has no test approval");
  const historyBefore = readFileSync(history);
  const pinBefore = readFileSync(`${history}.head`);
  const requestsBefore = witness.state.keyEventsReceived.length;
  const staged = [core.pendingRotationPathFor(history), core.pendingOwnerKeyPathFor(history), core.pendingNextOwnerKeyPathFor(history)];
  for (const path of staged) assert.equal(existsSync(path), false, `clean fixture: ${path}`);
  return () => {
    assert.deepEqual(readFileSync(history), historyBefore);
    assert.deepEqual(readFileSync(`${history}.head`), pinBefore);
    assert.equal(witness.state.keyEventsReceived.length, requestsBefore, "no key rotation reached the witness");
    for (const path of staged) assert.equal(existsSync(path), false, `nothing staged: ${path}`);
  };
}

function assertHelperRefusal(code, detail) {
  assert.equal(code, "READ_UNAVAILABLE");
  assert.deepEqual([detail.reason, detail.token, detail.stage, detail.mayHaveCommitted],
    ["ROTATION_PUBLICATION_BLOCKED", "HELPER_NOT_APPROVED", "preparation", false]);
}

test("an accepted witness rotation with a missing staged key leaves its real CLI intent open", async t => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const { main } = await import("../dist/cli.js");
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "accepted-rotation-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  let held = false;
  const w = await startFakeWitness({ name: "accepted-before-key-failure", seed: 639,
    afterRoute(method, path, status) {
      if (held || method !== "POST" || status >= 300) return;
      const pending = core.readPendingRotation(core.pendingRotationPathFor(history));
      if (pending && w.latest(pending.historyId)?.hash === pending.head.hash) {
        const staged = core.pendingOwnerKeyPathFor(history);
        renameSync(staged, staged + ".held");
        held = true;
      }
    } });
  t.after(() => w.close());
  const owner = await core.createLocalOwner({ historyFile: history, owner: "ops", controller: "ops", domain: core.createLocalDomain(),
    now: Date.now, nextKey: true, witness: { mode: "sync", witnesses: [{ url: w.url, verifierKey: w.verifierKey }] } });
  await owner.flush(); owner.close();
  const before = readFileSync(history);
  const checkUntouched = windowsFileRules() ? unapprovedWindowsRotation(history, w) : undefined;
  let stdout = "", stderr = "";
  const code = await main(["owner", "rotate-key", "--reset-policy", "--reason", "planned owner rotation", "--history", history, "--json"],
    { stdout: s => { stdout += s; }, stderr: s => { stderr += s; } });
  if (checkUntouched !== undefined) {
    assert.equal(code, 1, stdout + stderr);
    const { error } = JSON.parse(stdout);
    assertHelperRefusal(error.code, error.context);
    assert.match(error.nextStep, /irontrellis windows approve-helper --history /);
    assert.equal(held, false, "the staged-key failure never ran");
    checkUntouched();
    const log = logLines(history + ".dispositions.jsonl");
    assert.deepEqual(log.map(line => [line.kind, line.path ?? line.result]),
      [["intent", "owner rotate-key --reset-policy"], ["outcome", "not-applied"]]);
    assert.equal(log[1].intentId, log[0].intentId);
    return;
  }
  assert.equal(held, true, stdout + stderr);
  assert.equal(code, 1);
  assert.equal(JSON.parse(stdout).error.code, "KEY_UNAVAILABLE", stdout);
  assert.deepEqual(readFileSync(history), before);
  const record = core.readPendingRotation(core.pendingRotationPathFor(history));
  assert.equal(w.latest(record.historyId)?.hash, record.head.hash);
  const log = logLines(history + ".dispositions.jsonl");
  assert.equal(log[0].intentId, record.dispositions[0].data.intentId);
  assert.deepEqual(log.map(line => line.kind), ["intent"]);
});

test("forensic inspection reports an incomplete sealed batch and ordinary operations remain fenced", async t => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const { setRotationFaultForTests } = await import("@ramex-labs/irontrellis/test-seams");
  const witness = await startFakeWitness({ name: "partial-batch", seed: 644 });
  t.after(() => witness.close());
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "partial-sealed-rotation-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const opts = { historyFile, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now,
    nextKey: false, witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } };
  const owner = await core.createLocalOwner(opts);
  await owner.flush();
  const basePin = readFileSync(historyFile + ".head");
  const existingReader = core.openHistoryStore(historyFile, { witness: false });
  t.after(() => existingReader.close());
  const d = { intentId: "a".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
    noticeId: "fixture/1", noticeSha256: "0x" + "a".repeat(64), intentAt: Date.now(),
    operator: { osUser: "ops", uid: 501, host: "fixture" } };
  if (windowsFileRules()) {
    const checkUntouched = unapprovedWindowsRotation(historyFile, witness);
    const headBefore = existingReader.head();
    try {
      await assert.rejects(owner.withDisposition(d, () => owner.commitNextKey({ resetPolicy: true })), error => {
        assertHelperRefusal(error.code, error.detail);
        return true;
      });
      checkUntouched();
      assert.deepEqual(existingReader.head(), headBefore);
    } finally { owner.close(); }
    return;
  }
  try {
    setRotationFaultForTests("after-append");
    await assert.rejects(owner.withDisposition(d, () => owner.commitNextKey({ resetPolicy: true })), e => /after-append/.test(e.message));
  } finally { setRotationFaultForTests(undefined); } // MR-302 (3): cleared even when refused before it fires
  owner.close();
  const pendingPath = core.pendingRotationPathFor(historyFile), sealBytes = readFileSync(pendingPath), record = core.readPendingRotation(pendingPath);
  const full = readFileSync(historyFile, "utf8");
  await t.test("a complete backup cannot settle the pending publication on a different file", () => {
    const original = historyFile + ".original";
    renameSync(historyFile, original);
    try {
      writeFileSync(historyFile, full);
      const finding = error => error.detail?.reason === "ROTATION_BATCH_INCOMPLETE" && /sealed publication/.test(error.message);
      assert.throws(() => core.openHistoryStore(historyFile, { witness: false }), finding);
      assert.throws(() => existingReader.head(), finding);
      const inspected = core.openHistoryStore(historyFile, { inspect: true, witness: false });
      try { assert.ok(inspected.verify().failures.some(line => line.includes("sealed publication"))); } finally { inspected.close(); }
      assert.deepEqual(readFileSync(pendingPath), sealBytes);
    } finally { renameSync(original, historyFile); }
    const restored = core.openHistoryStore(historyFile, { witness: false });
    try { assert.deepEqual(restored.head(), record.finalHead); } finally { restored.close(); }
  });
  const lines = full.trimEnd().split("\n");
  const partial = lines.slice(0, -1).join("\n") + "\n";
  writeFileSync(historyFile, partial);
  writeFileSync(historyFile + ".head", basePin);
  const assertFinding = report => assert.ok(report.failures.some(line => line.includes("ROTATION_BATCH_INCOMPLETE") && /sealed record/i.test(line)), JSON.stringify(report.failures));
  await t.test("a reader opened at the original head refuses witness queries", async () => {
    const fenced = error => error.code === "READ_UNAVAILABLE" && error.detail?.reason === "ROTATION_BATCH_INCOMPLETE";
    assert.throws(() => existingReader.witnessStatus(), fenced);
    await assert.rejects(existingReader.checkWitnesses(), fenced);
  });
  await t.test("inspect", () => {
    const store = core.openHistoryStore(historyFile, { inspect: true, witness: false });
    try { assert.equal(store.head().hash, record.head.hash); assertFinding(store.verify()); } finally { store.close(); }
  });
  const { main } = await import("../dist/cli.js");
  for (const cmd of ["status", "verify"]) {
    await t.test(cmd, async () => {
      let out = "";
      const rc = await main([cmd, "--history", historyFile, "--json"], { stdout: s => { out += s; }, stderr: () => {} });
      const value = JSON.parse(out);
      assert.ok(Array.isArray(value.failures), out);
      assertFinding(value);
      assert.equal(rc, cmd === "status" ? 0 : 1);
      assert.equal(readFileSync(historyFile, "utf8"), partial);
      assert.deepEqual(readFileSync(pendingPath), sealBytes);
    });
  }
  for (const args of [["witness", "sync"], ["agent", "create", "ordinary"], ["owner", "status"]]) {
    await t.test(args.join(" "), async () => {
      let out = "";
      const code = await main([...args, "--history", historyFile, "--json"], { stdout: s => { out += s; }, stderr: () => {} });
      assert.equal(code, 1, out);
      assert.equal(JSON.parse(out).error.context.reason, "ROTATION_BATCH_INCOMPLETE", out);
      assert.equal(readFileSync(historyFile, "utf8"), partial);
      assert.deepEqual(readFileSync(pendingPath), sealBytes);
    });
  }
  await t.test("explicit quarantine survives restart, unavailable seal, and repeated inspection", async () => {
    const { withIndependentHistory } = await import("../dist/cosign-base.js");
    const refusedBase = error => error.code === "READ_UNAVAILABLE" && error.detail?.reason === "ROTATION_BATCH_INCOMPLETE";
    let displays = 0;
    assert.throws(() => withIndependentHistory({ history: historyFile }, () => ++displays), refusedBase);
    assert.equal(displays, 0);
    const trustedCopy = join(dir, "trusted-complete.jsonl");
    writeFileSync(trustedCopy, full);
    const consent = withIndependentHistory({ history: trustedCopy }, () => ++displays);
    assert.equal(displays, 1);
    core.quarantineRotationBatch(trustedCopy);
    assert.throws(consent.recheck, refusedBase);
    assert.throws(() => withIndependentHistory({ history: trustedCopy }, () => ++displays), refusedBase);
    assert.equal(displays, 1);
    const run = (...args) => spawnSyncBounded(process.execPath, [BIN, ...args, "--history", historyFile, "--json"], { encoding: "utf8" }, 60_000);
    const result = run("quarantine", "rotation-batch");
    assert.equal(result.status, 0, result.stderr || result.stdout);
    const { marker, status } = JSON.parse(result.stdout);
    assert.equal(status, "QUARANTINED");
    const firstMarker = readFileSync(marker);
    const inspection = run("inspect", "rotation-batch");
    assert.equal(inspection.status, 0, inspection.stderr || inspection.stdout);
    assert.deepEqual(JSON.parse(inspection.stdout), { status: "EXACT_PREFIX", baseBytes: record.source.bytes,
      matchingBatchBytes: Buffer.byteLength(partial) - record.source.bytes, missingBatchBytes: Buffer.byteLength(full) - Buffer.byteLength(partial),
      finalHead: record.finalHead });
    const priorUse = run("repair", "rotation-batch");
    assert.equal(priorUse.status, 1, priorUse.stdout);
    const refusal = JSON.parse(priorUse.stdout).error;
    assert.equal(refusal.context.reason, "ROTATION_PRIOR_USE_UNKNOWN");
    assert.match(refusal.message, /partial rotation may already have been used/i);
    assert.match(refusal.message, /complete backup to a separate location/i);
    assert.match(refusal.message, /verify it against your trusted head/i);
    const terminal = spawnSyncBounded(process.execPath, [BIN, "repair", "rotation-batch", "--history", historyFile], { encoding: "utf8" }, 60_000);
    assert.equal(terminal.status, 1);
    assert.match(terminal.stderr + terminal.stdout, /complete backup to a separate location/i);
    assert.equal(readFileSync(historyFile, "utf8"), partial);
    assert.deepEqual(readFileSync(marker), firstMarker);
    const check = () => core.inspectRotationBatch(historyFile);
    const originalBytes = Buffer.from(full);
    try {
      writeFileSync(historyFile, originalBytes.subarray(0, record.source.bytes));
      assert.equal(check().status, "ORIGINAL_BASE");
      writeFileSync(historyFile, originalBytes.subarray(0, originalBytes.length - 7));
      assert.equal(check().missingBatchBytes, 7);
      writeFileSync(historyFile, originalBytes);
      assert.equal(check().status, "COMPLETE_BATCH");
      const changedTail = Buffer.from(partial);
      changedTail[changedTail.length - 2] ^= 1;
      writeFileSync(historyFile, changedTail);
      assert.throws(check, error => error.detail?.reason === "ROTATION_BATCH_BYTES_CHANGED");
      const changedBase = Buffer.from(partial);
      changedBase[record.source.bytes - 2] ^= 1;
      writeFileSync(historyFile, changedBase);
      assert.throws(check, error => error.detail?.reason === "ROTATION_BASE_BYTES_CHANGED");
      renameSync(historyFile, historyFile + ".original");
      try {
        writeFileSync(historyFile, partial);
        assert.throws(check, error => error.detail?.reason === "ROTATION_FILE_CHANGED");
      } finally { renameSync(historyFile + ".original", historyFile); }
    } finally { writeFileSync(historyFile, partial); }
    renameSync(pendingPath, pendingPath + ".retained");
    assert.throws(check, error => error.detail?.reason === "ROTATION_SOURCE_UNKNOWN");
    assert.equal(run("quarantine", "rotation-batch").status, 0);
    assert.deepEqual(readFileSync(marker), firstMarker);
    const fenced = error => error.code === "READ_UNAVAILABLE" && error.detail?.reason === "ROTATION_BATCH_INCOMPLETE";
    assert.throws(() => existingReader.head(), fenced);
    assert.throws(() => existingReader.pinnedHead(), fenced);
    for (const args of [["agent", "create", "another"], ["owner", "status"], ["witness", "sync"]]) {
      const refused = run(...args);
      assert.equal(refused.status, 1, refused.stdout);
      assert.equal(JSON.parse(refused.stdout).error.context.reason, "ROTATION_BATCH_INCOMPLETE");
    }
    for (const cmd of ["status", "verify"]) {
      const observed = run(cmd);
      assert.equal(observed.status, cmd === "status" ? 0 : 1, observed.stderr);
      assertFinding(JSON.parse(observed.stdout));
    }
    assert.deepEqual(readFileSync(marker), firstMarker);
    assert.deepEqual(readFileSync(pendingPath + ".retained"), sealBytes);
    assert.equal(readFileSync(historyFile, "utf8"), partial);
    assert.deepEqual(readFileSync(historyFile + ".head"), basePin);
  });
});

for (const threshold of [1, 2]) test("witness loss selection must include a bound witness at threshold " + threshold, async t => {
  const { startFakeWitness } = await import("../../core/test/helpers/fake-witness.mjs");
  const bound = await startFakeWitness({ name: "bound-removal", seed: 695 });
  t.after(() => bound.close());
  const local = await startFakeWitness({ name: "configured-removal", seed: 696 });
  t.after(() => local.close());
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "witness-selection-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const config = w => ({ url: w.url, verifierKey: w.verifierKey, timeoutMs: 100 });
  const second = core.generateKeyPair("ed25519", "owner:2");
  const options = { historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now };
  const owner = await core.createLocalOwner({ ...options, nextKey: false,
    coOwnerKeys: [{ keyId: second.keyId, scheme: second.scheme, credential: second.credential }],
    witness: { witnesses: [config(bound)], mode: "sync" } });
  if (threshold === 2) await owner.rotateOwnerPolicy({ ownerPolicy: { threshold } });
  await owner.flush(); owner.close();
  const side = core.witnessStatePathFor(history);
  const doc = JSON.parse(readFileSync(side));
  doc.policy.witnesses.push(config(local));
  writeFileSync(side, JSON.stringify(doc));
  const original = readFileSync(history), sideBytes = readFileSync(side);
  const requests = () => [bound.state.requests.length, local.state.requests.length];
  const initial = requests();
  for (const name of [local.url + "/", local.verifierKey]) {
    const args = ["witness", "remove", name, "--accept-loss", "--reason", "Review loss of a configured witness",
      "--history", history, "--json"];
    // MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
    const result = await runBounded(process.execPath, [BIN, ...args],
      { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } }).then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.equal(JSON.parse(result.stdout).error.context.reason, "NO_BOUND_WITNESS_SELECTED", result.stdout);
    assert.equal(existsSync(history + ".dispositions.jsonl"), false);
    assert.deepEqual(readFileSync(side), sideBytes);
    assert.deepEqual(readFileSync(history), original);
  }
  const handle = core.openLocalOwner({ ...options, witnessRecovery: true });
  try {
    await assert.rejects(handle.removeWitness(local.url, { acceptRemoteLoss: true, reason: "Review configured witness" }),
      error => error.detail?.reason === "NO_BOUND_WITNESS_SELECTED");
  } finally { handle.close(); }
  assert.deepEqual(readFileSync(side), sideBytes);
  assert.deepEqual(readFileSync(history), original);
  assert.deepEqual(requests(), initial);

  // Including a bound witness proceeds to the ordinary loss-evidence check.
  const mixed = core.openLocalOwner({ ...options, witnessRecovery: true });
  try {
    await assert.rejects(mixed.removeWitness([local.verifierKey, bound.url + "/"], { acceptRemoteLoss: true, reason: "Check both witnesses" }),
      error => error.detail?.reason === "NO_LOSS");
  } finally { mixed.close(); }
  assert.deepEqual(readFileSync(history), original);
});
