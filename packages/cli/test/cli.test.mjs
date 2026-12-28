// End-to-end tests: the built CLI (`node bin/irontrellis.mjs …`) is spawned
// against a temporary history through the full scenario, then compared with
// the core API on the demo history. Build first (`pnpm build`).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { runBounded } from "./support/bounded-child.mjs";
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync, realpathSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const { COMMANDS, demo } = await import("../dist/cli.js");
const core = await import("@ramex-labs/irontrellis");
const { LEGACY, olderHistory } = await import("./older-formats.mjs");

const VENDORED_FIXTURE = resolve(here, "../../reference-0.2/tests/fixtures/handover-history.jsonl");

const run = (args, options = {}) => {
  const result = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", ...options.env }, cwd: options.cwd }, 60_000);
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
};
const json = (args, options) => {
  const r = run([...args, "--json"], options);
  let value;
  try { value = JSON.parse(r.stdout); } catch (error) { assert.fail(`not one JSON document (${error.message}):\n${r.stdout}\n${r.stderr}`); }
  return { ...r, value };
};
/** The CLI as a child process that does not block the test (for lock tests). MR-475 item 3: bound to the test (killed with its
 * process group past 120 s; the wait then rejects naming the command). */
const runAsync = (args, options = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", ...options.env } })
  .then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
const ok = (r, message) => assert.equal(r.code, 0, `${message ?? "expected exit 0"}\n${r.stdout}\n${r.stderr}`);
/** --help or --version beside another argument: the help on stderr, nothing on stdout, exit 2. */
const notDone = (r, usage) => {
  assert.equal(r.code, 2, r.stdout + r.stderr); assert.equal(r.stdout, "");
  assert.match(r.stderr, usage); assert.match(r.stderr, /\nnothing was done: --help and --version stand alone\./);
};

const tempDir = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};

// ------------------------------------------------------------------ the scenario, command by command

test("the scenario through the CLI: init → structure → grants → decisions → succession → handover → verify", async (t) => {
  const dir = tempDir(t), history = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };

  // init's history is for the hook and this command line; a gateway refuses it (PROFILE_MISMATCH), so init must not send its id there.
  assert.match(run(["init", "--history", join(dir, "said.jsonl")]).stdout, /set it as "historyId" in the hook's config\)/);
  const init = json(["init", "--owner", "operations", "--controller", "operator", "--max-events", "200"], { env });
  ok(init);
  assert.equal(init.value.format, "irontrellis-event/2");
  assert.equal(init.value.owner, "operations");
  assert.match(init.value.historyId, /^0x[0-9a-f]{64}$/, "A-41.3: init prints the historyId readers pin");
  // Genesis (committed to a next key: pre-rotation, on by default) and principal.
  assert.equal(init.value.head.position, 1);
  assert.ok(existsSync(`${history}.owner-key.json`));
  assert.equal(init.value.nextKeyFile, `${history}.owner-next-key.json`);
  assert.equal(init.value.nextKeyCommitted, true);
  assert.deepEqual(init.value.warnings.map((w) => w.code), ["NEXT_KEY_ON_HOST"]);
  assert.equal(json(["init"], { env }).value.error.code, "HISTORY_EXISTS");

  for (const id of ["bea", "alex"]) {
    const r = json(["agent", "create", id], { env });
    ok(r);
    assert.equal(r.value.recorded, `agent ${id}`);
    assert.match(r.value.eventId, /^event:/);
  }
  ok(json(["role", "create", "reviewer"], { env }));
  ok(json(["succession", "declare", "handover", "--from", "bea", "--to", "alex", "--role", "reviewer"], { env }));
  ok(json(["appoint", "bea", "--role", "reviewer", "--tenure", "shift:1", "--number", "1", "--succession", "handover"], { env }));

  const keyFile = join(dir, "bea.key.json");
  const admitted = json(["session", "admit", "session:bea", "--agent", "bea", "--epoch", "1", "--key", "key:bea", "--expires", "+1d", "--new-key", keyFile], { env });
  ok(admitted);
  assert.equal(admitted.value.keyFile, keyFile);
  const key = JSON.parse(readFileSync(keyFile, "utf8"));
  assert.equal(key.scheme, "ed25519");
  assert.match(key.credential, /^0x[0-9a-f]{64}$/);
  const bare = json(["session", "admit", "session:x", "--agent", "bea", "--epoch", "1", "--key", "key:x", "--expires", "+1d"], { env });
  assert.equal(bare.value.error.code, "USAGE");

  ok(json(["grant", "collect", "--to", "bea", "--actions", "read,collect", "--resources", "incident:42", "--expires", "+12h", "--delegable", "1"], { env }));
  const dup = json(["grant", "collect", "--to", "bea", "--actions", "read", "--resources", "incident:42", "--expires", "+12h"], { env });
  assert.equal(dup.code, 1);
  assert.equal(dup.value.error.code, "TRANSITION_REJECTED");
  assert.match(dup.value.error.message, /refuse/);

  // Decisions: ALLOW exits 0, DENY exits 2.
  const allow = json(["authorize", "--actor", "bea", "--action", "read", "--resource", "incident:42"], { env });
  assert.equal(allow.code, 0);
  assert.equal(allow.value.decision, "ALLOW");
  assert.equal(allow.value.scope, "CAPTURED_HISTORY_ONLY");
  const deny = json(["authorize", "--actor", "alex", "--action", "read", "--resource", "incident:42"], { env });
  assert.equal(deny.code, 2);
  assert.equal(deny.value.decision, "DENY");
  assert.equal(deny.value.evidence.code, "NO_AUTHORITY");
  assert.match(deny.stdout, /"NO_AUTHORITY"/, "the DENY document on stdout names its reason");

  // Delegation and prohibition.
  ok(json(["delegate", "sub", "--parent", "collect", "--from", "bea", "--to", "alex", "--actions", "read", "--resources", "incident:42", "--expires", "+1h"], { env }));
  assert.equal(json(["authorize", "--actor", "alex", "--action", "read", "--resource", "incident:42"], { env }).value.decision, "ALLOW");
  ok(json(["prohibit", "no-alex", "--actions", "read", "--resources", "incident:42", "--subject", "alex", "--root", "collect", "--expires", "+2h"], { env }));
  const prohibited = json(["why", "--actor", "alex", "--action", "read", "--resource", "incident:42"], { env });
  assert.equal(prohibited.value.epistemicStatus, "ESTABLISHED");
  assert.equal(prohibited.value.answer.authorization.decision, "DENY");
  assert.equal(prohibited.value.answer.authorization.code, "PROHIBITED");
  ok(json(["revoke", "no-alex"], { env }));
  const why = json(["why", "--actor", "alex", "--action", "read", "--resource", "incident:42"], { env });
  assert.equal(why.value.answer.authorization.decision, "ALLOW");
  assert.deepEqual(why.value.answer.authorization.proof.permissionPath.map((g) => g.authorityId), ["collect", "sub"]);
  const human = run(["why", "--actor", "alex", "--action", "read", "--resource", "incident:42"], { env });
  ok(human);
  assert.match(human.stdout, /^◆ irontrellis \d+\.\d+\.\d+.* — agents change\. the structure holds\.\n/);
  assert.match(human.stdout, /\nALLOW  alex: read on incident:42/);
  assert.match(human.stdout, /collect \(operations → bea\) › sub \(bea → alex\)/);

  const responsible = json(["responsible", "--actor", "alex", "--action", "read", "--resource", "incident:42"], { env });
  assert.equal(responsible.value.answer.authorizationDecision, "ALLOW");
  assert.ok(responsible.value.answer.attributions.some((a) => a.kind === "ACTOR" && a.subjectId === "alex"));
  assert.ok(responsible.value.answer.attributions.some((a) => a.kind === "AUTHORITY_SOURCE" && a.subjectId === "collect"));

  // Status and capacity before the handover.
  const status = json(["status"], { env });
  ok(status);
  assert.equal(status.value.capacity.maxEvents, 200);
  assert.equal(status.value.capacity.mode, "OPEN");
  assert.equal(status.value.pinnedHead.status, "MATCHES");
  assert.equal(status.value.pinnedHeadStatus, "MATCHES");
  assert.equal(status.value.pinnedAttestation, "VERIFIED");
  assert.equal(status.value.anchorLogStatus, "NONE");
  assert.equal(status.value.ok, true);
  assert.equal(status.value.counts["grants live"], 2);
  assert.equal(status.value.counts["grants revoked"], 1);
  assert.equal(json(["capacity"], { env }).value.profile, "irontrellis-capacity/1");

  // Succession: bea → alex.
  const before = json(["handover", "bea"], { env });
  assert.equal(before.value.terminated, false);
  assert.deepEqual(before.value.liveGrants.map((g) => [g.authorityId, g.followsSuccession]), [["collect", false]]);
  assert.deepEqual(before.value.sessions.map((s) => [s.sessionId, s.current]), [["session:bea", true]]);
  const succeeded = json(["succeed", "h1", "--rule", "handover", "--from", "bea", "--from-tenure", "shift:1", "--to", "alex", "--to-tenure", "shift:2", "--role", "reviewer", "--number", "2"], { env });
  ok(succeeded);
  assert.equal(succeeded.value.status, "HANDOVER_RECORDED");
  // Format 2 seals the handover with a STATE_CHECKPOINT (SPEC §7.3).
  assert.deepEqual(succeeded.value.eventIds, ["handover:h1:retire", "handover:h1:transfer", "handover:h1:checkpoint"]);
  const after = json(["handover", "bea"], { env });
  assert.equal(after.value.terminated, true);
  assert.deepEqual(after.value.tenures, []);
  assert.equal(after.value.sessions[0].current, false);
  assert.equal(after.value.survives.epistemicStatus, "ESTABLISHED");
  assert.equal(after.value.survives.answer.lifecycleStatus, "TERMINATED");
  const report = run(["handover", "bea"], { env });
  ok(report);
  assert.match(report.stdout, /Handover report for bea/);
  assert.match(report.stdout, /bea is terminated\. bea leaves 0 open duties, 1 live grant that will not follow a successor, and 1 session \(1 no longer current\)\./);
  assert.match(report.stdout, /collect — read, collect on incident:42/);
  assert.match(report.stdout, /session:bea .* not current/);
  const survives = json(["survives", "bea"], { env });
  assert.equal(survives.value.answer.transferredRoleTenures.length, 1);
  assert.equal(json(["authorize", "--actor", "bea", "--action", "read", "--resource", "incident:42"], { env }).value.evidence.code, "AGENT_INACTIVE");
  // The delegation bea issued is evaluated against bea's own status: alex no longer reads.
  assert.equal(json(["authorize", "--actor", "alex", "--action", "read", "--resource", "incident:42"], { env }).value.decision, "DENY");

  // Epoch advance, unappoint and terminate on alex.
  ok(json(["epoch", "advance", "alex", "--from", "1", "--to", "2"], { env }));
  ok(json(["succession", "declare", "sr2", "--from", "alex", "--to", "bea", "--role", "reviewer"], { env }));
  ok(json(["unappoint", "alex", "--role", "reviewer", "--tenure", "shift:2"], { env }));
  ok(json(["appoint", "alex", "--role", "reviewer", "--tenure", "shift:3", "--number", "3", "--succession", "sr2"], { env }));
  ok(json(["agent", "terminate", "alex", "--succession", "sr2", "--role", "reviewer", "--tenure", "shift:3"], { env }));
  assert.equal(json(["status"], { env }).value.counts["agents terminated"], 2);

  // Anchor (the local anchor log), then verify. The anchor kind is --kind; --witness names only remote witnesses (init).
  for (const args of [["anchor", "--witness", "local"], ["anchor", "--kind", "http"]]) {
    const refused = json(args, { env });
    assert.equal(refused.code, 1, args.join(" "));
    assert.equal(refused.value.error.code, "USAGE", args.join(" "));
  }
  const anchored = json(["anchor"], { env });
  ok(anchored);
  assert.equal(anchored.value.anchor, "local-head-file");
  assert.ok(existsSync(`${history}.anchors`));
  const verify = json(["verify"], { env });
  ok(verify);
  assert.equal(verify.value.ok, true);
  assert.equal(verify.value.report.chain, "OK");
  assert.equal(verify.value.report.controlSignatures, "VERIFIED");
  assert.equal(verify.value.report.pinnedAttestation, "VERIFIED");
  assert.deepEqual(verify.value.report.anchors.map((a) => a.status), ["PREFIX_OK"]);
  assert.equal(verify.value.report.anchorLogStatus, "OK");
  assert.deepEqual(verify.value.failures, []);
  const verifyHuman = run(["verify"], { env });
  ok(verifyHuman);
  assert.match(verifyHuman.stdout, /VERIFIED/);
  assert.match(verifyHuman.stdout, /anchor log\s+OK/);
  assert.equal(json(["status"], { env }).value.anchorLogStatus, "OK");

  // Export: markers for bigints, one array.
  const exported = run(["export", "--json"], { env });
  ok(exported);
  const events = core.jsonParseWithBigints(exported.stdout);
  assert.equal(events.length, verify.value.report.eventCount);
  assert.equal(events[0].type, "DEPLOYMENT_INITIALIZED");
  const pretty = run(["export"], { env });
  assert.equal(JSON.parse(pretty.stdout).length, events.length);

  // --history on the command line beats the environment; --at is honoured.
  const other = json(["--history", history, "status"], { env: { IRONTRELLIS_HISTORY: "/nowhere" } });
  ok(other);
  const early = json(["survives", "bea", "--at", "1000"], { env });
  assert.equal(early.value.epistemicStatus, "INDETERMINATE");
  assert.equal(early.value.code, "CAUSAL_TIME_INVALID");

  // Rollback: truncate the file after it was pinned (and anchored).
  const lines = readFileSync(history, "utf8").split("\n").filter((l) => l.length > 0);
  writeFileSync(history, `${lines.slice(0, 6).join("\n")}\n`);
  const rolled = json(["verify"], { env });
  assert.equal(rolled.code, 1);
  assert.equal(rolled.value.ok, false);
  assert.equal(rolled.value.error.code, "ROLLBACK_DETECTED");
  assert.equal(rolled.value.report.pinnedHeadStatus, "ROLLBACK");
  assert.ok(rolled.value.failures.some((f) => f.startsWith("PIN_ROLLBACK:")));
  assert.ok(rolled.value.failures.some((f) => f.startsWith("ANCHOR_LOG_ROLLBACK:")), "the anchor log still holds the later head");
  const rolledHuman = run(["verify"], { env });
  assert.equal(rolledHuman.code, 1);
  assert.match(rolledHuman.stdout, /FAILED/);
  assert.match(rolledHuman.stdout, /ROLLBACK_DETECTED/);
  assert.match(rolledHuman.stdout, /Failures \(2\)\n  PIN_ROLLBACK: /);
  const blocked = json(["status"], { env });
  assert.equal(blocked.code, 1);
  assert.equal(blocked.value.error.code, "ROLLBACK_DETECTED");
  assert.equal(blocked.value.error.context.reason, "BEHIND_PIN");
  const blockedHuman = run(["status"], { env });
  assert.equal(blockedHuman.code, 1);
  // MR-170/MR-173 (f22 step 4, FLIPS-02 §3 item 6): the text line names the subreason, "error: CODE [SUBREASON] — sentence".
  assert.match(blockedHuman.stderr, /^error: ROLLBACK_DETECTED \[BEHIND_PIN\] — The history file does not contain its pinned head/);

  // --accept-rollback re-pins the file as it is, attested with the owner key; the witness keeps failing until its log is archived.
  const accepted = json(["verify", "--accept-rollback", "--reason", "test: re-pin after a deliberate truncation"], { env });
  assert.equal(accepted.code, 1);
  assert.equal(accepted.value.report.eventCount, 6);
  assert.equal(accepted.value.report.pinnedHeadStatus, "MATCHES");
  assert.equal(accepted.value.report.pinnedAttestation, "VERIFIED");
  assert.equal(typeof accepted.value.report.rollbackAcceptedAt, "number");
  assert.ok(accepted.value.report.previousPin.position > 5);
  assert.deepEqual(accepted.value.failures.map((f) => f.split(":")[0]), ["ANCHOR_LOG_ROLLBACK"]);
  assert.ok(accepted.value.notes.some((n) => n.startsWith("ANCHOR_LOG_AFTER_ACCEPTED_ROLLBACK:")));
  const archived = `${history}.anchors.archived`;
  renameSync(`${history}.anchors`, archived);
  const clean = json(["verify"], { env });
  ok(clean);
  assert.equal(clean.value.report.rollbackAcceptedAt, accepted.value.report.rollbackAcceptedAt);
  assert.ok(clean.value.notes.some((n) => n.startsWith("ROLLBACK_ACCEPTED:")));
  const cleanHuman = run(["verify"], { env });
  ok(cleanHuman);
  assert.match(cleanHuman.stdout, /rollback\s+accepted at .* · the previous pin was at position \d+/);
  const afterStatus = json(["status"], { env });
  ok(afterStatus);
  assert.equal(afterStatus.value.rollbackAcceptedAt, accepted.value.report.rollbackAcceptedAt);
  // --anchors-file consults another anchor log: the archived one still holds the removed head.
  const witnessed = json(["verify", "--anchors-file", archived], { env });
  assert.equal(witnessed.code, 1);
  assert.equal(witnessed.value.report.anchorLogStatus, "ROLLBACK");
  assert.equal(json(["verify", "--anchors-file", join(dir, "nowhere.anchors")], { env }).value.error.code, "ANCHORS_NOT_FOUND");
});

// ------------------------------------------------------------------ pins: missing, unattested, malformed

test("verify fails on a missing pin; --allow-unpinned accepts it; --accept-rollback re-pins attested; plain repin refuses an unattested pin, repin --accept-rollback attests it", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "bea"], { env }));
  ok(json(["grant", "g1", "--to", "bea", "--actions", "read", "--resources", "r:1", "--expires", "+1h"], { env }));
  ok(json(["verify"], { env }));

  // B1: deleting the pin no longer passes.
  unlinkSync(`${history}.head`);
  const missing = json(["verify"], { env });
  assert.equal(missing.code, 1);
  assert.equal(missing.value.ok, false);
  assert.equal(missing.value.report.pinnedHeadStatus, "MISSING");
  assert.deepEqual(missing.value.failures.map((f) => f.split(":")[0]), ["PIN_MISSING"]);
  assert.equal(missing.value.error.code, "VERIFICATION_FAILED");
  const missingHuman = run(["verify"], { env });
  assert.equal(missingHuman.code, 1);
  assert.match(missingHuman.stdout, /pinned head\s+MISSING \(no pin file beside/);
  assert.match(missingHuman.stdout, /PIN_MISSING: /);
  // Readers and writers refuse the file, and say how to recover.
  const reader = json(["authorize", "--actor", "bea", "--action", "read", "--resource", "r:1"], { env });
  assert.equal(reader.code, 1);
  assert.equal(reader.value.error.code, "ROLLBACK_DETECTED");
  assert.equal(reader.value.error.context.reason, "PIN_MISSING");
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(reader.value.error.message, /pinned head file is missing; .*Leave the pin unchanged until that is settled: docs\/OPERATOR\.md/);
  assert.match(reader.value.error.fields.pinPath, /\.head$/);
  assert.equal(json(["revoke", "g1"], { env }).value.error.code, "ROLLBACK_DETECTED");

  const allowed = json(["verify", "--allow-unpinned", "--reason", "test: verify after the pin was deleted"], { env });
  ok(allowed);
  assert.equal(allowed.value.ok, true);
  assert.ok(allowed.value.notes.some((n) => n.startsWith("PIN_MISSING:") && n.includes("allowUnpinned")));
  assert.ok(!existsSync(`${history}.head`), "--allow-unpinned is read-only");

  const repinned = json(["verify", "--accept-rollback", "--reason", "test: re-pin after the pin was deleted"], { env });
  ok(repinned);
  assert.equal(repinned.value.report.pinnedHeadStatus, "MATCHES");
  assert.equal(repinned.value.report.pinnedAttestation, "VERIFIED", "the re-pin is attested with the owner key");
  assert.equal(typeof repinned.value.report.rollbackAcceptedAt, "number");
  assert.equal(JSON.parse(readFileSync(`${history}.head`, "utf8")).attestation.keyId, "owner:1");
  ok(json(["verify"], { env }));
  ok(json(["authorize", "--actor", "bea", "--action", "read", "--resource", "r:1"], { env }));

  // A pin without an owner attestation (as older releases wrote it) fails verify, and readers refuse it (R1): its
  // fields are all public. Plain repin refuses to attest it; repin --accept-rollback does, recording the acceptance.
  const pin = JSON.parse(readFileSync(`${history}.head`, "utf8"));
  delete pin.attestation;
  writeFileSync(`${history}.head`, `${JSON.stringify(pin)}\n`);
  const unattested = json(["verify"], { env });
  assert.equal(unattested.code, 1);
  assert.equal(unattested.value.report.pinnedAttestation, "MISSING");
  assert.deepEqual(unattested.value.failures.map((f) => f.split(":")[0]), ["PIN_ATTESTATION_MISSING"]);
  ok(json(["verify", "--allow-unpinned", "--reason", "test: verify with an unattested pin"], { env }));
  const status = json(["status"], { env });
  assert.equal(status.code, 1);
  assert.equal(status.value.error.code, "ROLLBACK_DETECTED");
  assert.equal(status.value.error.context.reason, "PIN_UNATTESTED");
  const plainRepin = json(["repin"], { env });
  assert.equal(plainRepin.code, 1);
  assert.equal(plainRepin.value.error.code, "REPIN_REFUSED");
  assert.equal(plainRepin.value.error.context.reason, "PIN_UNATTESTED");
  const repin = json(["repin", "--accept-rollback", "--reason", "test: attest an unattested pin"], { env });
  ok(repin);
  assert.equal(repin.value.pinnedAttestation, "VERIFIED");
  assert.equal(repin.value.acceptedRollback, true);
  assert.equal(repin.value.previousPin.attestation, undefined);
  ok(json(["verify"], { env }));
  ok(json(["status"], { env }));

  // A malformed pin is reported as malformed, not as removed events (L10).
  writeFileSync(`${history}.head`, "{ not json");
  const malformed = json(["verify"], { env });
  assert.equal(malformed.code, 1);
  assert.equal(malformed.value.report.pinnedHeadStatus, "MALFORMED");
  assert.match(run(["verify"], { env }).stdout, /pinned head\s+MALFORMED \(the pin file cannot be parsed/);
  const refused = run(["status"], { env });
  assert.equal(refused.code, 1);
  // MR-170/MR-173 (f22 step 4, FLIPS-02 §3 item 6): the text line names the subreason, "error: CODE [SUBREASON] — sentence".
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(refused.stderr, /^error: ROLLBACK_DETECTED \[PIN_MALFORMED\] — The pinned head file is malformed/);
  assert.match(refused.stderr, /^  pinPath: ".*\.head"$/m);
  ok(json(["verify", "--accept-rollback", "--reason", "test: re-pin over a malformed pin"], { env }));
  ok(json(["verify"], { env }));

  // repin needs the owner key and a format-2 history (older formats are read only, SPEC §16.1).
  renameSync(`${history}.owner-key.json`, `${history}.key.aside`);
  assert.equal(json(["repin"], { env }).value.error.code, "KEY_UNAVAILABLE");
  const legacy = await olderHistory(join(dir, "legacy.jsonl"), LEGACY);
  const legacyRepin = json(["--history", legacy, "repin"]);
  assert.equal(legacyRepin.value.error.code, "FORMAT_READ_ONLY");
  assert.equal(legacyRepin.value.error.context.reason, "LEGACY");
});

// ------------------------------------------------------------------ R1 / R2: forged pins and witnesses on open

/** Grants g1 and g2 to a2, revokes both, anchors the head; returns the lines before the two revocations. */
const revokedHistory = (env) => {
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "a2"], { env }));
  ok(json(["grant", "g1", "--to", "a2", "--actions", "read", "--resources", "r:1", "--expires", "+1h"], { env }));
  ok(json(["grant", "g2", "--to", "a2", "--actions", "read", "--resources", "r:1", "--expires", "+1h"], { env }));
  ok(json(["revoke", "g1"], { env }));
  ok(json(["revoke", "g2"], { env }));
  const denied = json(["authorize", "--actor", "a2", "--action", "read", "--resource", "r:1"], { env });
  assert.equal(denied.code, 2);
  assert.equal(denied.value.decision, "DENY");
  assert.equal(denied.value.evidence.code, "REVOKED");
  assert.match(denied.stdout, /"REVOKED"/, "the DENY document on stdout names its reason");
};
const readerCommands = [
  ["authorize", "--actor", "a2", "--action", "read", "--resource", "r:1"],
  ["why", "--actor", "a2", "--action", "read", "--resource", "r:1"],
  ["responsible", "--actor", "a2", "--action", "read", "--resource", "r:1"],
  ["status"], ["export"], ["handover", "a2"], ["survives", "a2"], ["capacity"],
];
/** Cuts the file back to `keep` lines and writes a pin WITHOUT attestation at that head: every field is public. */
const forgeUnattestedPin = (history, keep) => {
  const kept = readFileSync(history, "utf8").split("\n").filter(Boolean).slice(0, keep);
  writeFileSync(history, `${kept.join("\n")}\n`);
  const head = core.openHistoryStore(history, { inspect: true }).head();
  writeFileSync(`${history}.head`, `${JSON.stringify({ version: "irontrellis-pinned-head/1", ...head, recordHash: JSON.parse(kept.at(-1)).recordHash, pinnedAt: Date.now() })}\n`);
};

test("grant, delegate, prohibit and revoke name the cause of a refusal where the history shows it, and the next step for it", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  const grant = (id, to, ...extra) => ["grant", id, "--to", to, "--actions", "read", "--resources", "docs", "--expires", "+1h", ...extra];
  for (const args of [["init"], ["agent", "create", "bea"], ["agent", "create", "cy"], grant("read-docs", "bea"), grant("kept", "bea"), ["revoke", "read-docs"]]) ok(json(args, { env }));
  const before = readFileSync(history);
  const used = [grant("read-docs", "bea"), grant("kept", "cy"), ["prohibit", "kept", "--actions", "read", "--resources", "docs", "--global"]];
  const cases = [
    ...used.map((args) => [args, "NAME_ALREADY_USED", /never used twice/, /a name that was never used/]),
    [grant("new", "bob"), "AGENT_UNKNOWN", /no agent of the name given with --to/, /irontrellis agent create/],
    [["delegate", "new", "--parent", "kpet", "--from", "bea", "--to", "cy", "--actions", "read", "--resources", "docs", "--expires", "+1h"], "PERMISSION_UNKNOWN", /name given with --parent/, /irontrellis handover <agent>/],
    [["revoke", "read-dosc"], "PERMISSION_UNKNOWN", /no permission or prohibition of the name given/, /irontrellis handover <agent>/],
    [["revoke", "read-docs"], "ALREADY_WITHDRAWN", /already withdrawn, and stays withdrawn/, /irontrellis handover <agent>/],
  ];
  for (const [args, reason, sentence, next] of cases) {
    const r = json(args, { env });
    assert.equal(r.code, 1, args.join(" "));
    assert.equal(r.value.error.code, "TRANSITION_REJECTED");
    assert.equal(r.value.error.context.reason, reason, args.join(" "));
    assert.match(r.value.error.message, sentence);
    assert.match(r.value.error.message, /^The history's rules refuse this event .+; nothing was written\.$/);
    assert.match(r.value.error.nextStep, next);
  }
  // Contrast: a cause the history does not show by a name (more than the parent allows) keeps the general refusal.
  const wide = json(["delegate", "wide", "--parent", "kept", "--from", "bea", "--to", "cy", "--actions", "read,write", "--resources", "docs", "--expires", "+1h"], { env });
  assert.equal(wide.value.error.code, "TRANSITION_REJECTED");
  assert.equal(wide.value.error.context.reason, undefined);
  assert.match(wide.value.error.nextStep, /irontrellis status/);
  assert.deepEqual(readFileSync(history), before, "every one was refused with nothing written");
  // The command the next step names lists what is in force, by name.
  const listed = run(["handover", "bea"], { env }).stdout;
  assert.match(listed, /kept/);
  assert.doesNotMatch(listed, /read-docs/);
});

test("session admit --new-key: a wrong --expires makes no key file, and a refused admission names the one it made", async (t) => {
  const dir = tempDir(t), env = { IRONTRELLIS_HISTORY: join(dir, "h.jsonl") }, keyFile = join(dir, "s.key.json");
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "bot"], { env }));
  const admit = (agent, epoch, expires) => json(["session", "admit", "s", "--agent", agent, "--epoch", epoch, "--key", "k", "--new-key", keyFile, "--expires", expires], { env });
  assert.equal(admit("bot", "1", "tomorrow").value.error.code, "USAGE");
  assert.ok(!existsSync(keyFile), "a wrong --expires: no key file is made");
  for (const [agent, epoch] of [["nobody", "1"], ["bot", "5"]]) {
    const refused = admit(agent, epoch, "+1h");
    assert.equal(refused.value.error.code, "TRANSITION_REJECTED");
    assert.equal(refused.value.error.fields.keyFile, keyFile, "the refusal names the file that was made");
    unlinkSync(keyFile);
  }
  const admitted = admit("bot", "1", "+1h");
  ok(admitted);
  assert.equal(admitted.value.keyFile, keyFile);
});

test("verify --accept-rollback says that the file was re-pinned only when it was", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), head = `${history}.head`, env = { IRONTRELLIS_HISTORY: history };
  const accept = (...extra) => run(["verify", "--accept-rollback", "--reason", "test: what the re-pin line says", ...extra], { env });
  const NOTHING = /--accept-rollback: nothing was re-pinned; the remote witnesses were NOT asked/, DONE = /--accept-rollback: the file was re-pinned as it is, with the owner key; the remote witnesses were NOT asked/;
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "bea"], { env }));
  const pin = readFileSync(head);
  const other = accept("--expect-history-id", `0x${"ab".repeat(32)}`);
  assert.equal(other.code, 1);
  assert.match(other.stdout, NOTHING);
  const healthy = accept();
  ok(healthy);
  assert.match(healthy.stdout, NOTHING, "a pin that is right is left as it is");
  assert.deepEqual(readFileSync(head), pin);
  // An anchor log that cannot be read is never accepted: verify fails, and the missing pin stays missing.
  unlinkSync(head);
  mkdirSync(`${history}.anchors`);
  const unreadable = accept();
  assert.equal(unreadable.code, 1);
  assert.match(unreadable.stdout, NOTHING);
  assert.ok(!existsSync(head));
  rmSync(`${history}.anchors`, { recursive: true });
  const done = accept();
  ok(done);
  assert.match(done.stdout, DONE);
  assert.ok(existsSync(head));
  // The accepted rollback stays recorded in the pin; a second run has nothing to do and says so.
  assert.match(accept().stdout, NOTHING);
});

test("verify --accept-rollback refuses a wrong --log-origin, --log-key, --tsa-chain or --witness before it re-pins anything", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "bea"], { env }));
  unlinkSync(`${history}.head`);
  for (const extra of [["--log-origin", "log.example"], ["--log-key", "not-a-key"], ["--tsa-chain", join(dir, "none.pem")], ["--witness", "not-a-key"]]) {
    const r = json(["verify", "--accept-rollback", "--reason", "test: a wrong option stops before the re-pin", ...extra], { env });
    assert.equal(r.code, 1, extra[0]);
    assert.ok(r.value.error !== undefined && r.value.report === undefined, r.stdout);
    assert.ok(!existsSync(`${history}.head`), `${extra[0]}: nothing was re-pinned`);
  }
});

test("R1: every reader refuses a truncated history with an unattested pin; writers and repin refuse; --accept-rollback re-pins", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  revokedHistory(env);
  // The attack: cut both revocations (the last two lines) and forge the pin. No key is used.
  const lines = readFileSync(history, "utf8").split("\n").filter(Boolean).length;
  forgeUnattestedPin(history, lines - 2);
  for (const args of readerCommands) {
    const r = json(args, { env });
    assert.equal(r.code, 1, `${args[0]} must refuse:\n${r.stdout}`);
    assert.equal(r.value.error.code, "ROLLBACK_DETECTED", args[0]);
    assert.equal(r.value.error.context.reason, "PIN_UNATTESTED", args[0]);
  }
  const human = run(readerCommands[0], { env });
  assert.equal(human.code, 1);
  assert.doesNotMatch(human.stdout, /ALLOW/);
  // MR-170/MR-173 (f22 step 4, FLIPS-02 §3 item 6): the text line names the subreason, "error: CODE [SUBREASON] — sentence".
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(human.stderr, /^error: ROLLBACK_DETECTED \[PIN_UNATTESTED\] — The pinned head file carries no owner attestation, so it cannot rule out a truncation/);
  assert.match(human.stderr, /^  pinPath: ".*\.head"$/m);
  // The next owner-keyed write does not launder it, and neither does repin; nothing is written.
  const pinText = readFileSync(`${history}.head`, "utf8"), fileText = readFileSync(history, "utf8");
  const grant = json(["grant", "g3", "--to", "a2", "--actions", "read", "--resources", "r:9", "--expires", "+1h"], { env });
  assert.equal(grant.code, 1);
  assert.equal(grant.value.error.context.reason, "PIN_UNATTESTED");
  const refused = run(["repin"], { env });
  assert.equal(refused.code, 1);
  // MR-170/MR-173 (f22 step 4, FLIPS-02 §3 item 6): the text line names the subreason, "error: CODE [SUBREASON] — sentence".
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(refused.stderr, /^error: REPIN_REFUSED \[PIN_UNATTESTED\] — The pinned head file carries no owner attestation.* repin did not attest this head.*repin --accept-rollback/s);
  assert.match(refused.stderr, /^  pinPath: ".*\.head"$/m);
  assert.equal(readFileSync(`${history}.head`, "utf8"), pinText);
  assert.equal(readFileSync(history, "utf8"), fileText);
  const verify = json(["verify"], { env });
  assert.equal(verify.code, 1);
  assert.ok(verify.value.failures.some((f) => f.startsWith("PIN_ATTESTATION_MISSING")));
  // The operator accepts the file deliberately: the pin is attested and records the acceptance; readers answer again.
  const accepted = json(["repin", "--accept-rollback", "--reason", "test: accept the truncated history deliberately"], { env });
  ok(accepted);
  assert.equal(accepted.value.acceptedRollback, true);
  assert.equal(accepted.value.pin.previousPin.attestation, undefined);
  assert.match(run(["repin", "--accept-rollback", "--reason", "test: accept the truncated history deliberately"], { env }).stdout, /REPINNED/);
  ok(json(["authorize", "--actor", "a2", "--action", "read", "--resource", "r:1"], { env }), "the operator accepted the cut file");
  // A pin carrying the owner's genuine attestation of the removed revocation is PIN_ATTESTED_NOT_PREFIX; an altered one is
  // PIN_ATTESTATION_INVALID.
  ok(json(["revoke", "g1"], { env }));
  const genuine = JSON.parse(readFileSync(`${history}.head`, "utf8"));
  forgeUnattestedPin(history, readFileSync(history, "utf8").split("\n").filter(Boolean).length - 1);
  const forged = JSON.parse(readFileSync(`${history}.head`, "utf8"));
  const authorize = () => json(["authorize", "--actor", "a2", "--action", "read", "--resource", "r:1"], { env });
  writeFileSync(`${history}.head`, JSON.stringify({ ...forged, attestation: genuine.attestation }));
  const notPrefix = authorize();
  assert.equal(notPrefix.value.error.context.reason, "PIN_ATTESTED_NOT_PREFIX");
  assert.match(notPrefix.value.error.message, /The owner attested a head at position \d+ that this history file does not contain/);
  writeFileSync(`${history}.head`, JSON.stringify({ ...forged, attestation: { ...genuine.attestation, head: { ...genuine.attestation.head, position: 1 } } }));
  assert.equal(authorize().value.error.context.reason, "PIN_ATTESTATION_INVALID");
});

test("R2: readers refuse an older copy restored with its own attested pin when <history>.anchors holds a later head", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "a2"], { env }));
  ok(json(["grant", "g1", "--to", "a2", "--actions", "read", "--resources", "r:1", "--expires", "+1h"], { env }));
  copyFileSync(history, join(dir, "old.jsonl"));
  copyFileSync(`${history}.head`, join(dir, "old.jsonl.head"));
  ok(json(["revoke", "g1"], { env }));
  ok(json(["anchor", "--kind", "local"], { env }));
  copyFileSync(join(dir, "old.jsonl"), history);
  copyFileSync(join(dir, "old.jsonl.head"), `${history}.head`);
  for (const args of readerCommands) {
    const r = json(args, { env });
    assert.equal(r.code, 1, `${args[0]} must refuse:\n${r.stdout}`);
    assert.equal(r.value.error.context.reason, "ANCHOR_LOG_ROLLBACK", args[0]);
  }
  // MR-170/MR-173 (f22 step 4, FLIPS-02 §3 item 6): the text line names the subreason, "error: CODE [SUBREASON] — sentence".
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  const anchorRefusal = run(readerCommands[0], { env }).stderr;
  assert.match(anchorRefusal, /^error: ROLLBACK_DETECTED \[ANCHOR_LOG_ROLLBACK\] — The anchor log holds an owner-attested head at position \d+ that this history file does not contain/);
  assert.match(anchorRefusal, /^  anchorLogPath: ".*h\.jsonl\.anchors"$/m);
  const refused = json(["repin"], { env });
  assert.equal(refused.value.error.code, "REPIN_REFUSED");
  assert.equal(refused.value.error.context.reason, "ANCHOR_LOG_ROLLBACK");
  // Accepted deliberately: the pin records it; verify and readers keep failing until the log is archived.
  const accepted = json(["repin", "--accept-rollback", "--reason", "test: accept the restored copy deliberately"], { env });
  assert.equal(accepted.code, 1, "verify still fails on the witness");
  assert.equal(accepted.value.acceptedRollback, true);
  assert.equal(accepted.value.anchorLogStatus, "ROLLBACK");
  assert.equal(json(readerCommands[0], { env }).value.error.context.reason, "ANCHOR_LOG_ROLLBACK");
  renameSync(`${history}.anchors`, join(dir, "archived.anchors"));
  ok(json(readerCommands[0], { env }));
  // An unreadable log fails every reader with its own code.
  writeFileSync(`${history}.anchors`, "{torn");
  const unreadable = run(readerCommands[0], { env });
  assert.equal(unreadable.code, 1);
  // MR-170/MR-173 (f22 step 4, FLIPS-02 §3 item 6): the text line names the subreason, "error: CODE [SUBREASON] — sentence".
  assert.match(unreadable.stderr, /^error: ANCHOR_LOG_UNREADABLE \[ANCHOR_LOG_UNREADABLE\] — The anchor log .* cannot be read/);
});

// ------------------------------------------------------------------ damaged and empty files (M6)

test("a damaged file is INVALID_HISTORY with the store's reason; HISTORY_EMPTY only for an empty file", (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "bea"], { env }));
  writeFileSync(history, `${readFileSync(history, "utf8")}{"version":"irontrellis-portable`, { flag: "w" });
  for (const args of [["status"], ["authorize", "--actor", "bea", "--action", "read", "--resource", "r"], ["why", "--actor", "bea", "--action", "read", "--resource", "r"], ["handover", "bea"], ["export"], ["agent", "create", "alex"]]) {
    const r = json(args, { env });
    assert.equal(r.code, 1, args.join(" "));
    assert.equal(r.value.error.code, "INVALID_HISTORY", args.join(" "));
    assert.match(r.value.error.message, /incomplete record/, args.join(" "));
  }
  const human = run(["status"], { env });
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(human.stderr, /^error: INVALID_HISTORY \[INCOMPLETE_RECORD\] — The history file is damaged, out of order or fails a signature or hash check: the history file has an incomplete record \(its last line is cut off\)\./);
  const verify = json(["verify"], { env });
  assert.equal(verify.code, 1);
  assert.equal(verify.value.error.code, "INVALID_HISTORY");
  // Bad UTF-8 is a damaged file too.
  writeFileSync(history, Buffer.from([0xff, 0xfe, 0x0a]));
  assert.equal(json(["status"], { env }).value.error.code, "INVALID_HISTORY");

  const empty = join(dir, "empty.jsonl");
  writeFileSync(empty, "");
  const r = json(["--history", empty, "status"]);
  assert.equal(r.code, 1);
  assert.equal(r.value.error.code, "HISTORY_EMPTY");
});

// ------------------------------------------------------------------ writers under a held lock (M10)

test("writes retry under a held lock, parallel writers take turns, and an unreleased lock is named", async (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl"), lock = `${history}.writer-lock`;
  const env = { IRONTRELLIS_HISTORY: history };
  ok(json(["init"], { env }));
  // A lock held by a live process (this test) that lets go after 300 ms: the write waits and succeeds.
  writeFileSync(lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now() }));
  const pending = runAsync(["agent", "create", "bea", "--json"], { env });
  await new Promise((resolveWait) => setTimeout(resolveWait, 300));
  unlinkSync(lock);
  const waited = await pending;
  ok(waited);
  assert.equal(JSON.parse(waited.stdout).recorded, "agent bea");

  // A lock that is never released: the command gives up after its retries and names the lock.
  writeFileSync(lock, JSON.stringify({ pid: process.pid, hostname: hostname(), createdAt: Date.now() }));
  const busy = json(["agent", "create", "alex"], { env });
  assert.equal(busy.code, 1);
  assert.equal(busy.value.error.code, "HISTORY_CONFLICT");
  // A-184.1: a lock path is compared after canonicalising both sides (on macOS a tmpdir path may run through a symlink).
  assert.equal(realpathSync(busy.value.error.context.lockPath), realpathSync(lock));
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.equal(busy.value.error.fields.lockPath, busy.value.error.context.lockPath);
  assert.ok(!busy.value.error.message.includes(busy.value.error.context.lockPath), busy.value.error.message);
  assert.match(busy.value.error.message, /gave up after 15 seconds, and nothing was written/);
  assert.equal(busy.value.error.nextStep, "Run the command again: another writer changed the history, or held its writer lock, while it ran.", "a held lock is not a changed history");
  const busyHuman = run(["agent", "create", "alex"], { env });
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.match(busyHuman.stderr, new RegExp(`^error: HISTORY_CONFLICT — Another process holds the history's writer lock \\(pid ${process.pid}`));
  assert.equal(realpathSync(JSON.parse(/^  lockPath: (".*")$/m.exec(busyHuman.stderr)[1])), realpathSync(lock));
  // anchor waits on the store's own lock timeout and names the lock too.
  const anchorBusy = json(["anchor"], { env });
  assert.equal(anchorBusy.value.error.code, "STORE_BUSY");
  assert.equal(realpathSync(anchorBusy.value.error.context.lockPath), realpathSync(lock));
  unlinkSync(lock);

  // Four parallel writers, three writes each: every write lands.
  const loops = [0, 1, 2, 3].map(async (n) => {
    for (let i = 0; i < 3; i += 1) {
      const r = await runAsync(["agent", "create", `w${n}-${i}`], { env });
      assert.equal(r.code, 0, r.stderr);
    }
  });
  await Promise.all(loops);
  assert.equal(json(["status"], { env }).value.counts.agents, 13);
  ok(json(["verify"], { env }));
});

// ------------------------------------------------------------------ input errors name the argument (L8)

test("input errors name the argument and the limit; engine refusals carry the engine's reason", (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(json(["init"], { env }));
  ok(json(["agent", "create", "bea"], { env }));
  const actions = Array.from({ length: 33 }, (_, i) => `a${i}`).join(",");
  const tooMany = json(["grant", "g", "--to", "bea", "--actions", actions, "--resources", "r", "--expires", "+1h"], { env });
  assert.equal(tooMany.value.error.code, "INVALID_INPUT");
  assert.equal(tooMany.value.error.message, "An argument is not valid: --actions has 33 values; a list is limited to 32.");
  const long = json(["agent", "create", "x".repeat(129)], { env });
  assert.equal(long.value.error.code, "INVALID_INPUT");
  assert.match(long.value.error.message, /<id> is 129 characters long; identifiers are limited to 128/);
  // MR-464: the operating system bounds a whole command line (Windows: 32,767 characters, CreateProcess), so the count is shown
  // with the longest argument this platform passes: 100,000 characters on Linux and macOS; on Windows, once the premise holds (a
  // 100,000-character command line is not started at all), 30,000.
  if (process.platform === "win32") {
    const tooLong = spawnSyncBounded(process.execPath, [BIN, "agent", "create", "x".repeat(100_000), "--json"], { encoding: "utf8", env: { ...process.env, ...env } }, 60_000);
    assert.ok(tooLong.error !== undefined && tooLong.status === null, "the premise: Windows does not start a 100,000-character command line: " + (tooLong.error?.code ?? tooLong.status));
  }
  const huge = process.platform === "win32" ? 30_000 : 100_000;
  assert.match(json(["agent", "create", "x".repeat(huge)], { env }).value.error.message, new RegExp(huge + " characters long"));
  assert.match(json(["grant", "g", "--to", "b".repeat(200), "--actions", "read", "--resources", "r", "--expires", "+1h"], { env }).value.error.message, /--to is 200 characters long/);
  assert.match(json(["grant", "g", "--to", "bea", "--actions", "read,read", "--resources", "r", "--expires", "+1h"], { env }).value.error.message, /--actions lists "read" more than once/);
  assert.match(json(["grant", "g", "--to", "bea", "--actions", "read", "--resources", "r", "--expires", "+1h", "--max-amount", "9".repeat(80)], { env }).value.error.message, /--max-amount .* limited to 2\^256 - 1/);
  const human = run(["grant", "g", "--to", "bea", "--actions", actions, "--resources", "r", "--expires", "+1h"], { env });
  // MR-170/MR-173 (f22 step 4, FLIPS-02 §3 item 6): text mode adds the effect sentence and a "Next:" line.
  assert.equal(human.stderr, "error: INVALID_INPUT — An argument is not valid: --actions has 33 values; a list is limited to 32. Nothing was changed.\n  Next: Correct the argument or file the detail names, then run the command again.\n");
  // 32 values are accepted.
  ok(json(["grant", "g32", "--to", "bea", "--actions", Array.from({ length: 32 }, (_, i) => `a${i}`).join(","), "--resources", "r", "--expires", "+1h"], { env }));
  // An engine refusal names what the engine found.
  const unknown = json(["grant", "g2", "--to", "nobody", "--actions", "read", "--resources", "r", "--expires", "+1h"], { env });
  assert.equal(unknown.value.error.code, "TRANSITION_REJECTED");
  assert.match(unknown.value.error.message, /^The history's rules refuse this event in the current state \(event at position \d+ rejected: .+\); nothing was written\.$/);
  // A session key file is never overwritten, and says so with a code.
  const keyFile = join(dir, "k.json");
  writeFileSync(keyFile, "{}");
  const exists = json(["session", "admit", "s1", "--agent", "bea", "--epoch", "1", "--key", "k1", "--expires", "+1h", "--new-key", keyFile], { env });
  assert.equal(exists.value.error.code, "FILE_EXISTS");
  const left = run(["session", "admit", "s1", "--agent", "bea", "--epoch", "1", "--key", "k1", "--expires", "+1h", "--new-key", keyFile], { env });
  assert.match(left.stderr, /If an earlier session admit made it and the session was not recorded, remove the file or name another one/);
});

test("init refuses an existing owner key unless --reuse-existing-key", (t) => {
  const dir = tempDir(t), history = join(dir, "h.jsonl");
  const env = { IRONTRELLIS_HISTORY: history };
  ok(json(["--history", join(dir, "first.jsonl"), "init"]));
  copyFileSync(join(dir, "first.jsonl.owner-key.json"), `${history}.owner-key.json`);
  const refused = json(["init"], { env });
  assert.equal(refused.code, 1);
  assert.equal(refused.value.error.code, "KEY_EXISTS");
  assert.match(refused.value.error.message, /not adopted silently.*--reuse-existing-key/);
  assert.equal(refused.value.error.context.keyPath, `${history}.owner-key.json`);
  assert.ok(!existsSync(history));
  const reused = json(["init", "--reuse-existing-key", "--reason", "test: adopt the key file the test placed"], { env });
  ok(reused);
  assert.deepEqual(reused.value.ownerKeys, [JSON.parse(readFileSync(`${history}.owner-key.json`, "utf8")).keyId]);
});

// ------------------------------------------------------------------ demo

test("demo runs with no arguments, leaves a verifiable history and answers WHY / WHO / WHAT", async (t) => {
  const dir = tempDir(t);
  const r = json(["demo", "--dir", dir]);
  ok(r);
  const d = r.value;
  assert.equal(d.history, join(dir, "history.jsonl"));
  assert.equal(d.verify.ok, true);
  assert.deepEqual(d.verify.failures, []);
  assert.equal(d.verify.pinnedAttestation, "VERIFIED");
  assert.equal(d.verify.anchorLogStatus, "OK", "the demo anchors its head in the local anchor log");
  assert.ok(existsSync(`${d.history}.anchors`));
  assert.equal(d.why.answer.authorization.decision, "ALLOW");
  assert.equal(d.why.answer.authorization.proof.runtimeSessionId, "session:bea");
  assert.equal(d.whyNow.answer.authorization.decision, "DENY");
  assert.equal(d.whyNow.answer.authorization.code, "AGENT_INACTIVE");
  const assignees = d.responsible.answer.attributions.filter((a) => a.kind === "PERFORMANCE_ASSIGNEE").map((a) => a.subjectId).sort();
  assert.deepEqual(assignees, ["alex", "bea"]);
  assert.equal(d.survives.answer.lifecycleStatus, "TERMINATED");
  assert.deepEqual(d.survives.answer.currentPerformanceAssignments.map((p) => [p.obligationId, p.assigneeId]), [["duty:42", "alex"]]);
  assert.deepEqual(d.handover.openDuties.map((x) => [x.id, x.assignee, x.status]), [["duty:42", "bea", "OPEN"]]);
  assert.deepEqual(d.handover.liveGrants.map((g) => g.authorityId), ["collect"]);
  assert.deepEqual(d.handoverAfter.openDuties.map((x) => [x.id, x.assignee]), [["duty:42", "alex"]]);
  assert.ok(!d.handoverAfter.liveGrants.some((g) => g.authorityId === "collect"));

  // The printed commands work on the history it left behind.
  const env = { IRONTRELLIS_HISTORY: d.history };
  const verified = json(["verify"], { env });
  ok(verified);
  assert.equal(verified.value.report.anchorLogStatus, "OK");
  const who = json(["responsible", "--intent", "operation:42"], { env });
  ok(who);
  assert.deepEqual(who.value.answer.attributions.filter((a) => a.temporalBasis === "LATER_CAUSAL_STATE" && a.kind === "PERFORMANCE_ASSIGNEE").map((a) => a.subjectId).sort(), ["alex", "bea"]);
  const clash = json(["responsible", "--intent", "operation:42", "--actor", "bea"], { env });
  assert.equal(clash.value.error.code, "USAGE");
  const unknown = json(["why", "--intent", "nope"], { env });
  assert.equal(unknown.value.error.code, "INVALID_INPUT");
  const positional = json(["why", "--actor", "bea", "--action", "read", "--resource", "incident:42", "--position", "12"], { env });
  assert.equal(positional.value.answer.authorization.decision, "ALLOW");
  assert.equal(positional.value.scope.headRelationship, "STRICT_EXTENSION");

  // The CLI's handover report is the core's.
  const state = core.openHistoryStore(d.history).state();
  const owner = core.openLocalOwner({ historyFile: d.history, domain: state.genesis.domain, owner: "operations", controller: "operator", now: () => Date.now() });
  const at = 1_800_000_000_000;
  const mine = json(["handover", "alex", "--at", String(at)], { env }).value;
  const theirs = JSON.parse(core.jsonStringifyWithBigints(owner.handover("alex", { at })));
  assert.deepEqual(mine, theirs);

  const human = run(["demo", "--dir", join(dir, "again")]);
  ok(human);
  assert.match(human.stdout, /^◆ irontrellis/);
  assert.match(human.stdout, /WHY was bea allowed to read incident:42\?/);
  assert.match(human.stdout, /WHO is responsible for that action now\?/);
  assert.match(human.stdout, /performance assignee\s+alex/);
  assert.match(human.stdout, /WHAT survives bea\?/);
  assert.match(human.stdout, /Leaving now would leave 1 open duty, 1 live grant that will not follow a successor, and 1 session\./);
  assert.match(human.stdout, /OPEN  duty:42 — Review the collected material for incident 42\./);
  assert.match(human.stdout, /The history is at /);
  assert.equal(json(["demo", "--history", "/x"]).value.error.code, "USAGE");
});

// ------------------------------------------------------------------ migration of a legacy fixture

// The format of the file and the format in its migratedFrom record are separate.
for (const [fixture, target, from, label] of [
  ["v2-regenerated/histories/migrated-legacy-v2.jsonl", "irontrellis-event/2", LEGACY, "format-2"],
  ["v2-regenerated/histories/migrated-format1-v2.jsonl", "irontrellis-event/2", "irontrellis-event/1", "format-2"],
  ["v1/histories/migrated-v1.jsonl", "irontrellis-event/1", LEGACY, "format-1"],
]) {
  test(`migrate status distinguishes the target from the source in ${fixture}`, (t) => {
    const history = join(tempDir(t), "target.jsonl");
    copyFileSync(resolve(here, "../../../conformance", fixture), history);
    const args = ["migrate", "--status", "--history", history];
    const report = json(args);
    ok(report);
    assert.equal(report.value.kind, "MIGRATION_TARGET");
    assert.equal(report.value.format, target);
    assert.equal(report.value.migratedFrom.format, from);
    const text = run(args);
    ok(text);
    assert.ok(text.stdout.includes(`a ${label} history migrated from ${from} (`), text.stdout);
  });
}

test("migrate re-records the legacy handover fixture; the archive keeps answering intent questions", async (t) => {
  // No host fallback path (publication hygiene, as S5-27): without the vendored fixture the test skips and says why.
  if (!existsSync(VENDORED_FIXTURE)) { t.skip(`the vendored legacy fixture ${VENDORED_FIXTURE} is absent`); return; }
  const dir = tempDir(t);
  const source = join(dir, "handover-history.jsonl");
  copyFileSync(VENDORED_FIXTURE, source);
  const original = readFileSync(source);
  const target = join(dir, "migrated.jsonl");
  // A Continuity-written history has no pinned head: migration needs the explicit flag, and a refusal leaves nothing behind.
  const unpinned = json(["migrate", source, target]);
  assert.equal(unpinned.code, 1);
  assert.equal(unpinned.value.error.code, "MIGRATION_UNSUPPORTED");
  assert.equal(unpinned.value.error.context.reason, "SOURCE_UNPINNED");
  assert.match(unpinned.value.error.message, /no pinned head.*Continuity-written histories never have a pin.*--accept-unpinned-source/);
  assert.ok(!existsSync(target) && !existsSync(`${target}.owner-key.json`));
  const migrated = json(["migrate", source, target, "--accept-unpinned-source", "--reason", "test: legacy fixture has no pinned head"]);
  ok(migrated);
  // 4ge: the 26 transcribed events plus the --accept-unpinned-source disposition, appended after them.
  assert.equal(migrated.value.eventCount, 26 + 1);
  assert.equal(migrated.value.sourceHead.position, 25);
  assert.equal(migrated.value.targetHead.position, 25 + 1);
  // A-41.3: the target's historyId (recordHash(0)) for hook and gateway configs.
  assert.equal(migrated.value.historyId, JSON.parse(readFileSync(target, "utf8").split("\n")[0]).recordHash);
  // The target genesis commits the new owner key to a next key (default), written beside the target.
  assert.equal(migrated.value.nextKeyCommitted, true);
  assert.equal(migrated.value.nextKeyFile, `${realpathSync(target)}.owner-next-key.json`); // A-184.1: the target is reported canonical
  assert.deepEqual(core.openHistoryStore(target).state().events[0].data.nextKeyDigests, migrated.value.nextKeyDigests);
  // `owner status` still gates on format 1 (G3 moves the CLI to format 2); the commitment is asserted on the genesis above.
  assert.deepEqual(readFileSync(source), original, "the source is untouched");
  assert.equal(migrated.value.phase, "FENCED");
  assert.match(migrated.value.stateRoot, /^0x[0-9a-f]{64}$/);
  // The fence (SPEC §16.2 step 6): the source is read only and names the target; a re-run with the same plan resumes and reports the same head.
  assert.equal(existsSync(`${source}.migrated`), true);
  assert.equal(json(["migrate", source, join(dir, "elsewhere.jsonl"), "--accept-unpinned-source", "--reason", "test: legacy fixture has no pinned head"]).value.error.context.reason, "SOURCE_FENCED");
  // 4ge R9: the first run finalized the target's record of its disposition log; a re-run (the history exists, with its
  // id) reads that record and leaves it byte for byte as it is (no PENDING record over it, no lost earlier logs).
  const bindingPath = `${target}.dispositions-binding.json`, bindingBefore = readFileSync(bindingPath, "utf8");
  assert.equal(JSON.parse(bindingBefore).pending, undefined);
  assert.equal(JSON.parse(bindingBefore).historyId, migrated.value.historyId);
  const rerun = json(["migrate", source, target, "--accept-unpinned-source", "--reason", "test: legacy fixture has no pinned head"]);
  ok(rerun);
  assert.equal(readFileSync(bindingPath, "utf8"), bindingBefore, "the re-run leaves the final record as it is");
  assert.deepEqual(rerun.value.targetHead, migrated.value.targetHead);
  const planStatus = json(["migrate", "--status", `${target}.migration-plan.json`]);
  ok(planStatus);
  assert.equal(planStatus.value.phase, "FENCED");
  assert.equal(planStatus.value.verified, true);
  assert.match(run(["migrate", "--status", `${target}.migration-plan.json`]).stdout, /FENCED  /);
  // The migration stays done when the new history is used; no answer advises to remove one of its files.
  ok(json(["--history", target, "agent", "create", "bea"]));
  const inUse = json(["migrate", "--status", `${target}.migration-plan.json`]);
  ok(inUse);
  assert.deepEqual([inUse.value.phase, inUse.value.verified, inUse.value.problems, inUse.value.next], ["FENCED", true, [], planStatus.value.next]);
  const lost = tempDir(t);
  cpSync(dir, lost, { recursive: true });
  const gone = join(lost, "migrated.jsonl"), lostStatus = () => json(["migrate", "--status", `${gone}.migration-plan.json`]).value;
  rmSync(gone);
  const fencedNext = lostStatus();
  assert.equal(fencedNext.verified, false);
  assert.match(fencedNext.next, /^stop and change nothing: the fence shows .*Do not run migrate again/);
  assert.match(fencedNext.next, /irontrellis --history .*migrated\.jsonl verify/);
  rmSync(join(lost, "handover-history.jsonl.migrated"));
  copyFileSync(join(lost, "handover-history.jsonl"), gone);
  const pinnedNext = lostStatus();
  assert.match(pinnedNext.next, /^stop and change nothing: the pin shows/);
  rmSync(`${gone}.head`);
  const strayNext = lostStatus();
  assert.equal(strayNext.verified, false);
  assert.match(strayNext.next, /^run the same irontrellis migrate command again: /);
  assert.ok(strayNext.next.includes(`move aside ${strayNext.target}, ${strayNext.target}.state (do not delete them)`), strayNext.next);
  for (const { next } of [fencedNext, pinnedNext, strayNext]) assert.doesNotMatch(next, /\(or remove/);
  // Each further migration case needs its own (unfenced) copy of the source.
  let copies = 0;
  const fresh = () => { const copy = join(dir, `source-${(copies += 1)}.jsonl`); copyFileSync(source, copy); return copy; };
  // An owner key file already at the target's key path is not adopted silently.
  const second = join(dir, "second.jsonl");
  copyFileSync(`${target}.owner-key.json`, `${second}.owner-key.json`);
  const keyExists = json(["migrate", fresh(), second, "--accept-unpinned-source", "--reason", "test: legacy fixture has no pinned head"]);
  assert.equal(keyExists.value.error.code, "KEY_EXISTS");
  assert.match(keyExists.value.error.message, /--reuse-existing-key/);
  const reused = json(["migrate", fresh(), second, "--accept-unpinned-source", "--reuse-existing-key", "--reason", "test: unpinned legacy fixture; adopt the key file the test placed"]);
  ok(reused);
  assert.equal(reused.value.ownerKeyId, migrated.value.ownerKeyId);
  // --no-next-key migrates without a commitment (owner commit-next-key adds one later); the flags exclude each other.
  const bare = join(dir, "bare-migrated.jsonl");
  const uncommitted = json(["migrate", fresh(), bare, "--accept-unpinned-source", "--reason", "test: legacy fixture migrated without a next key", "--no-next-key"]);
  ok(uncommitted);
  assert.equal(uncommitted.value.nextKeyCommitted, false);
  assert.equal(existsSync(`${bare}.owner-next-key.json`), false);
  assert.equal(Object.hasOwn(core.openHistoryStore(bare).state().events[0].data, "nextKeyDigests"), false);
  assert.equal(json(["migrate", fresh(), join(dir, "x.jsonl"), "--accept-unpinned-source", "--reason", "test: reach the USAGE refusal of two next-key flags", "--no-next-key", "--next-public-key", `0x${"11".repeat(32)}`]).value.error.code, "USAGE");

  const status = json(["--history", target, "status"]);
  ok(status);
  assert.equal(status.value.format, "irontrellis-event/2");
  assert.equal(status.value.migratedFrom.position, 25);
  assert.equal(status.value.owner, "principal:first-look");
  const verify = json(["--history", target, "verify"]);
  ok(verify);
  assert.equal(verify.value.report.controlSignatures, "VERIFIED");
  assert.equal(verify.value.report.pinnedAttestation, "VERIFIED");

  // Decisions are unchanged by migration: the target's transcribed prefix (position 25) answers as the source does.
  const q = ["authorize", "--actor", "b:first-look", "--action", "record-review-progress", "--resource", "obligation:first-look", "--at", "30"];
  const before = json(["--history", source, ...q]);
  assert.equal(before.value.decision, "ALLOW");
  const prefix = json(["--history", target, "why", ...q.slice(1, 7), "--position", "25", "--at", "30"]);
  assert.equal(prefix.value.answer.authorization.decision, before.value.decision, "the transcribed prefix answers as the source");
  // 4ge (Coordinator ruling, 5 Nov): the target answers from its migration time on (the --accept-unpinned-source
  // disposition carries that time); a question about an earlier time is INDETERMINATE and says where to ask.
  const afterwards = json(["--history", target, ...q]);
  assert.deepEqual([afterwards.code, afterwards.value.decision, afterwards.value.evidence.code], [3, "INDETERMINATE", "CAUSAL_TIME_INVALID"]);
  assert.match(afterwards.value.migrationNote, /^this history was migrated at \d{4}-\d{2}-\d{2}T[^;]+; it answers from then on\. Ask the source history \(its head 0x[0-9a-f]{64} at position 25\) about earlier times$/);
  assert.match(run(["--history", target, ...q]).stdout, /this history was migrated at /);
  const legacyStatus = json(["--history", source, "status"]);
  assert.equal(legacyStatus.value.format, "continuity-event/0.2");
  assert.equal(legacyStatus.value.capacity.profile, "continuity-managed-capacity/1");
  const handover = json(["--history", source, "handover", "a:first-look", "--at", "30"]);
  ok(handover);
  assert.equal(handover.value.terminated, true);

  // The recorded admission is re-evaluated on the archive; the migrated copy says so.
  const who = json(["--history", source, "responsible", "--intent", "intent:first-look"]);
  ok(who);
  assert.equal(who.value.answer.authorizationDecision, "ALLOW");
  assert.ok(who.value.answer.attributions.some((a) => a.kind === "PERFORMANCE_ASSIGNEE" && a.subjectId === "b:first-look"));
  const refused = json(["--history", target, "responsible", "--intent", "intent:first-look"]);
  assert.equal(refused.value.error.code, "MIGRATED_INTENT");
  const anchored = json(["--history", source, "anchor"]);
  assert.equal(anchored.value.error.code, "FORMAT_READ_ONLY");
  assert.equal(anchored.value.error.context.reason, "MIGRATED");
  // 4ge (Astra's G3 R2, the Coordinator's refined rule): WHY's early causal-time failure gets the note as well...
  const whyEarly = json(["--history", target, "why", ...q.slice(1, 7), "--at", "30"]);
  assert.equal(whyEarly.value.epistemicStatus, "INDETERMINATE");
  assert.match(whyEarly.value.migrationNote, /^this history was migrated at /);
  // ...and the note is anchored on the RECORDED migration time: after a later write, a time between the migration and
  // that write is INDETERMINATE for the ordinary reason, with no note pointing at the source.
  const migratedAt = core.openHistoryStore(target).state().events.find((e) => e.type === "OVERRIDE_DISPOSITION_RECORDED").timestamp;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  ok(json(["--history", target, "agent", "create", "probe:later"]));
  const between = json(["--history", target, ...q.slice(0, 7), "--at", String(migratedAt)]);
  assert.deepEqual([between.value.decision, between.value.evidence.code, "migrationNote" in between.value], ["INDETERMINATE", "CAUSAL_TIME_INVALID", false]);
  const earlier = json(["--history", target, ...q.slice(0, 7), "--at", String(migratedAt - 1)]);
  assert.match(earlier.value.migrationNote, /^this history was migrated at /, "a time before the migration still gets the note");
});

// ------------------------------------------------------------------ help, errors, environment

test("the README's command table names every command", () => {
  const rows = readFileSync(new URL("../README.md", import.meta.url), "utf8").split("| group | commands |")[1].split("\n\n")[0];
  assert.deepEqual([...COMMANDS, demo].map((c) => c.name).filter((name) => !rows.includes(`\`${name}\``)), []);
});

test("--help works for every command and the command list is complete", () => {
  const all = [...COMMANDS, demo];
  const expected = [
    "init", "status", "verify", "export", "migrate", "agent create", "agent terminate", "role create", "appoint", "unappoint", "succession declare", "succeed",
    "session admit", "epoch advance", "grant", "delegate", "prohibit", "revoke", "authorize", "why", "responsible", "survives", "handover", "anchor", "anchor verify", "capacity", "demo", "repin",
    "owner status", "owner commit-next-key", "owner rotate-key", "owner recover", "owner export-key-events", "witness add", "witness status", "witness sync", "witness remove",
    // W1 witness-state fix (WITNESS-STATE-FIX-DESIGN-02 section 4.3): the checked recovery of the side file's lock.
    "witness recover-lock",
    "signer test", "signer ref", "signer list", "signer to-ssh", "doctor", "cosign", "upgrade",
    "budget declare", "budget update", "budget close", "budget show", "budget headroom", "checkpoint create", "checkpoint ensure", "checkpoint list", "checkpoint verify", "checkpoint cosign", "checkpoint coverage",
    "counterparty register", "counterparty rotate", "counterparty retire", "counterparty receipts",
    "duty describe", "duty activate", "duty dispose", "duty contest", "duty inspect", "export verify",
    "dispositions show", "dispositions record", "dispositions repair",
    "quarantine rotation-batch", "inspect rotation-batch", "repair rotation-batch",
    // f25: the briefing (every platform) and the shared operator-record store (Linux and macOS).
    "brief", ...(process.platform === "win32" ? [] : ["operator-store init", "operator-store status"]),
    // f24 (MR-464): the Windows helper approval commands, on Windows only (windows-commands.ts WINDOWS_COMMANDS).
    ...(process.platform === "win32" ? ["windows approve-helper", "windows revoke-helper", "windows helper-status"] : []),
  ];
  assert.deepEqual(all.map((c) => c.name).sort(), expected.sort());
  const main = run(["--help"]);
  ok(main);
  for (const c of all) {
    assert.ok(main.stdout.includes(`  ${c.name}`), `main help lists ${c.name}`);
    const r = run([...c.name.split(" "), "--help"]);
    ok(r, `${c.name} --help`);
    assert.match(r.stdout, new RegExp(`usage: irontrellis ${c.name.replace(/ /g, " ")}`), `${c.name} usage line`);
    assert.ok(r.stdout.includes("--history <file>"), `${c.name} help shows global options`);
    for (const option of c.options) assert.ok(r.stdout.includes(`--${option.name}`), `${c.name} help shows --${option.name}`);
  }
  assert.equal(run([]).code, 0);
  assert.match(run(["--version"]).stdout, /^irontrellis \d+\.\d+\.\d+/);
});

test("status says how many of the grants nobody revoked are expired or not yet valid", (t) => {
  const env = { IRONTRELLIS_HISTORY: join(tempDir(t), "history.jsonl") };
  ok(run(["init"], { env })); ok(run(["agent", "create", "bea"], { env }));
  const grant = (id, ...times) => ok(run(["grant", id, "--to", "bea", "--actions", "read", "--resources", id, ...times], { env }), id);
  grant("open", "--expires", "+2h");
  assert.equal("grantsOutsideTheirTime" in json(["status"], { env }).value, false);
  assert.doesNotMatch(run(["status"], { env }).stdout, /expired or not yet valid/);
  grant("short", "--expires", "+1h");
  const at = new Date(Date.now() + 90 * 60_000).toISOString();
  assert.equal(json(["authorize", "--actor", "bea", "--action", "read", "--resource", "short", "--at", at], { env }).value.decision, "DENY");
  const later = json(["status", "--at", at], { env }).value;
  assert.deepEqual([later.counts["grants live"], later.grantsOutsideTheirTime], [2, 1]);
  assert.match(run(["status", "--at", at], { env }).stdout, /grants live counts every grant nobody revoked: 1 of them is expired or not yet valid/);
});

test("--help and --version stand alone: beside another argument the command does not run, the help goes to stderr and the exit code is 2", (t) => {
  const history = join(tempDir(t), "history.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(run(["init"], { env }));
  const before = readFileSync(history);
  notDone(run(["agent", "create", "bot", "--version"], { env }), /usage: irontrellis agent create/);
  assert.deepEqual(readFileSync(history), before, "nothing was recorded");
  assert.match(json(["--version"]).value.irontrellis, /^\d+\.\d+\.\d+/);
  const first = run(["--json", "--version"]);
  ok(first);
  assert.deepEqual(JSON.parse(first.stdout), json(["--version"]).value);
  assert.match(run(["--no-color", "--help"]).stdout, /usage: irontrellis <command>/);
  notDone(run(["agent", "create", "--version", "--help"]), /usage: irontrellis agent create/);
  notDone(run(["--version", "--history", "x"]), /usage: irontrellis <command>/);
  for (const word of ["--help", "-h"]) {
    const alone = run(["agent", "create", word]);
    ok(alone); assert.match(alone.stdout, /usage: irontrellis agent create/);
  }
});

test("a value that an agent chose never gives exit 0 for a command whose exit code is an answer: --help and --version in every place", (t) => {
  const history = join(tempDir(t), "history.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(run(["init"], { env })); ok(run(["agent", "create", "bot"], { env }));
  const before = readFileSync(history), honest = ["--actor", "bot", "--action", "read", "--resource", "doc"];
  const denied = run(["authorize", ...honest], { env });
  assert.equal(denied.code, 2, "guard: the request is denied"); assert.match(denied.stdout, /DENY/);
  for (const value of ["--help", "--version", "--help=true", "--version=true"]) {
    for (const at of [1, 3, 5]) {
      const args = honest.with(at, value);
      notDone(run(["authorize", ...args], { env }), /usage: irontrellis authorize/);
      notDone(run(["--json", "authorize", ...args], { env }), /usage: irontrellis authorize/);
      // In one word it is the value: the command answers.
      const word = run(["authorize", ...honest.slice(0, at - 1), `${honest[at - 1]}=${value}`, ...honest.slice(at + 1)], { env });
      assert.equal(word.code, 2); assert.match(word.stdout, /DENY/); assert.doesNotMatch(word.stderr, /nothing was done/);
    }
    for (const args of [["authorize", ...honest, value], ["why", ...honest.with(5, value)], ["verify", "--expect-history-id", value], ["verify", "--history", value], ["export", "verify", value, "--expect-history-id", "x"],
      ["export", "verify", "view.json", value], ["checkpoint", "verify", "--history", value], ["anchor", "verify", "--log-key", value], ["status", "--history", value], ["witness", "status", "--history", value],
      ["brief", "--exit-status", value], ["doctor", history, value], ["doctor", "--support", value], ["revoke", value, "--reason", "x"], ["agent", "terminate", value, "--reason", "x"]])
      notDone(run(args, { env }), /usage: irontrellis /);
    // Behind a "--" it is a plain word, for --help as for --version: no help, and the command's own answer.
    const word = run(["agent", "terminate", "--reason", "x", "--", value], { env });
    assert.notEqual(word.code, 0); assert.doesNotMatch(word.stdout + word.stderr, /usage: irontrellis agent terminate|nothing was done/);
  }
  assert.deepEqual(readFileSync(history), before, "nothing was recorded");
});

test("--version behind a \"--\" is a plain word: the command runs; a \"--\" that is an option's value ends nothing", (t) => {
  const history = join(tempDir(t), "history.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(run(["init"], { env }));
  const before = readFileSync(history);
  notDone(run(["agent", "create", "bot", "--cosign-dir", "--", "--version"], { env }), /usage: irontrellis agent create/);
  assert.deepEqual(readFileSync(history), before, "nothing was recorded");
  const word = run(["agent", "create", "--", "--version"], { env });
  ok(word);
  assert.doesNotMatch(word.stdout, /^irontrellis \d+\.\d+/);
  assert.notDeepEqual(readFileSync(history), before, "the agent named --version was recorded");
});

test("status and capacity show the state records beside the limit that the owner declared, and only then", (t) => {
  const dir = tempDir(t);
  const [limited, plain] = ["limited", "plain"].map((name) => ({ IRONTRELLIS_HISTORY: join(dir, `${name}.jsonl`) }));
  ok(run(["init", "--max-state-records", "5"], { env: limited }));
  ok(run(["init"], { env: plain }));
  for (const id of ["ann", "bea"]) ok(run(["agent", "create", id], { env: limited }));
  const { stateRecords, mode } = json(["capacity"], { env: limited }).value;
  assert.ok(stateRecords >= 5);
  assert.equal(mode, "CONTROL_ONLY");
  assert.match(run(["status"], { env: limited }).stdout, new RegExp(`capacity +CONTROL_ONLY · \\d+ of unlimited · ${stateRecords} of 5 state records\\n`));
  assert.match(run(["capacity"], { env: limited }).stdout, new RegExp(`state records +${stateRecords} of 5\\n`));
  assert.match(run(["status"], { env: plain }).stdout, /capacity +OPEN · \d+ of unlimited\n/);
  assert.doesNotMatch(run(["capacity"], { env: plain }).stdout, /state records/);
  assert.match(run(["capacity"], { env: limited }).stdout, /\nCapacity is a point-in-time observation; it never grants authority\. Revocations and terminations are always admitted below the hard limit; lifecycle records of declared jobs also pass a full event budget, not a full record limit\.\n/);
});

test("--help after the first word of two-word commands lists them; without --help that word stays an unknown command", () => {
  for (const [word, member] of [["signer", "signer ref"], ["witness", "witness add"], ["owner", "owner rotate-key"]]) {
    const help = run([word, "--help"]);
    assert.deepEqual([help.code, help.stderr], [0, ""], word);
    for (const c of COMMANDS.filter((c) => c.name.startsWith(word + " "))) assert.ok(help.stdout.includes("  " + c.name + " "), c.name);
    assert.ok(help.stdout.includes("  " + member + " ") && !/^ {2}(grant|init) /m.test(help.stdout), help.stdout);
    const bare = run([word]);
    assert.equal(bare.code, 1);
    assert.match(bare.stderr, /^error: UNKNOWN_COMMAND /);
  }
  assert.match(run(["bogus", "--help"]).stderr, /^error: UNKNOWN_COMMAND /);
});

test("errors: exit 1, `error: CODE — sentence` on stderr, one JSON document with --json", () => {
  const unknown = run(["bogus"]);
  assert.equal(unknown.code, 1);
  assert.equal(unknown.stdout, "");
  assert.match(unknown.stderr, /^error: UNKNOWN_COMMAND — unknown command "bogus"/);
  // MR-170/MR-173 (f22 step 4, LAYER-DESIGN-02 §4: keys added only): --json keeps code and message and adds nextStep and outcome.
  assert.deepEqual(json(["bogus"]).value, { error: { code: "UNKNOWN_COMMAND", message: 'unknown command "bogus"', nextStep: "Run irontrellis --help for the command list.", outcome: "Nothing was changed." } });

  const noHistory = run(["status"], { env: { IRONTRELLIS_HISTORY: "" } });
  assert.equal(noHistory.code, 1);
  assert.match(noHistory.stderr, /^error: HISTORY_REQUIRED — Name the history file with --history <file> or the IRONTRELLIS_HISTORY environment variable\./);
  const missing = json(["--history", "/nowhere/h.jsonl", "status"]);
  assert.equal(missing.code, 1);
  assert.equal(missing.value.error.code, "HISTORY_NOT_FOUND");

  const usage = json(["grant", "x", "--to", "bea"]);
  assert.equal(usage.value.error.code, "USAGE");
  assert.match(usage.value.error.message, /--actions is required/);
  assert.equal(json(["grant", "x", "--bogus"]).value.error.message, "unknown option --bogus");
  // Roles are exclusive in both history formats: there is no shared-role option.
  assert.equal(json(["role", "create", "x", "--shared"]).value.error.message, "unknown option --shared");
  assert.equal(json(["appoint", "bea", "--role", "r", "--tenure", "t", "--number", "one"]).value.error.code, "USAGE");
  assert.equal(json(["why", "--actor", "a", "--action", "b", "--resource", "c", "--at", "yesterday"]).value.error.code, "USAGE");
});

test("brand output: header glyph follows the locale, colour only on a TTY without NO_COLOR", () => {
  const utf8 = run(["--help"], { env: { LANG: "en_US.UTF-8", LC_ALL: "" } });
  assert.match(utf8.stdout, /^◆ irontrellis/);
  const plain = run(["--help"], { env: { LC_ALL: "C", LANG: "C" } });
  assert.match(plain.stdout, /^\* irontrellis/);
  assert.ok(!utf8.stdout.includes("\u001b["), "no ANSI colour when stdout is not a TTY");
});

test("colour follows the open-source custom (founder 4bz): --no-color, NO_COLOR (any value), FORCE_COLOR (not 0 or false), else a TTY; the brand's ANSI-256 values", async () => {
  const { colourEnabled, PALETTE, style, stateWord } = await import("../dist/output.js");
  assert.deepEqual({ ...PALETTE }, { forge: 208, allow: 35, deny: 203, indeterminate: 178, open: 74, secondary: 245 });
  const on = (isTTY, env, flag) => colourEnabled({ isTTY, env }, flag);
  assert.equal(on(true, {}), true);
  assert.equal(on(false, {}), false, "no TTY, no colour");
  assert.equal(on(true, { TERM: "dumb" }), false);
  for (const value of ["1", "", "0", "false"]) assert.equal(on(true, { NO_COLOR: value }), false, `NO_COLOR=${JSON.stringify(value)}`);
  for (const value of ["1", "true", "2", "3", ""]) assert.equal(on(false, { FORCE_COLOR: value }), true, `FORCE_COLOR=${JSON.stringify(value)} without a TTY`);
  for (const value of ["0", "false", "FALSE"]) assert.equal(on(true, { FORCE_COLOR: value }), false, `FORCE_COLOR=${value}`);
  assert.equal(on(false, { FORCE_COLOR: "1", NO_COLOR: "1" }), false, "NO_COLOR wins over FORCE_COLOR");
  assert.equal(on(true, { FORCE_COLOR: "1" }, false), false, "--no-color wins over everything");
  const s = style({ isTTY: true, env: {} });
  assert.equal(stateWord(s, "DENY"), "\u001b[38;5;203mDENY\u001b[0m");
  assert.equal(stateWord(s, "OPEN"), "\u001b[38;5;74mOPEN\u001b[0m");
  // Through the command: FORCE_COLOR gives the Forge header without a TTY; --no-color and NO_COLOR take it away; --no-color is accepted by every command.
  const forced = run(["--help"], { env: { NO_COLOR: undefined, FORCE_COLOR: "1", LANG: "en_US.UTF-8", LC_ALL: "" } });
  assert.match(forced.stdout, /^\u001b\[38;5;208m◆ irontrellis\u001b\[0m/);
  const flagged = run(["why", "--no-color", "--help"], { env: { NO_COLOR: undefined, FORCE_COLOR: "1" } });
  assert.equal(flagged.code, 0, flagged.stderr);
  assert.ok(!flagged.stdout.includes("\u001b["), "--no-color");
  assert.ok(!run(["--help"], { env: { NO_COLOR: "", FORCE_COLOR: "1" } }).stdout.includes("\u001b["), "NO_COLOR empty");
  const unknown = run(["why", "--no-color", "--history", "/nonexistent/h.jsonl"], { env: { NO_COLOR: undefined, FORCE_COLOR: "1" } });
  assert.notEqual(unknown.code, 0);
  assert.ok(!unknown.stderr.includes("\u001b["), "errors honour --no-color too");
  assert.doesNotMatch(unknown.stderr, /unknown option/);
});

test("BRAND-001 p. 6 and p. 9: a state colour paints only the four state words, and Forge only the header's product marker (one highlight per view)", async (t) => {
  const { STATE_WORDS, style, stateWord, PALETTE } = await import("../dist/output.js");
  assert.deepEqual([...STATE_WORDS], ["ALLOW", "DENY", "INDETERMINATE", "OPEN"]);
  const s = style({ isTTY: true, env: {} });
  for (const word of ["FAILED", "WARNING", "OK", "QUEUED", "SIGNED", "NOT_A_STATE"]) assert.equal(stateWord(s, word), word, `${word} is not painted`);
  assert.equal(s.strong("FAILED"), "\u001b[1mFAILED\u001b[22m");
  // The source: paint() takes only forge and secondary (the compiler checks the type; this pins it against a cast).
  const src = resolve(here, "../src");
  for (const name of readdirSync(src).filter((n) => n.endsWith(".ts"))) {
    assert.doesNotMatch(readFileSync(join(src, name), "utf8"), /\.paint\([^;]*?"(?:allow|deny|indeterminate|open)"\)/, `${name}: a state tone outside stateWord`);
  }
  // Through the command, with colour forced: every state colour wraps exactly its own state word, and Forge appears once.
  const dir = tempDir(t);
  const forced = { NO_COLOR: undefined, FORCE_COLOR: "1", LANG: "en_US.UTF-8", LC_ALL: "" };
  const codeOf = { [PALETTE.allow]: "ALLOW", [PALETTE.deny]: "DENY", [PALETTE.indeterminate]: "INDETERMINATE", [PALETTE.open]: "OPEN" };
  for (const args of [["demo", "--dir", join(dir, "demo")], ["--help"]]) {
    const r = run(args, { env: forced });
    assert.equal(r.code, 0, r.stderr);
    const painted = [...r.stdout.matchAll(/\u001b\[38;5;(\d+)m([^\u001b]*)\u001b\[0m/g)].map((m) => [Number(m[1]), m[2]]);
    for (const [code, text] of painted) {
      if (code === PALETTE.secondary) continue;
      if (code === PALETTE.forge) { assert.match(text, /^◆ irontrellis$/, `${args[0]}: Forge on ${JSON.stringify(text)}`); continue; }
      assert.equal(codeOf[code], text, `${args[0]}: colour ${code} on ${JSON.stringify(text)}`);
    }
    assert.equal(painted.filter(([code]) => code === PALETTE.forge).length, 1, `${args[0]}: one Forge highlight`);
    if (args[0] === "demo") assert.ok(painted.some(([, text]) => STATE_WORDS.includes(text)), "the demo prints state words in colour");
  }
});

test("messages: every core error code has a plain sentence", async () => {
  const { CORE_MESSAGES, describe } = await import("../dist/messages.js");
  const source = readFileSync(resolve(here, "../../core/src/input.ts"), "utf8");
  const codes = [...source.matchAll(/^\s*\| "([A-Z_]+)"/gm)].map((m) => m[1]);
  assert.ok(codes.length >= 26);
  for (const code of codes) assert.equal(typeof CORE_MESSAGES[code], "string", `sentence for ${code}`);
  for (const code of Object.keys(CORE_MESSAGES)) assert.ok(codes.includes(code), `${code} is still a core code`);
  assert.equal(describe("NOT_A_CODE", "engine said so"), "engine said so");
});

// ------------------------------------------------------------------ owner key rotation and pre-rotation

test("pre-rotation: init commits a next key (or not, --no-next-key); owner status warns while it is on this host; rotate-key needs it (--next-key); commit-next-key", async (t) => {
  const dir = tempDir(t), history = join(dir, "history.jsonl"), next = `${history}.owner-next-key.json`;
  const WARNING = "move it offline; pre-rotation only protects you if the next key is not on this host";
  const init = run(["init", "--history", history]);
  ok(init);
  assert.match(init.stdout, /next key {3}.*owner-next-key\.json \(mode 0600/);
  assert.ok(init.stdout.includes(`WARNING  The next key ${next} sits beside the current owner key: ${WARNING}.`), init.stdout);
  const status = json(["owner", "status", "--history", history]);
  ok(status);
  assert.deepEqual([status.value.commitment.position, status.value.commitment.source], [0, "GENESIS"]);
  assert.equal(status.value.nextKeyFile.state, "COMMITTED");
  assert.equal(status.value.nextKeyOnHost, true);
  assert.deepEqual(status.value.warnings.map((w) => w.code), ["NEXT_KEY_ON_HOST"]);
  assert.ok(status.value.warnings[0].message.endsWith(WARNING));
  const human = run(["owner", "status", "--history", history]);
  ok(human);
  assert.match(human.stdout, /OWNER KEYS {2}next key on this host/);
  assert.match(human.stdout, /next key +COMMITTED · 1 key · in the genesis .* at position 0/);
  assert.ok(human.stdout.includes(WARNING));
  // Moved offline: no warning; the rotation refuses without it and names the remedy.
  const usb = join(dir, "usb-next-key.json");
  renameSync(next, usb);
  const offline = json(["owner", "status", "--history", history]);
  assert.deepEqual(offline.value.warnings, []);
  assert.equal(offline.value.nextKeyFile, null);
  assert.match(run(["owner", "status", "--history", history]).stdout, /next-key file +not on this host/);
  const refused = json(["owner", "rotate-key", "--history", history]);
  assert.equal(refused.code, 1);
  assert.equal(refused.value.error.code, "KEY_UNAVAILABLE");
  assert.match(refused.value.error.message, /only that key can replace them.*owner rotate-key --next-key <file>/);
  assert.equal(json(["owner", "rotate-key", "--history", history, "--next-key", join(dir, "nowhere.json")]).value.error.code, "NEXT_KEY_NOT_FOUND");
  const wrong = json(["owner", "rotate-key", "--history", history, "--next-key", `${history}.owner-key.json`]);
  assert.equal(wrong.value.error.code, "KEY_UNAVAILABLE");
  const rotated = json(["owner", "rotate-key", "--history", history, "--next-key", usb, "--reason", "drill"]);
  ok(rotated);
  assert.equal(rotated.value.preRotated, true);
  assert.equal(rotated.value.keyId, "owner:2");
  assert.equal(rotated.value.nextKeySource, usb);
  assert.equal(rotated.value.nextKeyFile, `${realpathSync(history)}.owner-next-key.json`);
  assert.equal(rotated.value.nextKeyCommitted, true);
  assert.deepEqual(rotated.value.warnings.map((w) => w.code), ["NEXT_KEY_ON_HOST"]);
  // ROTATED-RESUME-01: a key change is followed by one checkpoint, signed by this host's owner key.
  assert.equal(core.openHistoryStore(history).state().events.at(-1).id, rotated.value.checkpointEventId);
  const event = core.openHistoryStore(history).state().events.find((e) => e.id === rotated.value.eventId);
  assert.deepEqual(event.data.nextKeyAuthorizations.map((p) => p.keyId), ["owner:2"]);
  ok(run(["verify", "--history", history]));
  // The default path: the next key beside the history is taken; the output says the used copy now holds the owner key when it was elsewhere.
  const again = run(["owner", "rotate-key", "--history", history]);
  ok(again);
  assert.match(again.stdout, /ROTATED {2}owner key owner:2 → owner:3 \(pre-rotated: the committed next key\)/);
  assert.ok(again.stdout.includes(WARNING));
  // --no-next-key, then owner commit-next-key; a second commitment is refused.
  const bare = join(dir, "bare.jsonl");
  const created = json(["init", "--history", bare, "--no-next-key", "--reason", "test: history without a next key, committed later"]);
  ok(created);
  // 4ge: the genesis (0), the --no-next-key disposition recorded in the same first append (1).
  assert.equal(created.value.head.position, 1 + 1);
  assert.equal(core.openHistoryStore(bare, { inspect: true, witness: false }).state().events.find((e) => e.type === "OVERRIDE_DISPOSITION_RECORDED")?.data.path, "init --no-next-key");
  assert.equal(created.value.nextKeyCommitted, false);
  assert.equal(existsSync(`${bare}.owner-next-key.json`), false);
  assert.deepEqual(created.value.warnings.map((w) => w.code), ["NO_NEXT_KEY_COMMITMENT"]);
  assert.match(run(["owner", "status", "--history", bare]).stdout, /next key +NONE/);
  const committed = json(["owner", "commit-next-key", "--history", bare]);
  ok(committed);
  assert.equal(committed.value.committed, true);
  assert.equal(committed.value.keyId, "owner:2");
  assert.equal(committed.value.nextKeyFile, `${realpathSync(bare)}.owner-next-key.json`);
  assert.equal(committed.value.head.position, 2 + 1, "after the genesis, the principal, init's disposition record");
  assert.equal(committed.value.ownerKeysUnchanged, true);
  const commitEvent = core.openHistoryStore(bare).state().events[2 + 1]; // after init's disposition record
  assert.equal(commitEvent.type, "OWNER_KEYS_ROTATED", "a commitment-only rotation: the owner keys are kept");
  assert.deepEqual(commitEvent.data.ownerKeys.map((k) => k.keyId), ["owner:1"]);
  assert.match(run(["owner", "status", "--history", bare]).stdout, /next key +COMMITTED · 1 key · by the commitment-only rotation \(keys unchanged\)/);
  const twice = json(["owner", "commit-next-key", "--history", bare]);
  assert.equal(twice.code, 1);
  assert.equal(twice.value.error.code, "TRANSITION_REJECTED");
  // A leftover next-key file is not adopted by init.
  const planted = join(dir, "planted.jsonl");
  copyFileSync(`${bare}.owner-next-key.json`, `${planted}.owner-next-key.json`);
  const exists = json(["init", "--history", planted]);
  assert.equal(exists.value.error.code, "KEY_EXISTS");
  assert.match(exists.value.error.message, /--reuse-existing-key/);
  // Legacy histories have no owner keys.
  const legacy = await olderHistory(join(dir, "legacy.jsonl"), LEGACY);
  assert.equal(existsSync(`${legacy}.owner-next-key.json`), false);
  assert.equal(json(["owner", "commit-next-key", "--history", legacy]).value.error.code, "FORMAT_READ_ONLY");
  assert.match(run(["owner", "status", "--history", legacy]).stdout, /legacy .* has no owner keys/);
});

test("owner rotate-key: records the rotation, swaps the key file, later writes and pins use the new key; refusals", async (t) => {
  const dir = tempDir(t), history = join(dir, "history.jsonl");
  ok(run(["init", "--history", history]));
  ok(run(["agent", "create", "bea", "--history", history]));
  const before = readFileSync(`${history}.owner-key.json`, "utf8");
  const rotated = json(["owner", "rotate-key", "--reason", "scheduled rotation", "--history", history]);
  ok(rotated);
  assert.equal(rotated.value.rotated, true);
  assert.equal(rotated.value.keyId, "owner:2");
  assert.equal(rotated.value.signedBy, "owner:1");
  assert.deepEqual(rotated.value.retired, ["owner:1"]);
  assert.deepEqual(rotated.value.ownerKeys, ["owner:2"]);
  assert.equal(rotated.value.fromPosition, rotated.value.head.position + 1);
  assert.equal(rotated.value.reason, "scheduled rotation");
  assert.equal(rotated.value.keyFile, `${realpathSync(history)}.owner-key.json`);
  assert.equal(readFileSync(rotated.value.retiredKeyFile, "utf8"), before);
  ok(run(["agent", "create", "alex", "--history", history]));
  const status = json(["status", "--history", history]);
  assert.deepEqual(status.value.ownerKeys, ["owner:2"]);
  assert.equal(status.value.pinnedHead.attestation.keyId, "owner:2");
  ok(run(["verify", "--history", history]));
  const human = run(["owner", "rotate-key", "--key-id", "owner:ops", "--history", history]);
  ok(human);
  assert.match(human.stdout, /ROTATED {2}owner key owner:2 → owner:ops/);
  assert.match(human.stdout, /key file .*owner-key\.json \(mode 0600/);
  const reused = json(["owner", "rotate-key", "--key-id", "owner:1", "--history", history]);
  assert.equal(reused.code, 1);
  assert.equal(reused.value.error.code, "INVALID_INPUT");
  const legacy = await olderHistory(join(dir, "legacy.jsonl"), LEGACY);
  const refused = json(["owner", "rotate-key", "--history", legacy]);
  assert.equal(refused.code, 1);
  assert.equal(refused.value.error.code, "FORMAT_READ_ONLY");
  // init has no option that writes an older format (A-9).
  assert.equal(json(["init", "--legacy", "--history", join(dir, "never.jsonl")]).value.error.code, "USAGE");
});

test("unappoint says at once that a running session keeps its permissions, and the printed commands stop it and appoint the agent again", (t) => {
  const history = join(tempDir(t), "history.jsonl"), at = (...args) => json([...args, "--history", history]);
  for (const args of [["init"], ["agent", "create", "alex"], ["role", "create", "reviewer"], ["appoint", "alex", "--role", "reviewer", "--tenure", "shift:1", "--number", "1"]]) ok(at(...args));
  for (const [id, epoch] of [["s:1", "1"], ["s:2", "2"]]) {
    if (epoch === "2") ok(at("epoch", "advance", "alex", "--from", "1", "--to", "2"));
    ok(at("session", "admit", id, "--agent", "alex", "--epoch", epoch, "--key", `key:${epoch}`, "--expires", "+1d", "--new-key", `${history}.key-${epoch}`));
  }
  const ended = at("unappoint", "alex", "--role", "reviewer", "--tenure", "shift:1");
  ok(ended);
  assert.match(ended.stderr, /NOTICE: this ends the role, not the agent's permissions\. A session that is already running can still make the calls its grants allow.*To stop it now: irontrellis epoch advance alex --from <n> --to <n\+1>/);
  // The report that the notice names shows <n>: the epoch of the session that is still current.
  const sessions = () => run(["handover", "alex", "--history", history]).stdout.split("\n").filter((line) => /^ {2}s:\d /.test(line));
  assert.deepEqual(sessions().map((line) => [/· epoch (\d+) ·/.exec(line)?.[1], !line.includes("not current")]), [["1", false], ["2", true]]);
  ok(at("epoch", "advance", "alex", "--from", "2", "--to", "3"));
  assert.ok(sessions().every((line) => line.includes("not current")), "no session is left");
  const again = /until you appoint it again: irontrellis appoint (\S+) --role (\S+) --tenure <new id> --number (\d+)$/m.exec(ended.stderr);
  assert.notEqual(again, null, ended.stderr);
  const refused = at("unappoint", "alex", "--role", "reviewer", "--tenure", "shift:1");
  assert.equal(refused.code, 1);
  assert.doesNotMatch(refused.stderr, /this ends the role/, "nothing was ended: nothing is said");
  ok(at("appoint", again[1], "--role", again[2], "--tenure", "shift:2", "--number", again[3]));
});
