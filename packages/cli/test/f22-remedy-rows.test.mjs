// MR-190 item 1 (the Coordinator's ruling 2026-11-29T18:20:32Z): every remedy Core's own message carried comes back as the
// command's per-reason row, built from the error's closed detail only. Each case gives the error a canary message that must
// not leave, and asserts the remedy text the operator reads (text mode and --json).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { EngineError, IronTrellisError } from "@ramex-labs/irontrellis";

const { writeCliError } = await import("../dist/error-output.js");
const { style } = await import("../dist/output.js");
const { CLI_MESSAGES, CLI_MESSAGE_ROWS, CORE_MESSAGES, CORE_MESSAGE_ROWS } = await import("../dist/messages.js");
const CANARY = "core-message-canary";
const render = (error, argv, json = false) => {
  let stdout = "", stderr = "";
  writeCliError(error, { argv, style: style({ isTTY: false, env: {} }, false), json, io: { stdout: (t) => { stdout += t; }, stderr: (t) => { stderr += t; } },
    commandName: (a) => (a[0] === "owner" || a[0] === "witness" || a[0] === "anchor" ? a[0] + " " + a[1] : a[0]) });
  return json ? JSON.parse(stdout).error : stderr;
};
const core = (code, detail) => new IronTrellisError(code, false, CANARY, detail);
const engine = (code, detail) => new EngineError(code, CANARY, detail);
const CASES = [
  ["enough signatures, none of a person", core("CONTROL_AUTHORIZATION_INVALID", { required: 1, present: 1 }), ["grant"], /has 1 of 1 owner signature\(s\), but they do not authorize it\. A key of class AGENT never authorizes alone: an owner key of class HUMAN must sign too/],
  ["--cosign-dir (rotation)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "ROTATION_COSIGNERS_REQUIRED" }), ["owner", "rotate-key"], /requires co-signers\. Supply --cosign-dir <private-directory>/],
  ["--cosign-dir (commitment)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "COMMITMENT_COSIGNERS_REQUIRED" }), ["owner", "commit-next-key"], /next-key commitment needs another owner signature\. Pass --cosign-dir <private-directory>/],
  ["--cosign-dir (rebind)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "REBIND_COSIGNERS_REQUIRED" }), ["counterparty", "rotate"], /rebind requires another owner signature\. Pass --cosign-dir/],
  ["--cosign-dir (witness)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "WITNESS_COSIGNERS_REQUIRED" }), ["witness", "add"], /additional owner signatures\. Supply --cosign-dir/],
  ["--cosign-dir (disclosure)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "WITNESS_DISCLOSURE_APPROVAL_REQUIRED" }), ["witness", "add"], /Add --cosign-dir <private-directory> to the original irontrellis witness add command/],
  ["--cosign-dir (recovery count)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "NEEDS_COSIGNERS", required: 2, present: 1 }), ["owner", "recover"], /needs 2 counting signatures \(1 made here\): pass --cosign-dir/],
  ["--cosign-dir (recovered policy)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "DISPOSITION_SIGNATURE_REQUIRED", required: 2, scope: "recovery" }), ["owner", "recover"], /recovered owner policy needs 2 signatures for the disposition\. Add --cosign-dir/],
  ["--cosign-dir (no recovered key here)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "DISPOSITION_SIGNATURE_REQUIRED", scope: "recovery", condition: "NO_RECOVERED_KEY_HERE" }), ["owner", "recover"], /No recovered owner key is available here to sign the disposition\. Add --cosign-dir/],
  ["--cosign-dir (override)", core("CONTROL_AUTHORIZATION_INVALID", { reason: "DISPOSITION_SIGNATURE_REQUIRED", required: 2, scope: "override", command: "irontrellis witness remove <url> --accept-loss --reason <text>" }), ["witness", "remove"], /owner policy needs 2 signatures for the disposition\. Nothing was changed in the history\. Run irontrellis witness remove <url> --accept-loss --reason <text> --cosign-dir/],
  ["--emergency", core("WITNESS_UNAVAILABLE", { reason: "ROTATION_NEEDS_WITNESSES", witnesses: ["https://w.example"] }), ["owner", "rotate-key"], /rotation needs every bound witness; retry, or rotate with --emergency \(not confirmed at the current head: https:\/\/w\.example\)/],
  ["--reuse-existing-key", core("KEY_EXISTS", { keyPath: "/k/h.jsonl.owner-next-key.json" }), ["init"], /pass --reuse-existing-key to commit the new history to it/],
  ["key file in the way", core("KEY_EXISTS", { keyPath: "/k/h.jsonl.owner-key.json", reason: "REUSE_MISMATCH", existing: "KEY_FILE" }), ["migrate"], /is a key file \(not a reference\), not a reference to the key --owner-key-ref names in the same signer\. Leave it in place and check which key it is and who holds it before anything is changed; for the new reference, use a fresh private directory/],
  ["heap: Rekor v1", engine("ANCHOR_LOG_REJECTED", { reason: "REKOR_V1_API", host: "rekor.sigstore.dev" }), ["anchor"], /rekor\.sigstore\.dev serves the Rekor v1 API.*pass the URL of a Rekor v2 \(rekor-tiles\) log/],
  ["Rekor public log", engine("ANCHOR_LOG_REJECTED", { reason: "PUBLIC_LOG", host: "log2025-1.rekor.sigstore.dev" }), ["anchor"], /log2025-1\.rekor\.sigstore\.dev is a public Sigstore log.*pass --allow-public-log/],
  ["Rekor remote", engine("ANCHOR_LOG_REJECTED", { reason: "REMOTE_NOT_ALLOWED", host: "rekor.example.org" }), ["anchor"], /pass --allow-remote/],
  ["Rekor not v2", engine("ANCHOR_LOG_REJECTED", { reason: "NOT_REKOR_V2", status: 404 }), ["anchor"], /does not serve the Rekor v2 write API \(POST \/api\/v2\/log\/entries answered 404\)/],
  ["Rekor receipt attempt", engine("ANCHOR_RECEIPT_INVALID", { reason: "OTHER_ATTEMPT" }), ["anchor"], /belongs to another attempt, history file or disposition journal/],
  ["Rekor receipt submission", engine("ANCHOR_RECEIPT_INVALID", { reason: "SUBMISSION_MISMATCH" }), ["anchor"], /differs from the exact signed submission/],
  ["Rekor lost journal", engine("ANCHOR_JOURNAL_MISSING", { reason: "JOURNAL_MISSING", attempt: "a".repeat(32), journal: "/j/dispatch" }), ["anchor"], /use anchor --abandon a{32} --lost-journal --reason '<why>'.*The entry may already be public/],
  ["rejected position", core("TRANSITION_REJECTED", { position: 9, code: "TRANSITION_INVALID" }), ["grant"], /event at position 9 rejected: TRANSITION_INVALID\); nothing was written/],
  ["store: incomplete record", engine("INVALID_HISTORY", { reason: "INCOMPLETE_RECORD" }), ["status"], /the history file has an incomplete record \(its last line is cut off\)/],
  ["store: record integrity", engine("INVALID_HISTORY", { position: 3, reason: "RECORD_INTEGRITY" }), ["verify"], /record 3: record integrity check failed/],
  ["store: duplicate key", engine("INVALID_HISTORY", { position: 1, reason: "DUPLICATE_KEY" }), ["verify"], /record 1: duplicate key\. A field appears twice in this line[\s\S]*Run `irontrellis verify --report-lines`/],
  ["store: not regular", engine("READ_UNAVAILABLE", { cause: "ENOTREGULAR" }), ["status"], /is not a regular file \(a FIFO, a device or a directory\)/],
  ["full disk", core("READ_UNAVAILABLE", { cause: "ENOSPC" }), ["grant"], /The disk that holds the history is full \(ENOSPC\)\.[\s\S]*Make room on that disk, but remove nothing from the history's folder\. Then run irontrellis verify\./],
  ["no share of the disk left", core("READ_UNAVAILABLE", { cause: "EDQUOT" }), ["grant"], /has used up its share of the disk that holds the history \(EDQUOT\)\.[\s\S]*Make room on that disk/],
  ["unreadable, not full", core("READ_UNAVAILABLE", { cause: "EACCES" }), ["grant"], /cannot be read[\s\S]*present and readable by this user/],
  ["partial rotation", engine("READ_UNAVAILABLE", { reason: "ROTATION_PRIOR_USE_UNKNOWN" }), ["status"], /partial rotation may already have been used.*Restore a known-good complete backup/],
  ["quarantined or unfinished batch: no witness sync", engine("READ_UNAVAILABLE", { reason: "ROTATION_BATCH_INCOMPLETE" }), ["agent", "create"], /^(?![\s\S]*witness sync)[\s\S]*This history cannot be used for writes\.[\s\S]*Keep the history and side files\. Inspect with irontrellis inspect rotation-batch --history <file>\./],
  // MR-493 (batch 13): the core error carries no key id or ssh form (reason KEY_NOT_IN_AGENT), and the sentence names neither.
  ["ssh-agent", core("KEY_UNAVAILABLE", { signer: "ssh-agent", reason: "KEY_NOT_IN_AGENT", agentKeys: 1 }), ["grant"], /The ssh-agent does not hold the key the key reference names; add it \(ssh-add <private key file>/],
  ["policy threshold", core("INVALID_INPUT", { code: "EVENT_DATA_INVALID", reason: "POLICY_EXCEEDS_CREDENTIALS", field: "threshold", value: 2, credentials: 1 }), ["owner", "recover"], /threshold is 2, which exceeds the 1 distinct owner credential\(s\)/],
  ["policy names a key that is no owner key", core("INVALID_INPUT", { code: "EVENT_DATA_INVALID", reason: "POLICY_NAMES_NO_OWNER_KEY", field: "labels", keyId: "owner:9" }), ["owner", "recover"], /owner policy's labels names owner:9, which will not be an owner key after this change\. Pass an --owner-policy <file> without it/],
  ["plain http", core("INVALID_INPUT", { reason: "INSECURE_HTTP", url: "http://w.example:8411" }), ["witness", "add"], /Plain http is refused.*Use https, or pass --allow-insecure-http/],
  ["migration plan", core("MIGRATION_UNSUPPORTED", { reason: "PLAN_MISMATCH", plan: "/p/plan.json", planOverrides: ["migrate --a"], overrides: ["migrate --a", "migrate --b"] }), ["migrate"], /was made with migrate --a; this run uses migrate --a, migrate --b\. Re-run with exactly the plan's override options/],
  ["verifier key", core("WITNESS_REJECTED", { reason: "VERIFIER_KEY_MISMATCH", served: "second+1+K", configured: "first+2+L", cause: "WITNESS_INVALID_RESPONSE" }), ["witness", "add"], /serves verifier key second\+1\+K, not the configured first\+2\+L/],
  ["override cause", core("DISPOSITION_NOT_RECORDED", { eventIds: ["e:1"], partial: true, causeCode: "INVALID_INPUT", causeReason: "ALREADY_IN_FORCE" }), ["owner", "recover"], /the override then failed \(INVALID_INPUT ALREADY_IN_FORCE\)\. The event stays recorded; record the disposition/],
  ["commitment exists", core("TRANSITION_REJECTED", { reason: "COMMITMENT_EXISTS", nextKeyDigests: [] }), ["owner", "commit-next-key"], /already have a next-key commitment; it cannot be replaced/],
];

for (const [label, error, argv, remedy] of CASES) {
  test("remedy row: " + label, () => {
    const text = render(error, argv);
    assert.match(text, remedy, text);
    assert.ok(!text.includes(CANARY), "Core's message does not leave: " + text);
    const json = render(error, argv, true);
    assert.match(json.message + " " + json.nextStep, remedy);
    assert.ok(!JSON.stringify(json).includes(CANARY));
  });
}

test("a path a refusal names is a named field: text on its own quoted line, --json under error.fields, never in the sentence", () => {
  const error = core("ROLLBACK_DETECTED", { reason: "PIN_MALFORMED", pinPath: "/cases/h.jsonl.head" });
  const text = render(error, ["status"]);
  assert.match(text, /^  pinPath: "\/cases\/h\.jsonl\.head"$/m);
  assert.ok(!text.split("\n")[0].includes("/cases/"), text);
  assert.equal(render(error, ["status"], true).fields.pinPath, "/cases/h.jsonl.head");
});

test("every irontrellis command a message row names exists", async () => {
  const { COMMANDS, demo } = await import("../dist/cli.js");
  const names = new Set([...COMMANDS, demo].map((c) => c.name));
  const texts = [...Object.values(CORE_MESSAGES), ...Object.values(CLI_MESSAGES), ...Object.values(CORE_MESSAGE_ROWS).map((r) => r.nextStep), ...Object.values(CLI_MESSAGE_ROWS).flatMap((r) => [r.sentence, r.nextStep])];
  let seen = 0;
  for (const text of texts) for (const [, first, second] of text.matchAll(/(?<!\bof )\birontrellis ([a-z][a-z-]*)(?: ([a-z][a-z-]*))?/g)) {
    seen += 1;
    assert.ok(names.has(first) || names.has(`${first} ${second}`), `no command "${first} ${second ?? ""}": ${text}`);
  }
  assert.ok(seen > 20, "the rows name commands");
});

test("a full history's rows never advise migrate (it refuses a format-2 source): they say to start a new history", async () => {
  const { REFUSAL_ROWS_BY_SURFACE } = await import("../../core/dist/refusal-rows-data.js");
  // The MCP client's own rows send the agent to the operator; every other surface speaks to the operator.
  const surfaces = Object.entries(REFUSAL_ROWS_BY_SURFACE).flatMap(([surface, rows]) => (surface === "mcp-client" ? [] : [rows]));
  for (const code of ["CAPACITY_EXCEEDED", "CAPACITY_RESERVED", "HISTORY_FILE_LIMIT"]) {
    const rows = [CORE_MESSAGE_ROWS[code].nextStep, ...surfaces.flatMap((s) => (s[code] === undefined ? [] : [s[code].next]))];
    assert.ok(rows.length > 1, code);
    for (const next of rows) assert.match(next, /[Ss]tart a new history/, code);
    for (const text of [CORE_MESSAGES[code], ...rows]) assert.doesNotMatch(text, /migrate/i, code);
  }
});

test("a full history's rows and the doctor's advice say what must be carried over, prohibitions before access, and where it is described", async () => {
  const { REFUSAL_ROWS_BY_SURFACE } = await import("../../core/dist/refusal-rows-data.js");
  const { sizeFindings } = await import("../dist/doctor.js");
  const surfaces = Object.entries(REFUSAL_ROWS_BY_SURFACE).flatMap(([surface, rows]) => (surface === "mcp-client" ? [] : [rows]));
  const texts = ["CAPACITY_EXCEEDED", "CAPACITY_RESERVED", "HISTORY_FILE_LIMIT"].flatMap((code) => [CORE_MESSAGE_ROWS[code].nextStep, ...surfaces.flatMap((s) => (s[code] === undefined ? [] : [s[code].next]))]);
  const advice = sizeFindings(2 ** 40, 1, "irontrellis-history/2");
  assert.equal(advice[0].code, "HISTORY_NEAR_FILE_LIMIT");
  // In this order: a permission before the prohibition under it, and access last. A limit left out lets a refused call through.
  const order = /stop every gateway, hook and agent.*compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act/i;
  for (const text of [...texts, JSON.stringify(advice[0])]) { assert.match(text, order); assert.match(text, /"Moving to a new history" in docs\/reference\/operator-monitoring-incidents\.md|docs\/OPERATOR\.md §5/); }
});
