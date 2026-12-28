// Which of a witness's error codes end an owner key rotation (docs/reference/witness-operations.md §7.1): only those it gives as its
// final decision about a key event, under its own write lock. Every code of this witness is classed here, so a new one has to be too;
// one that nobody classed counts as "no decision" at the owner, and the rotation is kept.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { cliFor, core, diskHead, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";
import { witnessLib } from "./helpers.mjs";

const DECISIONS = ["INVALID_STATEMENT", "SIGNATURE_INVALID", "KEY_EVENT_INVALID", "WITNESS_SIGNER_UNQUALIFIED"];
const NO_DECISION = {
  "not now: the witness lacks something that it can still get, and could then record an earlier delivery": ["KEY_EVENT_HEAD_UNKNOWN", "WITNESS_POLICY_UNKNOWN"],
  "given before the write lock, or by a server in front": ["NOT_FOUND", "UNAUTHORIZED", "INVALID_REQUEST", "RATE_LIMITED", "PAYLOAD_TOO_LARGE", "INTERNAL"],
  "about another request than a key event, or about a supersede": ["INVALID_GENESIS", "UNSUPPORTED_FORMAT", "EQUIVOCATION", "HISTORY_LIMIT_REACHED", "SUPERSEDED", "SUPERSEDE_REFUSED", "RECOVERY_SIGNER_FORMAT", "RECOVERY_SUPERSEDE_GAP", "SUPERSEDE_PENDING", "SUPERSEDE_SIGNER_CHANGED"],
  "the history is not there: no decision about this rotation": ["NOT_REGISTERED"],
  "counts only with a signed latest note from past the old head, which this bare answer lacks": ["STALE_PREVIOUS"],
};

test("every error code of the witness is classed, and rotate-key goes by it: a decision ends the key change, any other code leaves it unknown and kept", { timeout: 600_000 }, async (t) => {
  assert.deepEqual([...DECISIONS, ...Object.values(NO_DECISION).flat()].sort(), [...witnessLib.ERROR_CODES].sort());
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "codes.witness" }), proxy = await startProxy(space, server), history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token]);
  const record = `${history}.rotation.pending.json`;
  for (const code of witnessLib.ERROR_CODES) {
    const before = diskHead(history), status = { NOT_REGISTERED: 404, NOT_FOUND: 404, UNAUTHORIZED: 401, RATE_LIMITED: 429, PAYLOAD_TOO_LARGE: 413, STALE_PREVIOUS: 409, KEY_EVENT_HEAD_UNKNOWN: 409, INTERNAL: 500 }[code] ?? 400;
    proxy.before = (request) => request.method === "POST" && request.path.endsWith("/key-events") ? { status, body: { error: { code, message: "refused (test)" } } } : undefined;
    const rotated = await cli(["owner", "rotate-key"], { json: true });
    proxy.before = undefined;
    assert.deepEqual([rotated.json.error?.context?.reason, existsSync(record), diskHead(history)], DECISIONS.includes(code) ? ["ROTATION_ABORTED", false, before] : ["ROTATION_OUTCOME_UNKNOWN", true, before], `${code}\n${rotated.stdout}`);
    if (!DECISIONS.includes(code)) { await cli.ok(["witness", "sync"]); assert.equal(diskHead(history).position, before.position + 1, code); }
  }
  assert.equal((await cli(["verify"], { json: true })).code, 0);
  assert.ok(core.loadOwnerKeyFile(core.ownerKeyPathFor(history)).keyId.length > 0);
});

test("the terminal says that the witness refused the key change, with its address and code and none of its text; the history, its key files and every other file but the witness state are byte for byte as before", { timeout: 300_000 }, async (t) => {
  const space = scratch();
  t.after(() => space.cleanup());
  const server = await startWitnessServer(space, { name: "refuses.witness" }), proxy = await startProxy(space, server), history = space.path("history.jsonl"), cli = cliFor(history);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token]);
  await cli.ok(["agent", "create", "agent:1"]);
  const files = () => Object.fromEntries(readdirSync(dirname(history)).filter((name) => name.startsWith(basename(history)) && !name.startsWith(basename(history) + ".witness.json")).sort().map((name) => [name, readFileSync(join(dirname(history), name), "utf8")]));
  const before = files(), escape = String.fromCharCode(27);
  assert.ok([".owner-key.json", ".owner-next-key.json"].every((end) => basename(history) + end in before), Object.keys(before).join(" "));
  for (const message of [escape + "[2Jforged" + String.fromCharCode(7) + "\nerror: forged line", "long ".repeat(20_000)]) {
    proxy.before = (request) => request.method === "POST" && request.path.endsWith("/key-events") ? { status: 400, body: { error: { code: "KEY_EVENT_INVALID", message } } } : undefined;
    const { code, stdout, stderr } = await cli(["owner", "rotate-key"]);
    assert.deepEqual([code, stdout, stderr], [1, "", `error: WITNESS_UNAVAILABLE [ROTATION_ABORTED] — Every bound witness address returned a refusal (${proxy.url}: KEY_EVENT_INVALID). The owner key change was dropped: the history and the owner key are as they were. Some files may have been written; check irontrellis owner status.
  Next: Check the reason with each operator, including any proxy or sign-in gate. If the history is locked, follow known issue 171. Otherwise resolve the cause before retrying.
`]);
    assert.deepEqual(files(), before);
  }
  const json = await cli(["owner", "rotate-key"], { json: true });
  assert.deepEqual([json.code, json.json.error.context.reason, json.json.error.context.refused.map((r) => [r.url, r.code])], [1, "ROTATION_ABORTED", [[proxy.url, "KEY_EVENT_INVALID"]]]);
  assert.deepEqual(files(), before);
  proxy.before = undefined;
  await cli.ok(["owner", "rotate-key"]);
});
