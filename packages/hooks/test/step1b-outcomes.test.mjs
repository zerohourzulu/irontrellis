import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { checkV2Request } from "./support/step1b-observations.mjs";
import { checkDenial, checkHandBack, guardRequest, policyPrecedence } from "./support/step1b-outcomes.mjs";
import { replyBytesSha256, verdictSha256 } from "./support/step1b-reply.mjs";

const event = { cwd: "/example", env: { HOME: "/example" }, stdin: { example: true } };
const next = () => guardRequest("fixture", event);
test("H7: each direct guard call carries a named build, its own id and a client start", () => {
  const before = Date.now(), a = next(), b = next(), after = Date.now();
  for (const m of [a, b]) {
    checkV2Request(m, "fixture", before, after, "direct");
    assert.deepEqual(JSON.parse(m.stdin), event.stdin);
    assert.deepEqual(m.env, event.env);
    assert.equal(m.cwd, event.cwd);
  }
  assert.notEqual(a.id, b.id);
  assert.equal(guardRequest("fixture", { ...event, stdin: "not json" }).stdin, "not json");
});
test("H1/H9: a cold decline must match the exchange and the actual branch", () => {
  const m = next(), reply = { v: 2, kind: "decline", id: m.id, reason: "NO_VERIFIED_HANDLE" };
  const check = (r) => checkHandBack(m, r, "decline", reply.reason, "cold");
  check(reply);
  for (const r of [{ fallback: reply.reason }, { ...reply, kind: "withdraw" }, { ...reply, id: next().id },
    { ...reply, reason: "CLIENT_VERSION" }, { ...reply, reason: "" }, { ...reply, v: 1 }, { ...reply, writes: true },
    { stdout: "", stderr: "", exitCode: 0 }]) assert.throws(() => check(r), assert.AssertionError);
  assert.throws(() => checkHandBack({ ...m, v: 1 }, reply, "decline", reply.reason, "old wire"), assert.AssertionError);
});
test("H1: a changed uncommitted allow gets a withdrawal, distinct from a cold decline", () => {
  const m = next(), reply = { v: 2, kind: "withdraw", id: m.id, reason: "CHANGED_DURING_DECISION" };
  checkHandBack(m, reply, "withdraw", reply.reason, "allow");
  assert.throws(() => checkHandBack(m, { ...reply, kind: "decline" }, "withdraw", reply.reason, "allow"), assert.AssertionError);
});
test("S14 observation: only a complete denial gives the expected acknowledgement fields", () => {
  const m = next(), reply = { stdout: "", stderr: "Denied.\n", exitCode: 2 }, sha256 = verdictSha256("replyTool", reply);
  assert.equal(sha256, "255a75fb09d531baeac33f1695a56407b510cab21ff3f5deaa074172c8701c19", "the digest bound to replyTool, computed independently");
  const d = { v: 2, kind: "verdict", id: m.id, verdictKind: "replyTool", writes: true, reply, sha256 };
  assert.deepEqual(checkDenial(m, d, "deny", "Denied.\n"), { v: 2, kind: "written", id: m.id, sha256 });
  for (const invalid of [{ ...reply, stdout: "defer" }, { ...reply, stderr: "" }]) {
    assert.throws(() => checkDenial(m, { ...d, reply: invalid, sha256: verdictSha256("replyTool", invalid) }, "deny", "Denied.\n"), assert.AssertionError);
  }
  // The kind rows. Each differs from the accepted denial in the kind alone, with the digest its own kind requires,
  // so the failure can only be the kind (the digest and the envelope would otherwise pass).
  const kindReason = { name: "AssertionError", message: /only a tool decision \(verdictKind replyTool\) is a denial that stands/ };
  assert.throws(() => checkDenial(m, { ...d, verdictKind: "replyError", sha256: verdictSha256("replyError", reply) }, "deny", "Denied.\n"), kindReason);
  const { verdictKind: _absent, ...oldWire } = d;
  assert.throws(() => checkDenial(m, { ...oldWire, sha256: replyBytesSha256(reply) }, "deny", "Denied.\n"), kindReason);
  assert.throws(() => checkDenial(m, { ...d, verdictKind: "replyOther" }, "deny", "Denied.\n"), kindReason);
  // The right kind with a digest that is not bound to it: the envelope, not the kind, refuses.
  const envelope = { name: "AssertionError", message: /deny: denial envelope/ };
  for (const other of [verdictSha256("replyError", reply), replyBytesSha256(reply)])
    assert.throws(() => checkDenial(m, { ...d, sha256: other }, "deny", "Denied.\n"), envelope);
  for (const change of [{ kind: "decline" }, { kind: "withdraw" }, { v: 1 }, { id: next().id }, { writes: false },
    { reply: { ...reply, exitCode: 0 } }, { reply: { ...reply, stderr: "Other.\n" } }, { sha256: "0".repeat(64) }]) {
    assert.throws(() => checkDenial(m, { ...d, ...change }, "deny", "Denied.\n"), assert.AssertionError);
  }
});

test("H9 fixture: competing reasons keep distinct exchanges and require the first applicable reason", () => {
  const make = stdin => guardRequest("fixture", { ...event, stdin });
  const protectedEvent = { example: "protected" };
  const encoded = JSON.stringify(protectedEvent);
  const rows = policyPrecedence(make, protectedEvent);
  assert.deepEqual(rows.map(([req, reason]) => [req.clientVersion, req.stdin, reason]), [
    ["0.0.0-other", encoded, "CLIENT_VERSION"],
    [undefined, encoded, "CLIENT_VERSION"],
    ["0.0.0-other", "not json", "CLIENT_VERSION"],
    ["fixture", "not json", "MALFORMED_INPUT"],
    ["fixture", encoded, "PROTECTIVE"],
  ]);
  assert.equal(Object.hasOwn(rows[1][0], "clientVersion"), false);
  assert.equal(new Set(rows.map(([req]) => req.id)).size, rows.length);
  const reasons = ["CLIENT_VERSION", "MALFORMED_INPUT", "PROTECTIVE", "WITNESS_POLICY", "NO_VERIFIED_HANDLE"];
  for (const [req, expected, label] of rows) {
    for (const reason of reasons) {
      const result = { v: 2, id: req.id, kind: "decline", reason };
      const check = () => checkHandBack(req, result, "decline", expected, label);
      if (reason === expected) check();
      else assert.throws(check, /wrong exchange, outcome or reason/);
    }
  }
});
