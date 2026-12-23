// Test-side v2 exchange checks. No socket, daemon, history, signer or production imports.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { verdictSha256 } from "./step1b-reply.mjs";

export function guardRequest(clientVersion, { cwd, env, stdin }) {
  return { v: 2, kind: "request", id: randomBytes(16).toString("hex"), clientVersion, startedAt: Date.now(),
    protocol: "claude-code", event: "PreToolUse", stdin: typeof stdin === "string" ? stdin : JSON.stringify(stdin), env, cwd };
}

// MR-539 addendum 01. Use only after the fixture establishes a visible witness policy.
// No decoded tool is assumed for malformed stdin. Each row gets a fresh exchange.
export function policyPrecedence(make, protective) {
  const different = (payload) => ({ ...make(payload), clientVersion: "0.0.0-other" });
  const missing = make(protective);
  delete missing.clientVersion;
  return [
    [different(protective), "CLIENT_VERSION", "other build before protection"],
    [missing, "CLIENT_VERSION", "missing build before protection"],
    [different("not json"), "CLIENT_VERSION", "other build before malformed input"],
    [make("not json"), "MALFORMED_INPUT", "malformed input before policy"],
    [make(protective), "PROTECTIVE", "protection before policy"],
  ];
}

// H9 checks the expected branch, not merely any hand-back.
// A v1 fallback, a withdrawal after a decision, and a defer with empty output are all different outcomes.
export function checkHandBack(req, result, kind, reason, label) {
  assert.ok(req.v === 2 && req.kind === "request" && typeof req.id === "string" && /^[0-9a-f]{32}$/.test(req.id), label + ": request");
  assert.ok(kind === "decline" || kind === "withdraw", label + ": hand-back kind");
  assert.ok(typeof reason === "string" && reason.trim().length > 0, label + ": named reason");
  assert.deepEqual(result, { v: 2, id: req.id, kind, reason }, label + ": wrong exchange, outcome or reason");
}

// This checks only a completed denial at the handoff boundary. Effects and client delivery are separate observations.
// MR-582: the caller passes the exact stderr bytes of its own fixture; any other reason fails.
// MR-539 addendum 17: only a tool decision (verdictKind replyTool) earns a written receipt (src/guard-client.ts refuses
// replyError as NOT_A_DENIAL even with identical bytes), and written carries the digest bound to that kind.
export function checkDenial(req, result, label, expectedStderr) {
  assert.equal(req.v, 2, label);
  assert.equal(req.kind, "request", label);
  assert.match(req.id, /^[0-9a-f]{32}$/, label);
  assert.equal(result?.kind, "verdict", label + ": a denial must stand");
  assert.equal(result.reply?.exitCode, 2, label + ": expected the Claude Code blocking form");
  assert.equal(result.reply.stdout, "", label + ": denial must have no stdout");
  assert.equal(typeof expectedStderr, "string", label + ": the caller names the exact denial reason");
  assert.equal(result.reply.stderr, expectedStderr, label + ": denial reason");
  assert.equal(result.verdictKind, "replyTool", label + ": only a tool decision (verdictKind replyTool) is a denial that stands");
  const sha256 = verdictSha256("replyTool", result.reply);
  assert.deepEqual(result, { v: 2, kind: "verdict", id: req.id, verdictKind: "replyTool", reply: result.reply, writes: true, sha256 }, label + ": denial envelope");
  return { v: 2, kind: "written", id: req.id, sha256 };
}
