// MR-539 addendum 08. One corpus for the two offline clients. Expectations
// are declared here, independently of the clients and their host parsers.
// MR-539 addendum 17 (src/guard-client.ts, docs/reference/hooks-resident-guard.md): only a verdict that names the tool
// formatter (verdictKind replyTool) can be delivered. The blocking form of a completed denial is sent as replyError
// (src/guard-delivery.ts) and is refused as NOT_A_DENIAL, even with bytes identical to a tool denial.
// Every row names its kind. Each row that expects a host-form refusal uses replyTool, so the kind cannot be its cause.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { verdictLine, verdictSha256, replyBytes, replyBytesSha256 } from "./step1b-reply.mjs";

export const id = "0123456789abcdef".repeat(2);
const json = name => JSON.parse(readFileSync(new URL("./step1b-" + name + "-vectors.json", import.meta.url), "utf8"));
const event = host => host === "cursor" ? "preToolUse" : "PreToolUse";
const response = (stdout, stderr = "", exitCode = 0) => ({ stdout, stderr, exitCode });
const code = (reason, decision = "deny") => JSON.stringify({ hookSpecificOutput: {
  hookEventName: "PreToolUse", permissionDecision: decision, permissionDecisionReason: reason,
} }) + "\n";
const cursor = (message, agent = message) => JSON.stringify({
  permission: "deny", user_message: message, agent_message: agent,
}) + "\n";
const rows = [];
// verdictKind is the kind the line carries (undefined for a line that carries none or an unknown one).
// state is the client's answer to the last received bytes. near, where present, is the same line without its one defect.
function add(name, host, verdictKind, line, outcome, reply, tool = event(host), end = 1999.5, state = "ready", near) {
  rows.push({ name, host, tool, verdictKind, line, outcome, reply, end, state, near });
}
// A tool decision in the host's emitted tool form: delivered with recording intent, MISSING_INTENT without it.
// The third row is the kind contrast: the same bytes and intent with replyError and its own valid digest.
function accepted(name, host, reply, tool) {
  add(name, host, "replyTool", verdictLine(id, "replyTool", reply, true), "deliver-denial", reply, tool);
  add(name + " without recording", host, "replyTool", verdictLine(id, "replyTool", reply, false), "MISSING_INTENT", undefined, tool);
  add(name + " as replyError", host, "replyError", verdictLine(id, "replyError", reply, true), "NOT_A_DENIAL", undefined, tool);
}
// A tool decision (replyTool) whose bytes are not the host's emitted tool denial: refused for its form.
function refused(name, host, reply) {
  for (const writes of [true, false])
    add(name + " writes=" + writes, host, "replyTool", verdictLine(id, "replyTool", reply, writes), "NOT_A_DENIAL");
}
// The blocking form, sent as the product sends it (replyError): never a denial to deliver, with or without intent.
function diagnostic(name, host, reply, tool) {
  for (const writes of [true, false])
    add(name + " writes=" + writes, host, "replyError", verdictLine(id, "replyError", reply, writes), "NOT_A_DENIAL", undefined, tool);
}

for (const { label, agent, form, verdictKind, reply, sha256 } of json("compact")) {
  if (verdictKind !== { tool: "replyTool", blocking: "replyError" }[form] || verdictSha256(verdictKind, reply) !== sha256) throw new Error(label);
  if (form === "tool") accepted(label, agent, reply);
  else diagnostic(label, agent, reply);
}
const s43 = json("reply").find(r => r.label === "s43-deny").reply;
accepted("S43", "claude-code", s43);
for (const host of ["claude-code", "codex", "cursor"]) {
  refused(host + " ambiguous diagnostic", host, response("", "IronTrellis: diagnostic\n"));
  refused(host + " empty", host, response(""));
  refused(host + " informational", host, response("", "deny", 1));
  refused(host + " blank blocking", host, response("", "\t \u00a0\ufeff\u2028\u3000\n", 2));
}
const special = "π🙂 \" \\ \b\f\n\r\t\u001f\u0000\u2028\ud801x\udc00";
accepted("escaped tool reason, no warning", "codex", response(code(special)));
// OPEN (VERDICTKIND-02, needs a ruling): the addendum 08 expectation, kept as declared and outside the corpus.
// A Codex tool denial with a warning on stderr was declared deliverable. Since addendum 12 H2 the client refuses it.
// Both of its rows are kept: with recording intent (declared deliver-denial) and without (declared MISSING_INTENT).
export const warningCase = Object.freeze({ name: "escaped tool reason", host: "codex", tool: "PreToolUse", verdictKind: "replyTool",
  reply: response(code(special), "warning\n"), line: verdictLine(id, "replyTool", response(code(special), "warning\n"), true),
  withoutRecording: verdictLine(id, "replyTool", response(code(special), "warning\n"), false) });
diagnostic("untrimmed diagnostic", "codex", response("", "\u3000π\n", 2));
accepted("shell tool", "cursor", response(cursor(special)), "beforeShellExecution");
diagnostic("MCP error", "cursor", response(cursor(special), "reason\n", 2), "beforeMCPExecution");
accepted("bounded long text", "codex", response(code("x".repeat(64000))));
refused("allow", "codex", response(code("deny", "allow")));
refused("ask", "claude-code", response(code("deny", "ask")));
refused("other host", "claude-code", response(code("deny")));
refused("object with exit two", "codex", response(code("x"), "error", 2));
refused("wrong route", "codex", response(code("x").replace("PreToolUse", "Stop")));
refused("non-string", "codex", response(code(3)));
refused("malformed", "codex", response("{"));
refused("missing LF", "codex", response(code("x").trimEnd()));
refused("two objects", "codex", response(code("x") + code("y")));
refused("extra field", "codex", response(code("x").replace("}}", '},"extra":true}')));
refused("escaped printable", "codex", response(code("x").replace('"x"', '"\\u0078"')));
refused("noncanonical pair", "codex", response(code("x").replace('"x"', '"\\ud800\\udc00"')));
refused("different messages", "cursor", response(cursor("x", "y")));
refused("missing message", "cursor", response('{"permission":"deny"}\n'));
refused("blank error", "cursor", response(cursor("x"), "\u2007", 2));
refused("cursor empty output", "cursor", s43);
// Each NO_VALID_RESPONSE row is the deliverable S43 line (near) with exactly one defect. The test delivers near on the
// same client route and readings, so the refusal belongs to that defect and to nothing else in the line.
const valid = verdictLine(id, "replyTool", s43, true);
const toolSha = verdictSha256("replyTool", s43);
const edited = (from, to) => {
  const text = valid.toString();
  if (text.split(from).length !== 2) throw new Error("defect anchor: " + from);
  return Buffer.from(text.replace(from, () => to));
};
function unusable(name, verdictKind, line, state = "stop") {
  add(name, "claude-code", verdictKind, line, "NO_VALID_RESPONSE", undefined, undefined, undefined, state, valid);
}
unusable("unrelated id", "replyTool", verdictLine("b".repeat(32), "replyTool", s43, true));
unusable("bad digest", "replyTool", edited("FAKE_GUARD", "OLD_GUARD"));
unusable("extra byte", "replyTool", Buffer.concat([valid, Buffer.of(32)]));
unusable("no LF", "replyTool", valid.subarray(0, -1), "more");
unusable("digest bound to the other kind", "replyTool", edited(toolSha, verdictSha256("replyError", s43)));
unusable("kind changed under the tool digest", "replyError", edited('"verdictKind":"replyTool"', '"verdictKind":"replyError"'));
unusable("digest of the reply alone", "replyTool", edited(toolSha, replyBytesSha256(s43)));
unusable("no verdictKind, the line before addendum 17", undefined,
  Buffer.from(edited('"verdictKind":"replyTool",', "").toString().replace(toolSha, () => replyBytesSha256(s43))));
unusable("unknown kind with its own digest", undefined, Buffer.from(edited('"verdictKind":"replyTool"', '"verdictKind":"replyOther"').toString()
  .replace(toolSha, () => createHash("sha256").update('{"verdictKind":"replyOther","reply":').update(replyBytes(s43)).update("}").digest("hex"))));
add("deadline during validation", "claude-code", "replyTool", valid, "EXPIRED", undefined, undefined, 2000);
for (const reason of ["CLIENT_VERSION", "MALFORMED_INPUT", "PROTECTIVE", "WITNESS_POLICY", "NO_VERIFIED_HANDLE",
  "CHANGED_DURING_DECISION"]) {
  const kind = reason === "CHANGED_DURING_DECISION" ? "withdraw" : "decline";
  add(reason, "codex", undefined, Buffer.from(JSON.stringify({ v: 2, kind, id, reason }) + "\n"), "run-full-hook");
}
export const clientCases = Object.freeze(rows);
