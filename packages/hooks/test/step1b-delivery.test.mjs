// MR-539 §2. Offline contract examples for the guard and both clients. No connection, delivery or effects.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { isDenialForm, hostFormProblem } from "../dist/front.js";
import { PROTOCOLS } from "../dist/protocols/index.js";
import { MAX_REPLY_BYTES, readVerdict, verdictLine, verdictSha256, replyBytesSha256 } from "./support/step1b-reply.mjs";

const cases = JSON.parse(readFileSync(new URL("./support/step1b-compact-vectors.json", import.meta.url), "utf8"));
const id = "5".repeat(32), otherId = "6".repeat(32);
const short = "IronTrellis: call denied. The full reason could not be displayed.";
const large = "a".repeat(MAX_REPLY_BYTES);
function render({ agent, form }, reason) {
  const protocol = PROTOCOLS[agent];
  const reply = form === "tool" ? protocol.replyTool({ kind: "tool" }, { verdict: "deny", reason }) : protocol.replyError(reason, true);
  return { ...reply, stderr: reply.stderr && !reply.stderr.endsWith("\n") ? reply.stderr + "\n" : reply.stderr };
}

// The guard has already decided. Only the reason's representation can change. Never infer intent from the wire.
function select(row, reply, writes, completedDenial, compact = () => render(row, short)) {
  if (typeof writes !== "boolean" || hostFormProblem(row.agent, reply) !== undefined ||
      isDenialForm(row.agent, reply) !== completedDenial) return null;
  try { return verdictLine(id, row.verdictKind, reply, writes); } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    if (!completedDenial || Object.keys(reply).length !== 3 || typeof reply.stderr !== "string" ||
        typeof reply.stdout !== "string" || Object.is(reply.exitCode, -0)) return null;
  }
  const replacement = compact();
  if (!isDeepStrictEqual(replacement, row.reply) || replacement.exitCode !== reply.exitCode ||
      !isDenialForm(row.agent, replacement)) return null;
  return verdictLine(id, row.verdictKind, replacement, writes);
}

// Trace oracle only. No EOF required. Any surplus already observed before output invalidates the candidate.
function receive(chunks, row, writes) {
  const value = readVerdict(Buffer.concat(chunks), id);
  if (value.verdictKind !== row.verdictKind) throw new TypeError("delivery kind mismatch");
  if (value.writes !== writes || !isDenialForm(row.agent, value.reply)) throw new TypeError("delivery mismatch");
  return value;
}
// Validate completed example traces. A record is an observed event, never inferred
// from a write request. The first response after delivery must match, and a
// duplicate response never grants a second record. No runtime effects here.
function checkTrace(verdict, events) {
  const expected = { v: 2, kind: "written", id: verdict.id, sha256: verdict.sha256 };
  const eligible = verdict.writes && events[0] === "delivered" && isDeepStrictEqual(events[1], expected);
  const records = events.flatMap((event, index) => event === "recorded" ? [index] : []);
  assert.equal(records.length, Number(eligible), "unexpected record count");
  if (eligible) assert.ok(records[0] > 1, "record before written");
}

test("MR-539: six reference forms cover blocking and tool refusals separately", () => {
  assert.deepEqual(cases.map(row => row.label).sort(),
    ["claude-code", "codex", "cursor"].flatMap(a => [a + "-blocking", a + "-tool"]));
  // MR-539 addendum 17: the kind is the formatter that made the form (src/guard-delivery.ts), pinned in the file per row.
  assert.deepEqual(Object.fromEntries(cases.map(row => [row.label, row.verdictKind])), {
    "claude-code-tool": "replyTool", "claude-code-blocking": "replyError",
    "codex-tool": "replyTool", "codex-blocking": "replyError",
    "cursor-tool": "replyTool", "cursor-blocking": "replyError",
  });
  // Claude Code's two forms print the same bytes. Their pinned digests differ because the kind is inside the digest.
  const [tool, blocking] = ["claude-code-tool", "claude-code-blocking"].map(label => cases.find(row => row.label === label));
  assert.deepEqual(tool.reply, blocking.reply);
  assert.notEqual(tool.sha256, blocking.sha256);
  assert.equal(new Set(cases.map(row => row.sha256)).size, 6);
});
for (const row of cases) {
  test("MR-539 fixture: compact form and recording examples for " + row.label, () => {
    assert.equal(row.label, row.agent + "-" + row.form);
    assert.deepEqual(render(row, short), row.reply);
    const ordinary = render(row, "ordinary refusal");
    const kind = row.form === "tool" ? "replyTool" : "replyError";
    assert.equal(row.verdictKind, kind, "the kind of the " + row.form + " form");
    const wrongKind = kind === "replyTool" ? "replyError" : "replyTool";
    assert.deepEqual(select(row, ordinary, true, true), verdictLine(id, kind, ordinary, true));
    for (const writes of [true, false]) {
      const original = render(row, large);
      assert.throws(() => verdictLine(id, kind, original, writes), { name: "TypeError", message: "invalid v2 reply" });
      const line = select(row, original, writes, true);
      assert.deepEqual(line, verdictLine(id, kind, row.reply, writes));
      // The same compact reply under the other formatter name is a valid line of another kind, and not this delivery.
      const stray = verdictLine(id, wrongKind, row.reply, writes);
      assert.equal(readVerdict(stray, id).verdictKind, wrongKind);
      assert.throws(() => receive([stray], row, writes), { name: "TypeError", message: "delivery kind mismatch" });
      assert.deepEqual(select(row, { ...ordinary, stderr: "\ud800" }, writes, true), line);
      const answer = receive([line.subarray(0, -1), line.subarray(-1)], row, writes);
      assert.equal(answer.verdictKind, kind, "the received kind");
      assert.deepEqual(answer, { v: 2, kind: "verdict", id, verdictKind: kind, reply: row.reply, writes, sha256: row.sha256 });
      const ack = { v: 2, kind: "written", id, sha256: row.sha256 };
      const invalidRecord = { name: "AssertionError", message: /unexpected record count/ };
      for (const events of [[], ["delivered"], ["failed", ack], [ack, "delivered"],
        ["delivered", { ...ack, id: otherId }], ["delivered", { ...ack, sha256: "0".repeat(64) }]]) {
        checkTrace(answer, events);
        assert.throws(() => checkTrace(answer, [...events, "recorded"]), invalidRecord);
      }
      const complete = writes ? ["delivered", ack, "recorded"] : ["delivered", ack];
      checkTrace(answer, complete);
      checkTrace(answer, [...complete, ack]);
      assert.throws(() => checkTrace(answer, [...complete, ack, "recorded"]), invalidRecord);
      assert.throws(() => checkTrace(answer, ["delivered", "recorded", ack]), invalidRecord);
      if (writes) assert.throws(() => checkTrace(answer, ["delivered", ack]), invalidRecord);
      assert.equal(select(row, original, writes, true, () => original), null);
      assert.equal(select(row, original, writes, true, () => ({ stdout: "", stderr: "", exitCode: 0 })), null);
    }
  });
}
test("MR-539: no alternative verdict on an unencodable non-denial or an invalid refusal", () => {
  const row = cases.find(r => r.label === "claude-code-tool");
  const never = () => assert.fail("unexpected compact denial");
  for (const reason of [large, "\udfff"]) {
    assert.equal(select(row, { stdout: "", stderr: reason, exitCode: 0 }, false, false, never), null);
  }
  assert.equal(select(row, { ...row.reply, extra: true }, true, true, never), null);
  assert.equal(select(row, { ...row.reply, stderr: "" }, true, true, never), null);
  assert.equal(select(row, row.reply, "true", true, never), null);
  assert.equal(select(row, row.reply, true, false, never), null);
});
test("MR-539: one LF suffices, but precommit surplus, wrong ID, wrong intent and wrong host form fail", () => {
  const row = cases.find(r => r.label === "claude-code-tool");
  assert.equal(row.verdictKind, "replyTool");
  const line = verdictLine(id, "replyTool", row.reply, true);
  const bad = { name: "TypeError", message: "invalid v2 reply" };
  const mismatch = { name: "TypeError", message: "delivery mismatch" };
  assert.deepEqual(receive([line], row, true).reply, row.reply);
  assert.equal(receive([line], row, true).verdictKind, "replyTool");
  for (const chunks of [[line.subarray(0, -1)], [line, Buffer.from("x")], [line, line], [verdictLine(otherId, "replyTool", row.reply, true)]])
    assert.throws(() => receive(chunks, row, true), bad);
  assert.throws(() => receive([verdictLine(id, "replyTool", row.reply, false)], row, true), mismatch);
  assert.throws(() => receive([verdictLine(id, "replyTool", { ...row.reply, stderr: "" }, true)], row, true), mismatch);
  // The kind: another valid kind is a kind mismatch. A changed name, a missing name or an unbound digest is no line.
  assert.throws(() => receive([verdictLine(id, "replyError", row.reply, true)], row, true), { name: "TypeError", message: "delivery kind mismatch" });
  const text = line.toString();
  for (const damaged of [text.replace('"verdictKind":"replyTool"', '"verdictKind":"replyError"'), text.replace('"verdictKind":"replyTool",', ""),
    text.replace('"verdictKind":"replyTool"', '"verdictKind":"replyOther"'), text.replace(row.sha256, verdictSha256("replyError", row.reply)),
    text.replace(row.sha256, replyBytesSha256(row.reply))]) {
    assert.notEqual(damaged, text);
    assert.throws(() => receive([Buffer.from(damaged)], row, true), bad);
  }
});
