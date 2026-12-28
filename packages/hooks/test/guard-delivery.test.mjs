// MR-539 H10. Run the real selection and receipt states with local decisions only.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { prepareGuardDelivery } from "../dist/guard-delivery.js";
import { GuardWait } from "../dist/guard-wait.js";
import { ClientReceipt } from "../dist/guard-receipt.js";
import { PROTOCOLS } from "../dist/protocols/index.js";
import { MAX_REPLY_BYTES, replyBytes, replyBytesSha256, verdictSha256, verdictLine, VERDICT_KINDS } from "./support/step1b-reply.mjs";

const rows = JSON.parse(readFileSync(new URL("./support/step1b-compact-vectors.json", import.meta.url), "utf8"));
const id = "c".repeat(32);
const large = "long".repeat(17_000);
const event = { kind: "tool", sessionId: "example", toolName: "Read", toolInput: {}, canAsk: false };
// MR-539 addendum 17, src/guard-delivery.ts: the kind is the formatter that made the denial, selected before compaction.
// The tool form is made by protocol.replyTool and the blocking form by protocol.replyError, whatever the bytes look like.
const KIND = Object.freeze({
  "claude-code-tool": "replyTool", "claude-code-blocking": "replyError",
  "codex-tool": "replyTool", "codex-blocking": "replyError",
  "cursor-tool": "replyTool", "cursor-blocking": "replyError",
});
const otherKind = kind => kind === "replyTool" ? "replyError" : "replyTool";
function denial(row, reason, warning = "") {
  const p = PROTOCOLS[row.agent];
  const raw = row.form === "tool" ? p.replyTool(event, { verdict: "deny", reason }) : p.replyError(reason, true);
  const stderr = (raw.stderr && !raw.stderr.endsWith("\n") ? raw.stderr + "\n" : raw.stderr) + warning;
  return { agent: row.agent, id, verdictKind: KIND[row.label], reply: { ...raw, stderr }, writes: true, denial: { form: row.form, reason, event, warnings: warning } };
}
function decodedBy(line) {
  const wait = new GuardWait(id);
  assert.equal(wait.beginRequest(200), true);
  assert.equal(wait.receive(line, 230), "ready");
  return wait.finishAction(231).candidate;
}

test("H10: each denial form is sent under its own formatter name and under no other", () => {
  assert.deepEqual(Object.fromEntries(rows.map(row => [row.label, row.verdictKind])), KIND);
  for (const row of rows) {
    const kind = KIND[row.label];
    assert.equal(kind, row.form === "tool" ? "replyTool" : "replyError", row.label);
    for (const warning of ["", "warning\n"]) {
      const call = denial(row, "ordinary π", warning);
      assert.equal(call.verdictKind, kind, row.label + ": the kind offered for the " + row.form + " form");
      const out = prepareGuardDelivery(call);
      assert.notEqual(out, undefined, row.label + ": the " + row.form + " form gets no line under " + call.verdictKind);
      assert.equal(decodedBy(out.line).verdictKind, kind, row.label + ": the kind on the line");
      assert.deepEqual(out.line, verdictLine(id, kind, call.reply, true), row.label);
      assert.notDeepEqual(out.line, verdictLine(id, otherKind(kind), call.reply, true), row.label);
      // The same completed denial offered under the other name, or under none, gets no line at all.
      for (const wrong of [otherKind(kind), undefined, null, "", "replyOther", row.form])
        assert.equal(prepareGuardDelivery({ ...call, verdictKind: wrong }), undefined, row.label + " as " + wrong);
    }
  }
  // Claude Code prints the same bytes for both forms. The kind alone separates the two lines and the two receipts.
  const [tool, blocking] = ["claude-code-tool", "claude-code-blocking"].map(label => denial(rows.find(r => r.label === label), "same text"));
  assert.deepEqual(tool.reply, blocking.reply);
  const [a, b] = [tool, blocking].map(call => decodedBy(prepareGuardDelivery(call).line));
  assert.deepEqual([a.verdictKind, b.verdictKind], ["replyTool", "replyError"]);
  assert.notEqual(a.sha256, b.sha256);
  assert.deepEqual([a.sha256, b.sha256], [verdictSha256("replyTool", tool.reply), verdictSha256("replyError", blocking.reply)]);
});

test("H10: every representable denial and ordinary reply keeps its bytes", () => {
  assert.equal(rows.length, 6);
  for (const row of rows) {
    const call = denial(row, "ordinary π", "warning\n");
    const out = prepareGuardDelivery(call);
    assert.equal(out.compact, false);
    assert.deepEqual(out.line, verdictLine(id, KIND[row.label], call.reply, true));
    // The receipt is bound to the kind sent. A written word over the other kind's digest, or the reply alone, stops it.
    for (const wrong of [verdictSha256(otherKind(KIND[row.label]), call.reply), replyBytesSha256(call.reply)]) {
      const stray = prepareGuardDelivery(call).receipt;
      assert.equal(stray.receive(new ClientReceipt(id, wrong, true, 24_000).delivered("in-time", 200)), "stop", row.label);
      assert.equal(stray.claim(), false, row.label);
      // Zero writes, with the guard's own reason (MR-539 addendum 19 M7).
      assert.equal(stray.recorded(), undefined, row.label);
      assert.equal(stray.notWrittenReason, "Not written. The receipt was malformed before the recording claim.", row.label);
    }
    const host = new ClientReceipt(id, verdictSha256(KIND[row.label], call.reply), true, 24_000);
    assert.equal(out.receipt.receive(host.delivered("in-time", 200)), "ready");
    assert.equal(out.receipt.claim(), true);
    assert.equal(host.receive(out.receipt.recorded(), 201), "done");
  }
  // An ordinary reply is not a denial. The guard sends it under the name it is given, and under no missing or unknown name.
  const reply = { stdout: "", stderr: "ordinary defer\n", exitCode: 0 };
  for (const kind of VERDICT_KINDS) {
    const result = prepareGuardDelivery({ id, agent: "claude-code", verdictKind: kind, writes: false, reply });
    assert.equal(result.compact, false);
    assert.deepEqual(result.line, verdictLine(id, kind, reply, false));
    assert.equal(decodedBy(result.line).verdictKind, kind);
    assert.equal(result.receipt.claim(), false);
  }
  for (const wrong of [undefined, null, "", "replyOther", "tool"])
    assert.equal(prepareGuardDelivery({ id, agent: "claude-code", verdictKind: wrong, writes: false, reply }), undefined, String(wrong));
});

test("H10: Cursor denials keep the exit of their own formatter, even with a warning", () => {
  for (const label of ["cursor-tool", "cursor-blocking"]) {
    const call = denial(rows.find(r => r.label === label), "reason", "warning\n");
    const exitCode = label === "cursor-tool" ? 0 : 2;
    assert.equal(call.reply.exitCode, exitCode);
    assert.ok(prepareGuardDelivery(call));
    assert.equal(prepareGuardDelivery({ ...call, reply: { ...call.reply, exitCode: 2 - exitCode } }), undefined);
  }
});

test("H10: do not coerce a numeric suffix into warning text", () => {
  const call = denial(rows[0], "ordinary", "0");
  assert.ok(prepareGuardDelivery(call));
  assert.equal(prepareGuardDelivery({ ...call, denial: { ...call.denial, warnings: 0 } }), undefined);
});

const exact = {
  "claude-code-tool": 65_473, "claude-code-blocking": 65_473,
  "codex-tool": 65_371, "codex-blocking": 65_496, "cursor-tool": 32_713, "cursor-blocking": 21_808,
};

for (const row of rows) {
  test("H10: exact explanation, warning and encoding boundaries for " + row.label, () => {
    const reason = "x".repeat(exact[row.label]);
    const at = denial(row, reason);
    assert.equal(replyBytes(at.reply).length, MAX_REPLY_BYTES);
    assert.deepEqual(prepareGuardDelivery(at).line, verdictLine(id, KIND[row.label], at.reply, true));
    const over = denial(row, reason + "x");
    assert.throws(() => replyBytes(over.reply), /invalid v2 reply/);
    assert.deepEqual(prepareGuardDelivery(over).line, verdictLine(id, KIND[row.label], row.reply, true));
    const warning = denial(row, reason, "!");
    assert.equal(Buffer.byteLength(JSON.stringify(warning.reply)), MAX_REPLY_BYTES + 1);
    assert.equal(prepareGuardDelivery(warning), undefined);
    const surrogate = denial(row, "\ud800");
    const escaped = row.label === "codex-tool" || row.label === "cursor-tool";
    const choice = prepareGuardDelivery(surrogate);
    assert.equal(choice.compact, !escaped);
    assert.deepEqual(choice.line, verdictLine(id, KIND[row.label], escaped ? surrogate.reply : row.reply, true));
  });

  test("H10: check source and warning bytes even when the denial fits for " + row.label, () => {
    for (const reason of ["first\ntail", large + "\ntail"]) {
      const call = denial(row, reason, "warning\n");
      for (const change of [{ reason: reason.slice(0, -4) }, { reason: 7 }, { form: "unknown" },
        { warnings: undefined }, { warnings: "" }, { warnings: "other\n" }]) {
        assert.equal(prepareGuardDelivery({ ...call, denial: { ...call.denial, ...change } }), undefined);
      }
      assert.equal(prepareGuardDelivery({ ...call, denial: undefined }), undefined);
    }
  });

  test("H10: only the displayed explanation changes for " + row.label, () => {
    for (const writes of [true, false]) {
      const selected = prepareGuardDelivery({ ...denial(row, large), writes });
      assert.equal(selected.compact, true);
      // Compaction changes the explanation only. The formatter name of the original denial stays.
      assert.deepEqual(selected.line, verdictLine(id, KIND[row.label], row.reply, writes));
      assert.equal(prepareGuardDelivery({ ...denial(row, large), writes, verdictKind: otherKind(KIND[row.label]) }), undefined);
      const wait = new GuardWait(id);
      assert.equal(wait.beginRequest(200), true);
      assert.equal(wait.receive(selected.line, 230), "ready");
      const decision = wait.finishAction(231);
      assert.equal(decision.candidate.verdictKind, KIND[row.label], "the compact line keeps the kind of its form");
      assert.equal(row.sha256, verdictSha256(KIND[row.label], row.reply), "the pinned digest is bound to that kind");
      assert.deepEqual(decision, { kind: "check-verdict",
        candidate: { id, verdictKind: KIND[row.label], reply: row.reply, unverifiedWrites: writes, sha256: row.sha256 } });
      const host = new ClientReceipt(id, row.sha256, writes, 24_000);
      const word = host.delivered("in-time", 240);
      if (writes) {
        assert.equal(selected.receipt.receive(word), "ready");
        assert.equal(selected.receipt.claim(), true);
        assert.equal(selected.receipt.receive(word), "stop");
        assert.equal(selected.receipt.claim(), false);
        assert.equal(host.receive(selected.receipt.recorded(), 280), "done");
      } else {
        assert.equal(word, undefined);
        assert.equal(selected.receipt.claim(), false);
      }
      assert.equal(selected.receipt.recorded(), undefined);
    }
    const note = "independent warning\n";
    const saved = prepareGuardDelivery(denial(row, large, note));
    const expected = { ...row.reply, stderr: row.reply.stderr + note };
    assert.deepEqual(saved.line, verdictLine(id, KIND[row.label], expected, true));
    assert.notEqual(verdictSha256(KIND[row.label], expected), row.sha256);
    const old = Buffer.from(JSON.stringify({ v: 2, kind: "written", id, sha256: row.sha256 }) + "\n");
    assert.equal(saved.receipt.receive(old), "stop");
    assert.equal(saved.receipt.claim(), false);
    assert.equal(prepareGuardDelivery(denial(row, "normal", large + "\n")), undefined);
    assert.equal(prepareGuardDelivery(denial(row, large, large + "\n")), undefined);
  });
}

test("H10: only a completed matching refusal can use the exception", () => {
  const d = denial(rows.find(r => r.label === "codex-tool"), large);
  for (const change of [
    { id: "short" }, { agent: "unknown" }, { writes: 1 }, { denial: undefined },
    { verdictKind: "replyError" }, { verdictKind: undefined },
    // The other form is refused under either name: under replyTool by its kind, under replyError by its bytes.
    { denial: { ...d.denial, form: "blocking" } }, { verdictKind: "replyError", denial: { ...d.denial, form: "blocking" } },
    { denial: { ...d.denial, reason: "another" } },
    { denial: { ...d.denial, event: { kind: "ignored" } } },
    { reply: { ...d.reply, extra: true } }, { reply: { ...d.reply, exitCode: 2 } },
    { reply: { stdout: "", stderr: "defer\n", exitCode: 0 } },
    { reply: { stdout: "", stderr: large, exitCode: 0 }, denial: undefined },
  ]) assert.equal(prepareGuardDelivery({ ...d, ...change }), undefined);
  assert.equal(d.verdictKind, "replyTool");
  assert.equal(prepareGuardDelivery(d).compact, true, "the unchanged decision is the one that qualifies");
  const blocked = rows.find(r => r.label === "codex-blocking");
  const badText = prepareGuardDelivery(denial(blocked, "\ud800"));
  assert.deepEqual(badText.line, verdictLine(id, "replyError", blocked.reply, true));
});
