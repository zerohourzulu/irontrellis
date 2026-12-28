// Local guard context and raw operator fields only. No helper, process or store.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { WORKERS_PER_ROUTE } from "../bin/guard-events.mjs";
import { frontReasonText, frontRefusal, routeOf, slotName } from "../dist/front.js";
import { refusalShape } from "../dist/refusal-shape.js";
import { checkGuardNotice, guardNotice, guardOperatorLine } from "../dist/guard-operator.js";

const binding = { route: routeOf("claude-code", {}, "/example/project").text, slot: slotName(1) };
const record = { v: 2, code: "HOOK_NO_ANSWER", cause: "guard", effect: "possible", ...binding };
const raw = obj => Buffer.from(JSON.stringify(obj));
const fields = { surface: "irontrellis-hook", operation: "tool", code: "HOOK_NO_ANSWER", class: "failure", effect: "possible" };
const hostSession = "1234567890abcdef";
const config = { agentId: "fixture", history: "/example/history", historyId: "fixture-id", unused: "ignored" };
const observed = { config, hostSession };

function refused(body, reason, expected = binding) {
  assert.deepEqual(checkGuardNotice(body, expected), { refused: reason });
  assert.deepEqual(guardOperatorLine(body, expected, observed), { refused: reason });
}

test("L10/H8: matching guard context yields the MR-175 host sentence and the same operator effect", () => {
  const effect = refusalShape.effectSentence("possible", { where: "the history with irontrellis status" });
  for (const slot of [null, ...Array.from({ length: WORKERS_PER_ROUTE }, (_, i) => slotName(i))]) {
    const bound = { ...binding, slot };
    const { body, refusal } = guardNotice(bound);
    assert.deepEqual(body, raw({ ...record, slot }));
    assert.deepEqual(checkGuardNotice(body, bound), { context: { ...record, slot } });
    assert.equal(refusal.code, fields.code);
    assert.equal(refusal.effect, fields.effect);
    assert.ok(frontReasonText(refusal).includes(effect));
    assert.doesNotMatch(frontReasonText(refusal), /Nothing was changed/);
    assert.deepEqual(guardOperatorLine(body, bound, observed), { fields: { ...fields, agentId: config.agentId,
      historyPath: config.history, historyId: config.historyId, ...(slot === null ? {} : { hostSession }) } });
    assert.deepEqual(guardOperatorLine(body, bound, {}), { fields });
    assert.deepEqual(guardOperatorLine(body, bound, { hostSession: "bad" }), { fields });
  }
  assert.match(frontReasonText(frontRefusal("HOOK_NO_ANSWER")), /Nothing was changed/);
});

test("L10/H8: v2 accepts only the guard no-answer and possible combination", () => {
  for (const code of ["HOOK_TIME_LIMIT", "HOOK_STILL_WORKING", "OTHER", null, 2])
    refused(raw({ ...record, code }), "CODE");
  for (const cause of ["not-started", "exit", "signal", "unreadable", "other", null, { kind: "guard" }])
    refused(raw({ ...record, cause }), "CAUSE");
  for (const effect of ["none", "recorded", "unknown", null, true])
    refused(raw({ ...record, effect }), "EFFECT");
  for (const v of [1, 3, "2", null]) refused(raw({ ...record, v }), "VERSION");
  for (const field of Object.keys(record)) refused(raw({ ...record, [field]: undefined }), "FIELDS");
  for (const field of ["hostSession", "config", "detail", "message"]) refused(raw({ ...record, [field]: "extra" }), "FIELDS");
  // Existing worker envelopes have their own decoder. Never reinterpret one.
  refused(raw({ v: 1, code: "HOOK_NO_ANSWER", ...binding }), "FIELDS");
});

test("L10/H8: only the producer spelling counts as a local notice", () => {
  const source = JSON.stringify(record);
  for (const other of [source + "\n", source.replace('"v":2', '"v":2e0'), source.replace('"v":2', '"v":2.0'),
    source.replace('"v"', '"\\u0076"'), source.replace('"effect":', '"effect":"none","effect":'),
    JSON.stringify({ code: record.code, ...record })]) {
    assert.deepEqual(JSON.parse(other), record);
    refused(Buffer.from(other), "FORMAT");
  }
});

test("L10/H8: the receiver binds route and call slot independently", () => {
  for (const route of [null, 1, "", binding.route + "x"]) refused(raw({ ...record, route }), "ROUTE");
  for (const slot of [null, slotName(0), "", "helper-1.json", 1]) refused(raw({ ...record, slot }), "SLOT");
  for (const slot of [slotName(WORKERS_PER_ROUTE), "slot-01.json", "helper-0.json", "slot-1.json\n"]) {
    const bad = { ...binding, slot };
    refused(raw({ ...record, slot }), "SLOT", bad);
    assert.equal(guardNotice(bad).body, undefined);
  }
  refused(raw(record), "SLOT", { ...binding, slot: null });
  refused(raw(record), "ROUTE", { ...binding, route: "different" });
});

test("L10/H8: a line that does not fit still leaves the host refusal intact", () => {
  for (const body of [raw(null), raw([]), raw(1), Buffer.of(255), Buffer.from("{"), Buffer.from(""), undefined])
    refused(body, "FORMAT");
  const route = "a".repeat(4096 - 33 - raw({ ...record, route: "" }).length);
  const exact = guardNotice({ ...binding, route });
  assert.equal(exact.body.length + 33, 4096);
  const over = { ...binding, route: route + "b" };
  refused(raw({ ...record, ...over }), "SIZE", over);
  assert.deepEqual(guardNotice(over), { refusal: exact.refusal, body: undefined });
});
