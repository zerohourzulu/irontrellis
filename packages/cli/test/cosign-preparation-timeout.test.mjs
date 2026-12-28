// Give the CLI writer an already elapsed operation budget. No sleep, clock
// override or waiting for a second process to publish a request.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { IronTrellisError, noticeForPath, noticeSha256 } from "@ramex-labs/irontrellis";
import { codeOf, openWriter } from "../dist/history.js";
import { writeCliError } from "../dist/error-output.js";
import { style } from "../dist/output.js";
import { twoOfTwo } from "./support/cosign-fixture.mjs";

const command = "owner commit-next-key";
const reason = "scheduled renewal";
function disposition(path, digit) {
  const notice = noticeForPath(path);
  return {
    path, intentId: digit.repeat(32), noticeId: notice.noticeId, noticeSha256: noticeSha256(notice.text),
    reason, intentAt: Date.now(), operator: { osUser: null, uid: null, host: null },
  };
}

function render(error, json) {
  let stdout = "", stderr = "";
  const status = writeCliError(error, {
    argv: ["owner", "commit-next-key", "--reset-policy"], commandName: () => command, json, style: style({ isTTY: false, env: {} }, false),
    io: { stdout: text => { stdout += text; }, stderr: text => { stderr += text; } },
  });
  assert.equal(status, 1);
  return json ? JSON.parse(stdout).error : stderr;
}

async function beforePreparation(t, mixed, timing) {
  const { history, cosignDir } = await twoOfTwo(t, { versionSet: "2.3", nextKey: false });
  const { owner, reader } = await openWriter({ history, command, cosignDir, json: true },
    { dir: cosignDir, ...(timing ?? { deadline: Date.now() - 1, monotonicDeadline: performance.now() - 1 }) });
  try {
    const head = owner.observe().head;
    const choices = [disposition("owner commit-next-key --reset-policy", "1")];
    if (mixed) choices.push(disposition("owner rotate-key --reset-policy", "2"));
    let caught;
    await assert.rejects(owner.withDisposition(choices, () => owner.commitNextKey({ resetPolicy: true, reason })), error => {
      assert.ok(error instanceof IronTrellisError);
      assert.equal(error.code, "INVALID_INPUT");
      caught = error;
      return true;
    });
    assert.deepEqual(owner.observe().head, head);
    assert.deepEqual(readdirSync(cosignDir), []);
    return caught;
  } finally {
    owner.close();
    reader.store.close();
  }
}

test("an elapsed directory deadline before request preparation reports COSIGN_TIMEOUT", async t => {
  const error = await beforePreparation(t, false);
  assert.equal(error.detail.reason, "COSIGN_TIMEOUT");
  assert.equal(codeOf(error).code, "COSIGN_TIMEOUT");
  const sentence = "The co-signing deadline passed before the operation could finish.";
  assert.equal(codeOf(error).detail, sentence);
  const output = render(error, true);
  assert.equal(output.code, "COSIGN_TIMEOUT");
  assert.equal(output.message, sentence + " " + output.outcome);
  assert.match(output.outcome, /Some files may have been written/);
  assert.equal(JSON.stringify(output).includes(error.message), false);
  assert.equal(output.context.reason, "COSIGN_TIMEOUT");
  assert.equal(output.context.refusal, "INVALID_INPUT");
  assert.equal(output.context.timeoutReason, "DEADLINE_PASSED");
  assert.match(output.nextStep, /--cosign-timeout/);
  const text = render(error, false);
  assert.match(text, /COSIGN_TIMEOUT \[DEADLINE_PASSED\]/);
  assert.ok(text.includes(sentence));
  assert.equal(text.includes(error.message), false);
  assert.doesNotMatch(text, /Correct the argument/);
});

test("mixed owner commands stay INVALID_INPUT even when the directory deadline has passed", async t => {
  const error = await beforePreparation(t, true);
  assert.equal(error.detail.reason, "MIXED_PATHS");
  assert.deepEqual(codeOf(error), { code: "INVALID_INPUT", detail: error.message, context: error.detail });
  const output = render(error, true);
  assert.equal(output.code, "INVALID_INPUT");
  assert.deepEqual(output.context, error.detail);
  assert.match(render(error, false), /INVALID_INPUT \[MIXED_PATHS\]/);
});

test("a fractional Core deadline stays INVALID_INPUT in JSON and text", async t => {
  const error = await beforePreparation(t, false, { deadline: Date.now() + 60_000.5, monotonicDeadline: performance.now() + 60_000 });
  assert.deepEqual(error.detail, { reason: "COSIGN_DEADLINE_INVALID" });
  assert.deepEqual(codeOf(error), { code: "INVALID_INPUT", detail: error.message, context: error.detail });
  const output = render(error, true);
  assert.equal(output.code, "INVALID_INPUT");
  assert.deepEqual(output.context, error.detail);
  const text = render(error, false);
  assert.match(text, /INVALID_INPUT \[COSIGN_DEADLINE_INVALID\]/);
  assert.doesNotMatch(text + JSON.stringify(output), /COSIGN_TIMEOUT|DEADLINE_PASSED|deadline passed|--cosign-timeout/);
});
