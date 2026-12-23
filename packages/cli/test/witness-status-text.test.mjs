import test from "node:test";
import assert from "node:assert/strict";
import { Lines, style } from "../dist/output.js";
import { renderWitnessStatus } from "../dist/render.js";

// KI 108. Use in-memory reports so the same local observation can be checked with and without a remote answer.
function statusText(refusal, remote) {
  const witnesses = ["first", "second"].map((name) => ({
    name, url: `https://${name}.invalid`, verifierKey: `key-${name}`, source: "sealed-cache",
    registered: true, bound: false, pendingRotations: null,
    ...(name === "first" && refusal !== undefined ? { headRefused: refusal } : {}),
  }));
  const status = {
    statePath: "history.witness.json", keyRotations: 0, commitmentRotations: 0,
    policy: { witnesses, mode: "async", quorum: 1, maxUnwitnessedEvents: 1000 },
    witnessedPosition: null, pending: [], witnesses,
  };
  const out = new Lines();
  renderWitnessStatus(style({ isTTY: false, env: {} }), out, status, remote, remote?.[0].status);
  return out.text();
}

test("witness status --no-remote shows a remembered refusal at position zero only under the affected witness", () => {
  const text = statusText({ position: 0, code: "WITNESS_INVALID_RESPONSE" });
  const first = text.indexOf("https://first.invalid"), second = text.indexOf("https://second.invalid");
  assert.ok(first >= 0 && second > first);
  assert.match(text.slice(first, second), /HEAD_REFUSED.*position 0\b.*WITNESS_INVALID_RESPONSE/);
  assert.match(text.slice(first, second), /irontrellis witness sync/);
  assert.equal(text.match(/HEAD_REFUSED/g)?.length, 1);
});

test("witness status keeps a remembered refusal separate from a fresh remote result", () => {
  const text = statusText({ position: 42, code: "INVALID_HEAD" }, [
    { verifierKey: "key-first", status: "OK", receiptVerified: true, consistent: true, latest: { position: 17 } },
  ]);
  assert.match(text, /holds position 17/);
  assert.match(text, /HEAD_REFUSED.*position 42\b.*INVALID_HEAD/);
});

test("witness status retains the position without printing free-form or unbounded codes", () => {
  for (const code of ["free-form text\nsecond line", "X".repeat(65)]) {
    const text = statusText({ position: 9, code });
    assert.match(text, /HEAD_REFUSED.*position 9\b.*--json/);
    assert.doesNotMatch(text, /free-form|second line|X{65}/);
  }
});

test("witness status without a remembered refusal has no refusal warning", () => {
  const text = statusText(undefined);
  assert.match(text, /^WITNESSED  history\n/);
  assert.doesNotMatch(text, /HEAD_REFUSED|irontrellis witness sync/);
});
