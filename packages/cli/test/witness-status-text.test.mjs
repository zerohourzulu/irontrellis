import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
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
    statePath: "history.witness.json", keyRotations: 0, commitmentRotations: 0, policyRotations: 0,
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
  // Nothing was asked here, so the headline claims nothing (the Coordinator's ruling of 25 December 2026; it said WITNESSED).
  assert.match(text, /^WITNESSES_NOT_ASKED  history\n/);
  assert.doesNotMatch(text, /HEAD_REFUSED|irontrellis witness sync/);
});

// The headline said WITNESSED whatever the witnesses answered. It now names the finding, with the codes verify uses.
function headline(remoteStatus, { local = {}, held = [{ position: 5 }] } = {}) {
  const witnesses = held.map((_, i) => ({ name: "w" + i, url: `https://w${i}.invalid`, verifierKey: "key-" + i, source: "network", registered: true, bound: true, pendingRotations: null }));
  const remote = remoteStatus === undefined ? undefined : held.map((latest, i) => ({
    url: `https://w${i}.invalid`, verifierKey: "key-" + i, bound: true, status: remoteStatus, receiptVerified: true, consistent: remoteStatus !== "SPLIT_VIEW", latest,
  }));
  const status = {
    statePath: "history.witness.json", keyRotations: 0, commitmentRotations: 0, policyRotations: 0, bound: [],
    policy: { witnesses, mode: "async", quorum: 1, maxUnwitnessedEvents: 1000 },
    witnessedPosition: 5, unwitnessedEvents: 0, pending: [], witnesses, ...local,
  };
  const out = new Lines();
  renderWitnessStatus(style({ isTTY: false, env: {} }), out, status, remote, remoteStatus);
  return out.text().split("\n")[0];
}
const ALARM = { alarm: { code: "WITNESS_SPLIT_VIEW", message: "two logs" } };
const REJECTED = { rejected: { url: "https://w0.invalid", code: "UNAUTHORIZED", message: "no token" } };

test("witness status: the headline says WITNESSED only when the witnesses were asked, agree, and hold a head", () => {
  assert.equal(headline("OK"), "WITNESSED  history");
  assert.equal(headline("OK", { local: { unwitnessedEvents: 2 } }), "WITNESSED  history", "events written since: the witnesses still agree, and the rows say how many");
  for (const finding of ["ROLLBACK", "SPLIT_VIEW", "INVALID", "UNREACHABLE", "NOT_CONSULTED"]) assert.equal(headline(finding), `REMOTE_WITNESS_${finding}  history`);
  assert.equal(headline(undefined), "WITNESSES_NOT_ASKED  history");
  assert.equal(headline("OK", { local: { witnessedPosition: 0, unwitnessedEvents: 5 }, held: [null] }), "NOT_WITNESSED  history", "the witnesses answer, but no quorum holds an event");
});

test("witness status: a remembered alarm stays the headline; a finding of now comes before a refused registration, too few answers after it", () => {
  for (const remote of [undefined, "OK", "ROLLBACK", "UNREACHABLE"]) assert.equal(headline(remote, { local: ALARM }), "WITNESS_SPLIT_VIEW  history");
  for (const remote of [undefined, "OK", "UNREACHABLE"]) assert.equal(headline(remote, { local: REJECTED }), "WITNESS_REJECTED  history");
  for (const remote of ["ROLLBACK", "SPLIT_VIEW", "INVALID"]) assert.equal(headline(remote, { local: REJECTED }), `REMOTE_WITNESS_${remote}  history`);
});

test("witness status names the token in the command that repairs a binding without a receipt", () => {
  const s = style({ isTTY: false, env: {} }), out = new Lines();
  const witness = { name: "first", url: "https://first.invalid", verifierKey: "key-first", source: "sealed-cache", registered: true, bound: true, pendingRotations: null, bindingWithoutReceipt: true };
  renderWitnessStatus(s, out, { statePath: "history.witness.json", keyRotations: 0, commitmentRotations: 0, policy: { witnesses: [witness], mode: "async", quorum: 1, maxUnwitnessedEvents: 1000 }, witnessedPosition: null, pending: [], witnesses: [witness] });
  assert.match(out.text(), /irontrellis witness add https:\/\/first\.invalid --verifier-key <key> --token <token> /);
});
