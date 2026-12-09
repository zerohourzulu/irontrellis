// H2 (FABLE-REVIEW-01, MR-212): a per-call refusal raised after the request was written to the upstream tool never says
// "Nothing was dispatched.", and its next step never asks for the same call again. The upstream answers too much
// (17 KiB: RESPONSE_LIMIT, raised after the answer arrived and the ticket was made), or content that is not text (an image: UNSUPPORTED_RESULT, after
// the ticket was made), or answers and the gateway then fails to record that answer (HISTORY_CONFLICT injected at the
// gateway's own await after forwarding). Each upstream saw exactly one call. Control: a refusal before dispatch still says
// "Nothing was dispatched.". publicError itself never assumes the state: without one from the call site it says "possible".
// Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { IronTrellisError } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { createGateway, publicError } from "../dist/gateway.js";
import { GatewayError } from "../dist/data.js";
import { tracked } from "./support/tmp.mjs";

async function fixture(t, options = {}) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-h2-dispatch-"))), f = await setup(join(root, "case"), { mode: "per-call", ...options }), gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const dir = join(root, "case");
  return {
    ...f, dir,
    calls: (kind) => (existsSync(join(dir, kind + ".calls.jsonl")) ? readFileSync(join(dir, kind + ".calls.jsonl"), "utf8").trim().split("\n").length : 0),
    async open() { const g = await createGateway({ ...f.config, local: f.local }); gateways.push(g); return g; },
  };
}
/** The dispatched form: not "Nothing", the call reached the upstream tool, and a step that does not ask for the call again. */
function assertDispatched(r, reason, label) {
  const text = JSON.stringify(r);
  assert.equal(r.status, "REFUSED", label + ": " + text);
  assert.equal(r.reason, reason, label + ": " + text);
  assert.doesNotMatch(String(r.outcome), /Nothing/i, label + ": the outcome may not say that nothing was dispatched: " + text);
  assert.match(String(r.outcome), /reached the upstream tool/, label + ": " + text);
  assert.match(String(r.nextStep), /^Do not repeat/, label + ": " + text);
  assert.doesNotMatch(String(r.nextStep), /make (the|a) call|call again|make it again|retry/i, label + ": the step may not invite the same call: " + text);
  assert.doesNotMatch(String(r.detail ?? ""), /retry the call/i, label + ": " + text);
  assert.equal(r.dispatchPerformed, true, label + ": " + text);
  assert.equal(r.externalOutcome, "NOT_PROVEN", label + ": " + text);
}

test("H2: an upstream that answers 17 KiB is refused RESPONSE_LIMIT after the ticket was made, and the outcome never says nothing was dispatched", async (t) => {
  const f = await fixture(t);
  // 17,500 bytes of structured content in five strings (each within the gateway's 4 KiB string bound): over the 16 KiB answer bound.
  const report = Object.fromEntries([1, 2, 3, 4, 5].map((n) => ["part" + n, "x".repeat(3500)]));
  writeFileSync(join(f.dir, "tickets.control.json"), JSON.stringify({ report }), { mode: 0o600 });
  const g = await f.open();
  const r = await g.run("create_incident_ticket", { title: "made once" });
  assertDispatched(r, "RESPONSE_LIMIT", "17 KiB answer");
  assert.equal(f.calls("tickets"), 1, "the upstream saw exactly one call");
  assert.equal(existsSync(join(f.dir, "ticket-1.json")), true, "the ticket was made");
});

test("H2: an upstream that answers an image is refused UNSUPPORTED_RESULT after the ticket was made, and the outcome never says nothing was dispatched", async (t) => {
  const f = await fixture(t);
  writeFileSync(join(f.dir, "tickets.control.json"), JSON.stringify({ invalidOutput: true }), { mode: 0o600 });
  const g = await f.open();
  const r = await g.run("create_incident_ticket", { title: "made once" });
  assertDispatched(r, "UNSUPPORTED_RESULT", "image answer");
  assert.equal(f.calls("tickets"), 1, "the upstream saw exactly one call");
  assert.equal(existsSync(join(f.dir, "ticket-1.json")), true, "the ticket was made");
});

test("H2: a failure to record the upstream's answer after forwarding (HISTORY_CONFLICT at gateway/await-041) never says nothing was dispatched nor asks for the call again", async (t) => {
  const { setH2AwaitHook } = await import("../../core/test/support/seams-live.mjs");
  t.after(() => setH2AwaitHook(undefined));
  const f = await fixture(t);
  const g = await f.open();
  setH2AwaitHook((name) => (name === "gateway/await-041" ? Promise.reject(new IronTrellisError("HISTORY_CONFLICT")) : undefined));
  const r = await g.run("create_incident_ticket", { title: "forwarded, then not recorded" });
  setH2AwaitHook(undefined);
  assertDispatched(r, "HISTORY_CONFLICT", "recording failure after forwarding");
  assert.equal(f.calls("tickets"), 1, "the upstream saw exactly one call");
});

test("H2 control: a refusal before dispatch (INVALID_ARGUMENTS) still says Nothing was dispatched, and the upstream saw no call", async (t) => {
  const f = await fixture(t);
  const g = await f.open();
  const r = await g.run("create_incident_ticket", {});
  assert.equal(r.reason, "INVALID_ARGUMENTS", JSON.stringify(r));
  assert.equal(r.outcome, "Nothing was dispatched.");
  assert.equal(Object.hasOwn(r, "dispatchPerformed"), false);
  assert.equal(f.calls("tickets"), 0);
});

test("H2/M3: publicError never assumes the dispatch state: without one, a flattened unknown error and a client-safe refusal say 'possible'; NOT_DISPATCHED says nothing", () => {
  const plain = new Error("an internal message at /cases/x/file");
  const eio = Object.assign(new Error("EIO: i/o error, write"), { code: "EIO", errno: -5, syscall: "write" });
  for (const [label, error] of [["plain Error", plain], ["raw EIO", eio], ["HISTORY_CONFLICT", new IronTrellisError("HISTORY_CONFLICT")], ["RESPONSE_LIMIT", new GatewayError("RESPONSE_LIMIT")]]) {
    const unknown = publicError(error);
    assert.doesNotMatch(String(unknown.outcome), /Nothing/i, label + " (no state): " + JSON.stringify(unknown));
    assert.match(String(unknown.outcome), /may have been committed: do not repeat it/, label);
    assert.match(String(unknown.nextStep), /^Do not repeat/, label + ": " + JSON.stringify(unknown));
    const before = publicError(error, "NOT_DISPATCHED");
    assert.equal(before.outcome, "Nothing was dispatched.", label + " (NOT_DISPATCHED)");
    assert.doesNotMatch(JSON.stringify(unknown), /internal message|\/cases\//, label + ": no message or path leaves");
  }
  assert.equal(publicError(plain, "NOT_DISPATCHED").reason, "GATEWAY_UNAVAILABLE");
});
