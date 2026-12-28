// TWO-GATEWAYS-5: Core does not admit a recorded call (NOT_ADMITTED) because another writer was in the way. The answer was
// REFUSED with no reason, outcome or next step.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { notAdmittedWords } from "../dist/gateway-public-error.js";
import { setH2AwaitHook } from "../../core/test/support/seams-live.mjs";
import { tracked } from "./support/tmp.mjs";

const HOLDER = fileURLToPath(new URL("./support/hold-writer-lock.mjs", import.meta.url));
const TOOL = "create_incident_ticket", title = { title: "Synthetic" };
async function fixture(t, options = { mode: "per-call", recordCalls: true }) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-not-admitted-"))), f = await setup(join(root, "case"), options), holders = [];
  const g = await createGateway({ ...f.config, local: f.local });
  t.after(async () => { setH2AwaitHook(undefined); for (const h of holders) { h.child.kill(); await h.gone; } await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const calls = join(f.directory, "tickets.calls.jsonl");
  return { ...f, g, holders, sent: () => (existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n").length : 0) };
}

test("the writer lock is taken while the admission is signed and kept past the bound: the refusal says that this run did not send the call, with no advice", async (t) => {
  const f = await fixture(t), seen = [];
  let holder;
  setH2AwaitHook((name) => {
    if (holder !== undefined) { seen.push(name); return undefined; }
    if (name !== "sign-admission") return undefined;
    const child = spawn(process.execPath, [HOLDER, f.config.historyFile, "7500"], { stdio: ["ignore", "pipe", "inherit"] });
    holder = { child, gone: new Promise((resolve) => child.on("close", resolve)) }; f.holders.push(holder);
    return new Promise((resolve, reject) => { child.stdout.once("data", () => resolve()); child.on("close", () => reject(new Error("the holder ended without the lock"))); });
  });
  const answer = await f.g.run(TOOL, title);
  t.diagnostic("the answer: " + JSON.stringify(answer) + " waits: " + [...new Set(seen.filter((n) => n.endsWith("-lock-wait")))].join(","));
  assert.ok(seen.some((n) => n.endsWith("-lock-wait")), seen.join(","));
  assert.deepEqual([answer.status, answer.coreStatus, answer.reason, answer.mayHaveCommitted, answer.detail, answer.nextStep, answer.outcome],
    ["REFUSED", "NOT_ADMITTED", "GATEWAY_UNAVAILABLE", undefined, "This run did not dispatch the call. A declaration may already be recorded.", undefined, undefined], JSON.stringify(answer));
  await holder.gone;
  assert.equal(f.sent(), 0);
  setH2AwaitHook(undefined);
  assert.equal((await f.g.run(TOOL, title)).status, "FORWARDED", "the same call, made again");
});

test("an owner's write between the admission's preparation and its write: the refusal says that this run did not send the call, with no advice", async (t) => {
  const f = await fixture(t);
  let wrote = false;
  setH2AwaitHook((name) => (name === "staged/commit-invoke" && !wrote ? (wrote = true, f.owner.createRole({ id: "another-writer" })) : undefined));
  const answer = await f.g.run(TOOL, title);
  assert.ok(wrote);
  t.diagnostic("the answer: " + JSON.stringify(answer));
  assert.deepEqual([answer.status, answer.coreStatus, answer.reason, answer.mayHaveCommitted, answer.detail, answer.nextStep, answer.outcome],
    ["REFUSED", "NOT_ADMITTED", "GATEWAY_UNAVAILABLE", undefined, "This run did not dispatch the call. A declaration may already be recorded.", undefined, undefined], JSON.stringify(answer));
  assert.equal(f.sent(), 0);
  setH2AwaitHook(undefined);
  assert.equal((await f.g.run(TOOL, title)).status, "FORWARDED", "the same call, made again");
});

test("the words by Core's answer: only for a first non-admission; a retry, an admission that may be written and every other cause get none", () => {
  const BUSY = { status: "UNAVAILABLE", admissionMayHavePersisted: false }, CONFLICT = { status: "NOT_ADMITTED", result: { status: "CONFLICT" } };
  const JOB = "Check the status of this job. If it is safe to retry, run the same job again. Do not create another job.";
  assert.deepEqual(notAdmittedWords(CONFLICT, true, "per-call"), { reason: "HISTORY_CONFLICT", detail: "The history changed before admission. This run did not dispatch the call.", nextStep: "Make the call again." });
  assert.deepEqual(notAdmittedWords(CONFLICT, true, "exactly-once"), { reason: "HISTORY_CONFLICT", detail: "The history changed before admission. This run did not dispatch the call.", nextStep: JOB });
  assert.deepEqual(notAdmittedWords(BUSY, true, "per-call"), { reason: "GATEWAY_UNAVAILABLE", detail: "This run did not dispatch the call. A declaration may already be recorded." });
  assert.deepEqual(notAdmittedWords(BUSY, true, "exactly-once"), { reason: "GATEWAY_UNAVAILABLE", detail: "This run did not dispatch the call. A declaration may already be recorded.", nextStep: JOB });
  // The retry path (an earlier admission may exist) answers with the same shape as BUSY: no words, no advice.
  for (const mode of ["per-call", "exactly-once"]) for (const again of [BUSY, CONFLICT]) assert.deepEqual(notAdmittedWords(again, false, mode), {}, JSON.stringify(again));
  for (const other of [{ status: "UNAVAILABLE", admissionMayHavePersisted: true }, { status: "UNAVAILABLE" }, { status: "NOT_ADMITTED", result: { status: "RETRY" } }, { status: "NOT_ADMITTED", result: { status: "DENIED" } }, { status: "NOT_ADMITTED", result: { status: "INDETERMINATE" } }, { status: "INVALID_PREPARATION" }, undefined, null, "x"])
    assert.deepEqual(notAdmittedWords(other, true, "per-call"), {}, JSON.stringify(other));
});

test("an exactly-once job that is not admitted: the words for a job, and the job run again is admitted and sent once", async (t) => {
  const f = await fixture(t, { mode: "exactly-once" });
  let wrote = false;
  setH2AwaitHook((name) => (name === "staged/commit-invoke" && !wrote ? (wrote = true, f.owner.createRole({ id: "another-writer" })) : undefined));
  const first = await f.g.run(TOOL, title);
  assert.ok(wrote);
  t.diagnostic("the first answer: " + JSON.stringify(first));
  assert.deepEqual([first.status, first.coreStatus, first.reason, first.mayHaveCommitted, first.detail, first.nextStep, first.outcome],
    ["REFUSED", "NOT_ADMITTED", "GATEWAY_UNAVAILABLE", undefined, "This run did not dispatch the call. A declaration may already be recorded.", "Check the status of this job. If it is safe to retry, run the same job again. Do not create another job.", undefined], JSON.stringify(first));
  assert.equal(f.sent(), 0);
  setH2AwaitHook(undefined);
  const second = await f.g.run(TOOL, title);
  t.diagnostic("the second answer: " + JSON.stringify(second));
  assert.equal(second.operationId, first.operationId, "the same job");
  assert.equal(second.status, "RESPONSE_RETAINED", JSON.stringify(second));
  assert.equal(f.sent(), 1);
  const third = await f.g.run(TOOL, title);
  assert.equal(third.operationId, first.operationId);
  assert.equal(f.sent(), 1, "run once more, it is not sent again: " + JSON.stringify(third));
});

test("an exactly-once job that was admitted and sent, run again while the writer lock is kept past the bound: no advice, nothing said about the earlier run, not sent again", async (t) => {
  const f = await fixture(t, { mode: "exactly-once" });
  const first = await f.g.run(TOOL, title);
  assert.equal(first.status, "RESPONSE_RETAINED", JSON.stringify(first)); assert.equal(f.sent(), 1);
  const child = spawn(process.execPath, [HOLDER, f.config.historyFile, "7500"], { stdio: ["ignore", "pipe", "inherit"] });
  f.holders.push({ child, gone: new Promise((resolve) => child.on("close", resolve)) });
  await new Promise((resolve, reject) => { child.stdout.once("data", () => resolve()); child.on("close", () => reject(new Error("the holder ended without the lock"))); });
  const again = await f.g.run(TOOL, title);
  t.diagnostic("the answer of the run made again: " + JSON.stringify(again));
  const text = JSON.stringify(again);
  for (const words of ["This run did not dispatch the call", "Make the call again", "run the same job again", "The history changed before admission"]) assert.ok(!text.includes(words), words + " in " + text);
  assert.equal(f.sent(), 1);
});
