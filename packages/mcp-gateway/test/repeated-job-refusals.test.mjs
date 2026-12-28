// A job that was admitted before may have acted already. When it is called again and the call is refused before the earlier attempt is
// looked at, the answer must not say that nothing was sent. For a caller who may not inspect the job, the answer must also be the same
// whether an attempt exists or not. The call stays refused for the same reason in every case.
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { dispatchPaths } from "../dist/dispatch-files.js";
import { createGateway, operationIdentity } from "../dist/gateway.js";
import { setup, HOUR } from "./fixtures.mjs";
import { tracked } from "./support/tmp.mjs";

const JOB = "create_incident_ticket", title = { title: "Investigate incident 42" }, NOTHING = /nothing was (sent|dispatched)/i;

/** Storage fails once, exactly where the attempt file would be made: the job is then admitted and never sent. */
async function withoutAttempt(path, run) {
  const open = fs.openSync;
  let failed = false;
  fs.openSync = function (name, flags, ...rest) {
    if (!failed && String(name) === path && typeof flags === "number" && (flags & fs.constants.O_EXCL) !== 0) {
      failed = true;
      throw Object.assign(new Error("injected storage failure"), { code: "EIO" });
    }
    return open(name, flags, ...rest);
  };
  syncBuiltinESMExports();
  try { await run(); } finally { fs.openSync = open; syncBuiltinESMExports(); }
  assert.equal(failed, true, "the failure was placed where the attempt file is made");
}

async function caseOf(t) {
  const f = await setup(join(tracked(mkdtempSync(join(tmpdir(), "repeated-job-"))), "case")), gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); f.owner.close(); });
  const calls = join(f.directory, "tickets.calls.jsonl");
  return { ...f,
    async open() { const g = await createGateway({ ...f.config, local: f.local }); gateways.push(g); return g; },
    tickets: () => (existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n").length : 0),
    inspectGrant: (id, expiresAt) => f.owner.grant({ id, to: "worker", actions: ["inspect-operation"], resources: ["queue:incident"], expiresAt }) };
}

const REASONS = { "invalid arguments": ["INVALID_ARGUMENTS"], "inspection withdrawn": ["INSPECTION_DENIED"], "inspection expired": ["INSPECTION_DENIED"],
  "evidence too large": ["INVALID_INPUT", "OUTPUT_LIMIT_EXCEEDED"], "evidence too large, after a restart": ["INVALID_INPUT", "OUTPUT_LIMIT_EXCEEDED"], "session ended": ["RUNTIME_NOT_CURRENT"],
  "gateway closed": ["GATEWAY_UNAVAILABLE"] };
const viaOf = (what) => (what === "invalid arguments" || what === "gateway closed" ? ["run"] : ["run", "status", "why"]);
const answers = new Map();

for (const earlier of ["reply lost", "complete", "never sent"]) test("earlier attempt " + earlier + ": a refused repeat does not say that nothing was sent", async (t) => {
  const f = await caseOf(t), sent = earlier === "never sent" ? 0 : 1;
  if (earlier === "reply lost") writeFileSync(join(f.directory, "tickets.control.json"), JSON.stringify({ crash: true }), { mode: 0o600 });
  let g = await f.open();
  const attempt = dispatchPaths(f.config.storage, operationIdentity(f.local.domain, f.config.operations.find((o) => o.name === JOB).businessKey)).attempt;
  if (earlier === "never sent") {
    await withoutAttempt(attempt, () => g.run(JOB, title));
    const store = openHistoryStore(f.local.historyFile);
    try { assert.equal(store.state().intentAdmissions.size, 1, "the job is admitted"); } finally { store.close(); }
  } else assert.equal((await g.run(JOB, title)).status, earlier === "complete" ? "RESPONSE_RETAINED" : "OUTCOME_UNKNOWN");
  assert.deepEqual([f.tickets(), existsSync(attempt)], [sent, sent === 1]);
  await g.close();
  g = await f.open();

  const seen = {}, ask = async (what, args = title) => { seen[what] = { run: await g.run(JOB, args), status: g.status(JOB), why: g.why(JOB) }; };
  await ask("invalid arguments", { heading: "x" });
  await f.owner.revoke("inspect");
  await ask("inspection withdrawn");
  const until = Date.now() + 4000;
  await f.inspectGrant("inspect-short", until);
  assert.notEqual(g.status(JOB).status, "REFUSED", "the short grant is in force");
  await new Promise((r) => setTimeout(r, Math.max(0, until - Date.now()) + 200));
  await ask("inspection expired");
  // The number of revoked grants whose evidence no longer fits depends on the length of the identifiers, so it is looked for.
  let revoked;
  for (let n = 1; n <= 60; n++) {
    await f.inspectGrant("inspect-" + n, Date.now() + HOUR);
    await f.owner.revoke("inspect-" + n);
    if ((await g.run(JOB, title)).reason !== "INSPECTION_DENIED") { revoked = n + 1; break; }
  }
  assert.ok(revoked !== undefined, "the evidence never became too large");
  t.diagnostic("too large after " + revoked + " revocations");
  await ask("evidence too large");
  await g.close();
  g = await f.open();
  await ask("evidence too large, after a restart");
  await f.owner.advanceEpoch({ agent: "worker", from: 1, to: 2 });
  await ask("session ended");
  await g.close();
  seen["gateway closed"] = { run: await g.run(JOB, title) };
  assert.equal(f.tickets(), sent, "no call went out in any of these cases");
  answers.set(earlier, seen);

  for (const [what, by] of Object.entries(seen)) for (const via of viaOf(what)) await t.test(what + ", " + via, () => {
    const answer = by[via], text = JSON.stringify(answer);
    assert.equal(answer.status, "REFUSED", text);
    assert.ok(REASONS[what].includes(answer.reason), text);
    assert.doesNotMatch(text, NOTHING);
    assert.equal(answer.mayHaveCommitted, true, text);
    assert.match(answer.nextStep, /^Do not repeat this call\. .*operator/, text);
  });
});

test("the refusals do not tell whether an attempt exists", async (t) => {
  assert.deepEqual([...answers.keys()], ["reply lost", "complete", "never sent"], "the three cases ran");
  for (const what of Object.keys(REASONS)) for (const via of viaOf(what)) await t.test(what + ", " + via, () => {
    const [lost, complete, never] = ["reply lost", "complete", "never sent"].map((k) => answers.get(k)[what][via]);
    assert.deepEqual(complete, lost);
    assert.deepEqual(never, lost);
  });
});

test("control: a job that was never admitted still answers that nothing was dispatched", async (t) => {
  const f = await caseOf(t), g = await f.open(), answer = await g.run(JOB, { heading: "x" });
  assert.deepEqual([answer.status, answer.reason, answer.mayHaveCommitted, answer.outcome, f.tickets()], ["REFUSED", "INVALID_ARGUMENTS", false, "Nothing was dispatched.", 0]);
});
