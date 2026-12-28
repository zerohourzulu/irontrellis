// A recorded call whose upstream server ends after its tool check, while the gateway still waits for a signature or for an anchor report:
// nothing can be written to that server, and the gateway knows it before it writes the file of the attempt. So there is no attempt, the answer
// says that nothing was sent, and a later run sends the call once. The contrast: a server that ends with the call in hand leaves the
// outcome unknown, and the job is never sent again. The anchored rows are in anchor-barrier.test.mjs.
// Build first: pnpm -r build.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { createGateway } from "../dist/gateway.js";
import { leavingUpstream } from "./support/leaving.mjs";
import { tracked } from "./support/tmp.mjs";

const JOB = "create_incident_ticket", ARGS = { title: "made once" };
async function fixture(t, options) {
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-upstream-gone-"))), f = await setup(join(root, "case"), options), gateways = [];
  t.after(async () => { for (const g of gateways) await g.close(); rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const dir = join(root, "case"), server = leavingUpstream(root, f.config.upstreams, "tickets");
  // The session's signature waits until the server has ended, as a slow signing service would.
  const signHash = async (...args) => { if (server.leaves()) await server.ended(); return f.local.signHash(...args); };
  return {
    ...f, dir, server,
    calls: () => (existsSync(join(dir, "tickets.calls.jsonl")) ? readFileSync(join(dir, "tickets.calls.jsonl"), "utf8").trim().split("\n").length : 0),
    attempts: () => readdirSync(f.config.storage).filter((name) => name.endsWith(".attempt.json")).length,
    admissions: () => openHistoryStore(f.local.historyFile).state().intentAdmissions.size,
    async open() { const g = await createGateway({ ...f.config, upstreams: server.upstreams, local: { ...f.local, signHash } }); gateways.push(g); return g; },
  };
}

for (const [label, options, sent] of [
  ["an exactly-once job", {}, "RESPONSE_RETAINED"],
  ["a recorded per-call call", { mode: "per-call", recordCalls: true }, "FORWARDED"],
]) test(`${label}: the server ends before the admission is signed: nothing is recorded or sent, and the next run sends it once`, async (t) => {
  const f = await fixture(t, options), g = await f.open();
  f.server.leave();
  const answer = await g.run(JOB, ARGS), text = JSON.stringify(answer);
  assert.deepEqual([answer.status, answer.reason, answer.outcome, answer.mayHaveCommitted], ["REFUSED", "UPSTREAM_UNAVAILABLE", "Nothing was dispatched.", false], text);
  assert.deepEqual([f.calls(), f.attempts(), f.admissions()], [0, 0, 0], text);
  f.server.stay();
  const next = await g.run(JOB, ARGS);
  assert.equal(next.status, sent, JSON.stringify(next));
  assert.deepEqual([f.calls(), f.attempts(), f.admissions()], [1, 1, 1]);
});

for (const [label, options, sent] of [
  ["an exactly-once job", {}, "RESPONSE_RETAINED"],
  ["a recorded per-call call", { mode: "per-call", recordCalls: true }, "FORWARDED"],
]) test(`${label}: the server ends before the admission is signed, and a program it started still holds its output: nothing is recorded or sent, and a later run sends it once`, async (t) => {
  const f = await fixture(t, options), g = await f.open();
  f.server.leave("held");
  const answer = await g.run(JOB, ARGS), text = JSON.stringify(answer);
  assert.deepEqual([answer.status, answer.reason, answer.outcome, answer.mayHaveCommitted], ["REFUSED", "UPSTREAM_UNAVAILABLE", "Nothing was dispatched.", false], text);
  assert.deepEqual([f.calls(), f.attempts(), f.admissions()], [0, 0, 0], text);
  f.server.stay();
  // While that program holds the output the connection stays, and a run is refused with nothing sent; once it has ended, the server is started again.
  const held = await g.run(JOB, ARGS);
  assert.deepEqual([held.status, held.mayHaveCommitted, f.calls(), f.attempts(), f.admissions()], ["REFUSED", false, 0, 0, 0], JSON.stringify(held));
  f.server.release(); await new Promise((resolve) => setTimeout(resolve, 1000));
  const next = await g.run(JOB, ARGS);
  assert.equal(next.status, sent, JSON.stringify(next));
  assert.deepEqual([f.calls(), f.attempts(), f.admissions()], [1, 1, 1]);
});

test("an answer that is still on its way when the server's program has ended is taken and kept", async (t) => {
  const f = await fixture(t), g = await f.open();
  f.server.leave("answer");
  const answer = await g.run(JOB, ARGS);
  await f.server.ended();
  assert.equal(answer.status, "RESPONSE_RETAINED", JSON.stringify(answer));
  assert.deepEqual([f.calls(), f.attempts(), f.admissions()], [1, 1, 1]);
});

test("contrast: the server ends with the call in hand: the outcome is unknown, and no later run sends the job", async (t) => {
  const f = await fixture(t), g = await f.open();
  writeFileSync(join(f.dir, "tickets.control.json"), JSON.stringify({ crash: true }), { mode: 0o600 });
  const answer = await g.run(JOB, ARGS);
  assert.equal(answer.status, "OUTCOME_UNKNOWN", JSON.stringify(answer));
  assert.deepEqual([f.calls(), f.attempts()], [1, 1]);
  writeFileSync(join(f.dir, "tickets.control.json"), "{}", { mode: 0o600 });
  assert.equal((await g.run(JOB, ARGS)).status, "OUTCOME_UNKNOWN");
  await g.close();
  assert.equal((await (await f.open()).run(JOB, ARGS)).status, "OUTCOME_UNKNOWN");
  assert.equal(f.calls(), 1, "sent once");
});
