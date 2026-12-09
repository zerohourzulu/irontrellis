// GATEWAY-RATE-01, dispatch side (Coordinator assignment, 10 Nov 2026). The upstream frame rate counts frames from the
// upstream in one window per gateway per upstream id, kept across reconnects; a request takes its reply's slot before it is
// written. So (1) a call over the rate is refused before anything is recorded or sent (UPSTREAM_RATE_LIMIT, retryAfterSeconds),
// (2) a connection closed by an upstream flood with a call in flight gives OUTCOME_UNKNOWN that names the limit, (3) a
// reconnect does not reset the window, and (4) a notice appears only where an attempt leaves the outcome uncertain, worded
// for the gateway's path. The clock is the window's own (UPSTREAM_RATE.frameClock), frozen unless a test moves it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { setup } from "./fixtures.mjs";
import { createGateway, ATTEMPT_PRESENT_NOTICE, PER_CALL_UNKNOWN_NOTICE, UNRECORDED_UNKNOWN_NOTICE, RATE_LIMIT_AFTER_DISPATCH, RATE_LIMIT_BEFORE_DISPATCH } from "../dist/gateway.js";
import { tracked } from "./support/tmp.mjs";

const { UPSTREAM_RATE } = await import("#test-seams");
let clock = 1_000_000;

async function fixture(t, { maxFrames, mode = "per-call", recordCalls = true } = {}) {
  for (const k of Object.keys(UPSTREAM_RATE)) delete UPSTREAM_RATE[k];
  Object.assign(UPSTREAM_RATE, { maxFrames, windowMs: 60_000, frameClock: () => clock });
  const root = tracked(mkdtempSync(join(tmpdir(), "irontrellis-rate-dispatch-")));
  const f = await setup(join(root, "case"), mode === "per-call" ? { mode, ...(recordCalls ? { recordCalls: true } : {}) } : {}), gateways = [];
  t.after(async () => {
    for (const g of gateways) await g.close();
    for (const k of Object.keys(UPSTREAM_RATE)) delete UPSTREAM_RATE[k];
    rmSync(root, { recursive: true, force: true, maxRetries: 10 });
  });
  const dir = join(root, "case");
  return {
    ...f, dir,
    tickets: () => (existsSync(join(dir, "tickets.calls.jsonl")) ? readFileSync(join(dir, "tickets.calls.jsonl"), "utf8").trim().split("\n").length : 0),
    events: () => openHistoryStore(f.config.historyFile).state().events.length,
    control: (c) => writeFileSync(join(dir, "tickets.control.json"), JSON.stringify(c), { mode: 0o600 }),
    async open() { const g = await createGateway({ ...f.config, local: f.local }); gateways.push(g); return g; },
  };
}
// Frames per recorded per-call call on one connection: tools/list (verify) and tools/call; the first call also initialize.
// So the first call takes 3 slots and each later one 2.

test("(1) a call over the frame rate is refused before its admission: nothing recorded, nothing sent; the boundary is exact", async (t) => {
  clock = 1_000_000;
  const f = await fixture(t, { maxFrames: 4 }), g = await f.open();
  assert.equal((await g.run("create_incident_ticket", { title: "one" })).status, "FORWARDED");
  const events = f.events(), tickets = f.tickets();
  const r = await g.run("create_incident_ticket", { title: "two" });
  assert.deepEqual(r, { status: "REFUSED", reason: "UPSTREAM_RATE_LIMIT", mayHaveCommitted: false, dispatchPerformed: false, retryAfterSeconds: 60, notice: RATE_LIMIT_BEFORE_DISPATCH });
  assert.equal(f.events(), events, "no declaration or admission was recorded");
  assert.equal(f.tickets(), tickets, "the upstream received nothing");
  clock += 60_000;
  assert.equal((await g.run("create_incident_ticket", { title: "three" })).status, "FORWARDED", "the slots age out and calls resume");
});

test("(1, contrast) one more slot and the same second call is forwarded", async (t) => {
  clock = 1_000_000;
  const f = await fixture(t, { maxFrames: 5 }), g = await f.open();
  assert.equal((await g.run("create_incident_ticket", { title: "one" })).status, "FORWARDED");
  assert.equal((await g.run("create_incident_ticket", { title: "two" })).status, "FORWARDED");
  assert.equal(f.tickets(), 2);
});

test("(2) an upstream flood with a call in flight closes the connection: OUTCOME_UNKNOWN naming the limit, per path", async (t) => {
  clock = 1_000_000;
  const f = await fixture(t, { maxFrames: 8 }), g = await f.open();
  f.control({ flood: 10 });
  const r = await g.run("create_incident_ticket", { title: "flooded" });
  assert.equal(r.status, "OUTCOME_UNKNOWN");
  assert.equal(r.reason, "UPSTREAM_RATE_LIMIT");
  assert.equal(r.notice, RATE_LIMIT_AFTER_DISPATCH + PER_CALL_UNKNOWN_NOTICE);
  assert.equal(f.tickets(), 1, "the upstream acted: the outcome is unknown, not refused");
});

test("(2, unrecorded per-call) the same flood gives OUTCOME_UNKNOWN (recorded: false), never a refusal", async (t) => {
  clock = 1_000_000;
  const f = await fixture(t, { maxFrames: 8, recordCalls: false }), g = await f.open();
  f.control({ flood: 10 });
  const r = await g.run("create_incident_ticket", { title: "flooded" });
  assert.equal(r.status, "OUTCOME_UNKNOWN");
  assert.equal(r.reason, "UPSTREAM_RATE_LIMIT");
  assert.equal(r.recorded, false);
  assert.equal(r.notice, RATE_LIMIT_AFTER_DISPATCH + UNRECORDED_UNKNOWN_NOTICE, "no inspect step: nothing was recorded");
  assert.equal(f.tickets(), 1);
});

test("(3) a reconnect does not reset the window: the next call is refused before dispatch until the slots age out", async (t) => {
  clock = 1_000_000;
  const f = await fixture(t, { maxFrames: 8 }), g = await f.open();
  f.control({ flood: 10 });
  assert.equal((await g.run("create_incident_ticket", { title: "flooded" })).status, "OUTCOME_UNKNOWN");
  f.control({});
  const events = f.events();
  const r = await g.run("create_incident_ticket", { title: "after" });
  assert.equal(r.status, "REFUSED");
  assert.equal(r.reason, "UPSTREAM_RATE_LIMIT");
  assert.equal(r.dispatchPerformed, false);
  assert.equal(f.events(), events, "nothing recorded");
  assert.equal(f.tickets(), 1, "the reconnect sent nothing past the handshake refusal");
  clock += 60_000;
  assert.equal((await g.run("create_incident_ticket", { title: "later" })).status, "FORWARDED");
  assert.equal(f.tickets(), 2);
});

test("(4) a notice only where an attempt leaves the outcome uncertain, worded for the path (contrast: success has none)", async (t) => {
  clock = 1_000_000;
  const per = await fixture(t, { maxFrames: 1024 }), g = await per.open();
  const ok = await g.run("create_incident_ticket", { title: "fine" });
  assert.equal(ok.status, "FORWARDED");
  assert.equal(ok.notice, undefined, "a retained reply carries no attempt notice");
  per.control({ crash: true });
  const lost = await g.run("create_incident_ticket", { title: "lost" });
  assert.equal(lost.status, "OUTCOME_UNKNOWN");
  assert.equal(lost.notice, PER_CALL_UNKNOWN_NOTICE);
  assert.doesNotMatch(lost.notice, /exactly-once/, "the per-call path is never told to repeat a job");

  const job = await fixture(t, { maxFrames: 1024, mode: "exactly-once" }), j = await job.open();
  const done = await j.run("create_incident_ticket", { title: "fine" });
  assert.equal(done.status, "RESPONSE_RETAINED");
  assert.equal(done.notice, undefined);
  const job2 = await fixture(t, { maxFrames: 1024, mode: "exactly-once" }), j2 = await job2.open();
  job2.control({ crash: true });
  const unknown = await j2.run("create_incident_ticket", { title: "lost" });
  assert.equal(unknown.status, "OUTCOME_UNKNOWN");
  assert.equal(unknown.notice, ATTEMPT_PRESENT_NOTICE);
});
