// 1.0.0-rc.3 (format 2.3, SCHEMA-2.3-01 item 2): REFUSALS_RATE_LIMITED's `cause` (RATE_LIMITED | COALESCED).
// Required and signed at 2.3; refused below it, where a count reads as RATE_LIMITED; an unknown literal is a schema error.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openLocalRuntime, openHistoryStore, replay, rateCountsOf, historyVersionSetOf } = core;
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { rateCountChallenge } = await import("../src/session-auth.ts");
const HOUR = 3_600_000;

async function setup(t, versionSet) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-count-cause-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), ...(versionSet === undefined ? {} : { versionSet }) };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  const bea = generateKeyPair("ed25519", "key:bea");
  await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: bea.credential, expiresAt: Date.now() + HOUR });
  const { versionSet: _v, ...runtimeConfig } = config;
  const rt = openLocalRuntime({ ...runtimeConfig, session: "session:bea", signHash: signHashWith(bea), witness: false });
  const state = () => openHistoryStore(config.historyFile, { inspect: true, witness: false }).state();
  return { owner, rt, state };
}
let n = 0;
const batch = () => {
  n += 1;
  return { batchId: `ratelimit:${n.toString(16).padStart(32, "0")}`, count: 3, firstAttemptAt: Date.now() - 2000, lastAttemptAt: Date.now() - 1000, merged: false, saturated: false };
};
const last = (f) => f.owner.exportHistory().at(-1);
const withData = (event, change) => ({ ...event, data: change({ ...event.data }) });
const replaced = (events, change) => [...events.slice(0, -1), withData(events.at(-1), change)];

test("2.3: a count signs its cause (default RATE_LIMITED, or COALESCED); the summary reports each window's cause", async (t) => {
  const f = await setup(t);
  assert.equal(historyVersionSetOf(f.state()), "2.4"); // the default; 2.4 keeps every 2.3 behavior
  await f.rt.recordRateCount({ actorId: "bea", batches: [batch()] });
  assert.equal(last(f).data.cause, "RATE_LIMITED");
  await f.rt.recordRateCount({ actorId: "bea", batches: [batch()], cause: "COALESCED" });
  assert.equal(last(f).data.cause, "COALESCED");
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
  const [summary] = rateCountsOf(f.state());
  assert.deepEqual(summary.windows.map((w) => w.cause).sort(), ["COALESCED", "RATE_LIMITED"]);
  await assert.rejects(f.rt.recordRateCount({ actorId: "bea", batches: [batch()], cause: "OTHER" }), (e) => e.code === "INVALID_INPUT");
});

test("2.3: a count without cause is refused in replay; a changed cause fails the signature; an unknown literal is a schema error", async (t) => {
  const f = await setup(t);
  await f.rt.recordRateCount({ actorId: "bea", batches: [batch()] });
  const events = f.owner.exportHistory();
  const missing = replay(replaced(events, ({ cause: _c, ...d }) => d));
  assert.equal(missing.status, "REJECTED");
  assert.match(missing.reason, /needs cause in a history of format-2 version set 2\.3/);
  const flipped = replay(replaced(events, (d) => ({ ...d, cause: "COALESCED" })));
  assert.equal(flipped.status, "REJECTED");
  assert.match(flipped.code, /AUTHORIZATION_INVALID/);
  const unknown = replay(replaced(events, (d) => ({ ...d, cause: "THROTTLED" })));
  assert.equal(unknown.code, "EVENT_DATA_INVALID");
  assert.match(unknown.reason, /data\.cause/);
});

test("2.2: the writer leaves cause out (RATE_LIMITED) and refuses COALESCED; replay refuses a count carrying cause; it reads as RATE_LIMITED", async (t) => {
  const f = await setup(t, "2.2");
  await f.rt.recordRateCount({ actorId: "bea", batches: [batch()] });
  assert.equal(Object.hasOwn(last(f).data, "cause"), false);
  await assert.rejects(f.rt.recordRateCount({ actorId: "bea", batches: [batch()], cause: "COALESCED" }), (e) => e.code === "INVALID_INPUT" && e.detail?.reason === "VERSION_SET");
  const events = f.owner.exportHistory();
  assert.equal(replay(events).status, "ACCEPTED");
  const withCause = replay(replaced(events, (d) => ({ ...d, cause: "RATE_LIMITED" })));
  assert.equal(withCause.status, "REJECTED");
  assert.match(withCause.reason, /cause needs a history of format-2 version set 2\.3/);
  const [summary] = rateCountsOf(f.state());
  assert.deepEqual(summary.windows.map((w) => w.cause), ["RATE_LIMITED"]);
  assert.equal(Object.hasOwn([...f.state().rateCountBatches.values()][0], "cause"), false, "a 2.2 state record (and state root) is unchanged");
});

test("the count challenge: cause is present only when in data, so a 2.2 count signs exactly as before", () => {
  const domain = createLocalDomain();
  const d = { actorId: "bea", signedBy: "SESSION", batches: [batch()], evaluationTime: 1, expectedHistoryHead: { hash: `0x${"11".repeat(32)}`, position: 0 }, runtimeSessionId: "s", credentialKeyId: "k", controlEpoch: 1 };
  const env = { id: "event:1", timestamp: 1 };
  const plain = rateCountChallenge(domain, d, env);
  assert.equal(Object.hasOwn(plain, "cause"), false);
  const { cause, ...rest } = rateCountChallenge(domain, { ...d, cause: "COALESCED" }, env);
  assert.equal(cause, "COALESCED");
  assert.deepEqual(rest, plain);
});
