// 1.0.0-rc.3 (format 2.3, SCHEMA-2.3-01 item 1): REQUEST_REFUSED's optional host fields `hookEvent` and `hostCallId`.
// Accepted in 2.3, refused in replay below 2.3, signed when present and absent from the challenge otherwise, refused at
// the schema level when not an identifier; the recorder leaves out a field it can't record and still records the refusal.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openLocalSimulation, replay, historyVersionSetOf } = core;
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { refusalChallenge } = await import("../src/session-auth.ts");
const { openHistoryStore } = await import("../src/store.ts");

/** A deployment at `versionSet` (default 2.3): agent `bea`, session:1, a grant that does not cover `elsewhere`. */
async function setup(t, versionSet) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-hook-fields-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = 100;
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => tick, ...(versionSet === undefined ? {} : { versionSet }) };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  const pair = generateKeyPair("ed25519", "key:1");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 10_000_000 });
  const runtime = openLocalSimulation({ ...config, session: "session:1", signHash: signHashWith(pair) });
  const state = () => openHistoryStore(config.historyFile, { inspect: true, witness: false }).state();
  // Distinct resources so A-23 coalescing never folds two test refusals together.
  let n = 0;
  const request = () => ({ actorId: "bea", action: "read", resource: `elsewhere:${(n += 1)}`, claimedAt: 100 });
  return { owner, runtime, state, request, config, advance: (ms) => (tick += ms) };
}
const last = (f) => f.owner.exportHistory().at(-1);
const withData = (event, change) => ({ ...event, data: change({ ...event.data }) });

test("2.3: both host fields are recorded, signed and replay ACCEPTED; each one alone too", async (t) => {
  const f = await setup(t);
  assert.equal(historyVersionSetOf(f.state()), "2.4"); // the default; 2.4 keeps every 2.3 behavior
  const both = await f.runtime.recordRefusal({ request: f.request(), hookEvent: "PreToolUse", hostCallId: "toolu_01ABC" });
  assert.equal(typeof both.eventId, "string");
  assert.equal(both.hostFieldsOmitted, undefined);
  assert.equal(last(f).data.hookEvent, "PreToolUse");
  assert.equal(last(f).data.hostCallId, "toolu_01ABC");
  f.advance(61_000);
  await f.runtime.recordRefusal({ request: f.request(), hookEvent: "PreToolUse" });
  assert.equal(last(f).data.hookEvent, "PreToolUse");
  assert.equal(Object.hasOwn(last(f).data, "hostCallId"), false);
  f.advance(61_000);
  await f.runtime.recordRefusal({ request: f.request(), hostCallId: "call-7" });
  assert.equal(Object.hasOwn(last(f).data, "hookEvent"), false);
  assert.equal(last(f).data.hostCallId, "call-7");
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});

test("the signature covers the host fields: changing hostCallId (still a valid id) or dropping hookEvent fails replay", async (t) => {
  const f = await setup(t);
  await f.runtime.recordRefusal({ request: f.request(), hookEvent: "PreToolUse", hostCallId: "toolu_01ABC" });
  const events = f.owner.exportHistory();
  const changed = [...events.slice(0, -1), withData(events.at(-1), (d) => ({ ...d, hostCallId: "toolu_01XYZ" }))];
  const dropped = [...events.slice(0, -1), withData(events.at(-1), ({ hookEvent: _h, ...d }) => d)];
  for (const tampered of [changed, dropped]) {
    const result = replay(tampered);
    assert.equal(result.status, "REJECTED");
    assert.equal(result.position, events.length - 1);
    assert.match(result.code, /AUTHORIZATION_INVALID|EVENT_ID|HASH/);
  }
});

test("the challenge: a key is present only when in data (never null), so a refusal without them signs exactly as before", () => {
  const domain = createLocalDomain();
  const d = { refusalId: "r", refusalSource: "CORE", request: { actorId: "a", action: "x", resource: "y", claimedAt: 1 }, evaluationTime: 1,
    expectedHistoryHead: { hash: `0x${"11".repeat(32)}`, position: 0 }, decision: "DENY", code: "NO_GRANT", runtimeSessionId: "s", credentialKeyId: "k", controlEpoch: 1 };
  const env = { id: "event:1", timestamp: 1 };
  const plain = refusalChallenge(domain, d, env);
  assert.equal(Object.hasOwn(plain, "hookEvent"), false);
  assert.equal(Object.hasOwn(plain, "hostCallId"), false);
  const hooked = refusalChallenge(domain, { ...d, hookEvent: "PreToolUse", hostCallId: "c1" }, env);
  assert.equal(hooked.hookEvent, "PreToolUse");
  assert.equal(hooked.hostCallId, "c1");
  const { hookEvent: _a, hostCallId: _b, ...rest } = hooked;
  assert.deepEqual(rest, plain, "the fields add keys and change nothing else");
  assert.notEqual(core.hashCanonical(hooked, "sha256"), core.hashCanonical(plain, "sha256"));
});

test("2.2: the recorder leaves the fields out (HISTORY_BELOW_2_3) and records the refusal; replay refuses an event carrying one", async (t) => {
  const f = await setup(t, "2.2");
  assert.equal(historyVersionSetOf(f.state()), "2.2");
  const result = await f.runtime.recordRefusal({ request: f.request(), hookEvent: "PreToolUse", hostCallId: "toolu_01ABC" });
  assert.equal(typeof result.eventId, "string");
  assert.deepEqual(result.hostFieldsOmitted, [{ field: "hookEvent", reason: "HISTORY_BELOW_2_3" }, { field: "hostCallId", reason: "HISTORY_BELOW_2_3" }]);
  assert.equal(Object.hasOwn(last(f).data, "hookEvent"), false);
  assert.equal(Object.hasOwn(last(f).data, "hostCallId"), false);
  const events = f.owner.exportHistory();
  assert.equal(replay(events).status, "ACCEPTED", "the same refusal without the fields");
  for (const field of ["hookEvent", "hostCallId"]) {
    const result2 = replay([...events.slice(0, -1), withData(events.at(-1), (d) => ({ ...d, [field]: "x1" }))]);
    assert.equal(result2.status, "REJECTED");
    assert.equal(result2.position, events.length - 1);
    assert.match(result2.reason, /hookEvent\/hostCallId need a history of format-2 version set 2\.3/);
  }
});

test("schema: a host field that is not an identifier is refused at the schema level (data.hostCallId / data.hookEvent)", async (t) => {
  const f = await setup(t);
  await f.runtime.recordRefusal({ request: f.request(), hookEvent: "PreToolUse", hostCallId: "toolu_01ABC" });
  const events = f.owner.exportHistory();
  // The schema refuses each one; a 257-byte string trips the canonical identifier limit first (INVALID_INPUT).
  for (const [field, value, expected] of [["hostCallId", "bad\u0001id", "EVENT_DATA_INVALID"], ["hostCallId", "", "EVENT_DATA_INVALID"], ["hookEvent", 7, "EVENT_DATA_INVALID"], ["hookEvent", "x".repeat(257), "INVALID_INPUT"]]) {
    const result = replay([...events.slice(0, -1), withData(events.at(-1), (d) => ({ ...d, [field]: value }))]);
    assert.equal(result.status, "REJECTED", `${field}=${JSON.stringify(value).slice(0, 20)}`);
    assert.equal(result.code, expected);
    assert.match(result.reason, new RegExp(`data\\.${field}: must be an Identifier`));
  }
  // Still a closed record: an unknown neighbour is refused.
  const extra = replay([...events.slice(0, -1), withData(events.at(-1), (d) => ({ ...d, hostCallIds: ["a"] }))]);
  assert.equal(extra.code, "EVENT_DATA_INVALID");
  assert.match(extra.reason, /data\.hostCallIds: is not a declared field/);
});

test("the recorder: an invalid host id is left out (NOT_AN_IDENTIFIER), the refusal is still recorded, the valid one kept", async (t) => {
  const f = await setup(t);
  const result = await f.runtime.recordRefusal({ request: f.request(), hookEvent: "PreToolUse", hostCallId: "bad\u0001id" });
  assert.equal(typeof result.eventId, "string");
  assert.deepEqual(result.hostFieldsOmitted, [{ field: "hostCallId", reason: "NOT_AN_IDENTIFIER" }]);
  assert.equal(last(f).data.hookEvent, "PreToolUse");
  assert.equal(Object.hasOwn(last(f).data, "hostCallId"), false);
  f.advance(61_000);
  const both = await f.runtime.recordRefusal({ request: f.request(), hookEvent: "", hostCallId: 12 });
  assert.equal(typeof both.eventId, "string");
  assert.deepEqual(both.hostFieldsOmitted.map((o) => o.field), ["hookEvent", "hostCallId"]);
  assert.equal(replay(f.owner.exportHistory()).status, "ACCEPTED");
});
