// A-38.4 (SPEC r5.2 §10.1.1 item 9(d)), the Coordinator's ruling 20261122T092627Z item 2: the shared core's narrow projection of
// the refusal code for a session that is not current (SharedRecording.nonCurrentSessionCode, execution.ts). The gateway records
// it as connector.refusalCode; it must be the code the hook records for the same state (packages/hooks/src/hook.ts:263-300
// sessionStatus, :427-433 decideTool: the grants' DENY code when they deny, else the session's status code). Each state below
// is made by the owner; the projection is compared with the documented code and with the hook's rule read from the same history
// (owner.authorize and owner.runtimeSession, what the hook reads). The hook package's own test drives the hook's decideTool
// against this projection on one history (packages/hooks/test/hook.test.mjs, "A-38.4 refusal code").
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const { openGatewaySharedCore } = await import("../src/store.ts");

const SESSION_EXPIRES = 10_000, GRANT_EXPIRES = 20_000;
async function fixture(t) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-noncurrent-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const clock = { now: 100 };
  const config = { historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => clock.now, witness: false };
  const owner = await core.createLocalAttemptOwner(config);
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = generateKeyPair("ed25519", "noncurrent-test-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: SESSION_EXPIRES });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: GRANT_EXPIRES });
  const shared = await openGatewaySharedCore({ ...config, session: "session:1", signHash: signHashWith(pair) });
  t.after(() => shared.close().catch(() => {}));
  const code = (action = "read", resource = "incident:42") => shared.recording().nonCurrentSessionCode({ action, resource });
  // The hook's rule (hook.ts sessionStatus, then decideTool's `e.decision === "DENY" ? e.code : status.code`), read from the same
  // history through the owner API the hook reads it with.
  const hookRule = (action = "read", resource = "incident:42") => {
    const s = owner.runtimeSession("session:1"), at = clock.now;
    const expired = s.expiresAt !== undefined && at >= s.expiresAt, fenced = s.controlEpoch !== s.agentControlEpoch;
    const status = s.agentTerminated ? "SESSION_FENCED" : !expired && !fenced ? undefined : fenced ? "SESSION_FENCED" : "SESSION_EXPIRED";
    if (status === undefined) return undefined;
    const e = owner.authorize({ actor: "bea", action, resource }, { at }).evidence;
    return e.decision === "DENY" ? e.code : status;
  };
  const terminate = async () => {
    await owner.createAgent({ id: "successor" });
    await owner.declareSuccession({ id: "rule:bea", from: "bea", to: "successor", role: "reviewer" });
    await owner.terminate({ agent: "bea", succession: "rule:bea", role: "reviewer", tenure: "shift:1" });
  };
  return { owner, shared, clock, code, hookRule, terminate };
}

test("A-38.4 nonCurrentSessionCode: undefined for a current session (whatever the grants say); for a fenced session SESSION_FENCED, for an expired one SESSION_EXPIRED, for a terminated agent AGENT_INACTIVE (the grants' DENY code, which the hook records first); a request the grants deny gives the grants' code; each equals the hook's rule on the same history", async (t) => {
  const cases = {
    current: { make: async () => {}, read: undefined, write: undefined },
    fenced: { make: async (f) => { await f.owner.advanceEpoch({ agent: "bea", from: 1, to: 2 }); }, read: "SESSION_FENCED" },
    expired: { make: async (f) => { f.clock.now = SESSION_EXPIRES; }, read: "SESSION_EXPIRED" },
    terminated: { make: async (f) => { await f.terminate(); }, read: "AGENT_INACTIVE", write: "AGENT_INACTIVE" },
  };
  for (const [state, expected] of Object.entries(cases)) {
    const f = await fixture(t);
    f.clock.now = 200;
    await expected.make(f);
    const read = f.code("read"), write = f.code("write");
    assert.equal(read, expected.read, `${state}: read on incident:42 (granted)`);
    assert.equal(read, f.hookRule("read"), `${state}: the hook's rule for the granted request`);
    assert.equal(write, f.hookRule("write"), `${state}: the hook's rule for a request the grants deny`);
    if (state === "current") assert.equal(write, undefined, "a current session: no code, even for a request the grants deny");
    else {
      const denied = f.owner.authorize({ actor: "bea", action: "write", resource: "incident:42" }, { at: f.clock.now }).evidence;
      assert.equal(denied.decision, "DENY", `${state}: the grants deny write`);
      assert.equal(write, denied.code, `${state}: a request the grants deny is recorded with the grants' code (${denied.code})`);
      if (expected.write !== undefined) assert.equal(write, expected.write, state);
      assert.equal(typeof read, "string", `${state}: a code string, no state`);
    }
  }
});

test("A-38.4 nonCurrentSessionCode fails closed in the shared permission projection's order: a history head more than 300 s ahead of the clock is CLOCK_AHEAD_OF_READER and a smaller lag CLOCK_INVALID (thrown, before the session), and with the clock current again the fenced, expired session past its grant is recorded with the grants' code (EXPIRED) ahead of the session's", async (t) => {
  const f = await fixture(t);
  f.clock.now = 1_000_000;
  await f.owner.advanceEpoch({ agent: "bea", from: 1, to: 2 });
  f.clock.now = 1_000_000 - 300_001;
  assert.throws(() => f.code(), (e) => e.code === "CLOCK_AHEAD_OF_READER");
  f.clock.now = 1_000_000 - 1;
  assert.throws(() => f.code(), (e) => e.code === "CLOCK_INVALID");
  f.clock.now = 1_000_001;
  assert.equal(f.code(), "EXPIRED", "the grant expired at 20,000: the grants' DENY code");
  assert.equal(f.code(), f.hookRule());
});

test("A-38.4 nonCurrentSessionCode is about the session only: a current session whose role tenure is closed answers undefined (the tenure refusal stays the caller's own); its input is exactly {action, resource}, identifiers, else INVALID_INPUT; after close it answers nothing", async (t) => {
  const f = await fixture(t);
  f.clock.now = 200;
  await f.owner.unappoint({ agent: "bea", role: "reviewer", tenure: "shift:1" });
  assert.equal(f.code(), undefined, "tenure closed, session current");
  const recording = f.shared.recording();
  for (const input of [{ action: "read" }, { action: "read", resource: "incident:42", role: "reviewer" }, { action: "", resource: "incident:42" }, { action: "read", resource: 42 }, null])
    assert.throws(() => recording.nonCurrentSessionCode(input), (e) => e.code === "INVALID_INPUT", JSON.stringify(input));
  await f.shared.close();
  assert.throws(() => recording.nonCurrentSessionCode({ action: "read", resource: "incident:42" }), (e) => e.code === "READ_UNAVAILABLE");
});

test("A-52.2: a session of a migrated prefix without an end date is not current: permission() refuses as a call does, and the refusal code is SESSION_EXPIRED (the grants allow)", async (t) => {
  const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
  const { openHistoryStore } = await import("../src/store.ts");
  const { loadOwnerKeyFile, signControlEvent } = await import("../src/signer.ts");
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-noncurrent-old-")));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const source = join(directory, "format1.jsonl"), historyFile = join(directory, "history.jsonl"), now = () => 1000;
  const old = { format: core.TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true }, pair = generateKeyPair("ed25519", "key:old");
  const writer = await core.createLocalAttemptOwner({ historyFile: source, domain: core.createLocalDomain(old), owner: "operations", controller: "operator", now, ...old });
  await writer.createAgent({ id: "bea" });
  await writer.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: GRANT_EXPIRES });
  writer.close();
  // The owner API asks for an end date in every format; a format-1 record may lack it, so the admission is signed and appended here.
  const signer = loadOwnerKeyFile(`${source}.owner-key.json`), format1 = openHistoryStore(source, { signer, witness: false, readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true });
  format1.append(await signControlEvent(signer, { id: "event:old", type: "RUNTIME_SESSION_ADMITTED", timestamp: 1000, data: { sessionId: "session:old", agentId: "bea", controllerId: "operator",
    controlEpoch: 1, credentialKeyId: "key:old", credentialScheme: pair.scheme, credentialPublicKey: pair.credential } }, format1.state().genesis.domain, format1.head(), "sha256"));
  format1.close();
  assert.deepEqual((await core.migrateHistory({ source, target: historyFile, now })).sessionsWithoutExpiry, ["session:old"]);
  const store = openHistoryStore(historyFile, { inspect: true, witness: false }), domain = store.state().genesis.domain;
  store.close();
  const shared = await openGatewaySharedCore({ historyFile, domain, owner: "operations", controller: "operator", now, witness: false, session: "session:old", signHash: signHashWith(pair) });
  t.after(() => shared.close().catch(() => {}));
  const request = { action: "read", resource: "incident:42" };
  const answer = await (async () => shared.permission(request))().then((p) => p.decision, (e) => e.code);
  assert.deepEqual([answer, shared.recording().nonCurrentSessionCode(request)], ["RUNTIME_NOT_CURRENT", "SESSION_EXPIRED"]);
});
