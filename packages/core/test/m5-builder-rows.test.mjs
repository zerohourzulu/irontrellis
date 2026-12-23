// Builder rows for MR-580 (the corrected M5: names reserved for Hooks). The rule under test:
//   - names with a reserved prefix that are already in a history stay readable and usable (legacy);
//   - only NEW writes of reserved names are refused, and a generated ID that already exists is refused;
//   - open with the state snapshot, open without it, and verifyHistory give the same outcome.
// Each row named "mutation ..." fails when the one check it names is removed from the source (the proofs are recorded in
// M5B-BUILDER-ROWS-01-README.md). The two fixtures under fixtures/m5b were written through the owner API by the Core build
// at lane commit ab0ccc9, before the reservation (generator: m5b-legacy-fixture-gen.mjs, kept beside that README). The
// rc32-form fixture carries the NAMES rc.3.2 Hooks composed; it was not written by an rc.3.2 binary.
// The rows on a reserved controller and on migration follow Astra's M5d edition (MR-580 A3).
// The owner key is a test key from a fixed seed. It protects nothing.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const { hookCreationId, hookWriteFailure, legacyHookIdCount, validHookNames } = await import("../src/hook-record-ids.ts");
const { migrateRecorded } = await import("./helpers/migrate-recorded.mjs");

const tick = 1800000000000;
const seed = (n) => "0x" + n.toString(16).padStart(64, "0");
const O1 = core.keyPairFromPrivateKey("ed25519", "owner:1", seed(0x580)), O2 = core.keyPairFromPrivateKey("ed25519", "owner:2", seed(0x581));
const signer = () => signerFromKeyPair(O1);
const sha = (text) => createHash("sha256").update(text, "utf8").digest("hex");
const A = "a".repeat(128), B = "b".repeat(128), R = "r".repeat(128), P = "p".repeat(128);
const perm = { actions: ["read"], resources: ["repo"], expiresAt: tick + 5000 };
const grantIdOf = (agent, at) => "grant-sha256:" + sha(agent) + ":" + at;
const tenureIdOf = (role, number) => "tenure-sha256:" + sha(role) + ":" + number;

// The three exact refusals of the writer, and the owner API's own two.
const RESERVED = "reserved hook identifier";
const NEEDS_CORE = "reserved hook identifier requires Core generation";
const NEEDS_AGENT = "a generated hook grant needs an agent";
const EXISTS = "The generated hook identifier already exists in this history. No record was written.";
const writerRefusal = (position, reason) => (error) => {
  assert.equal(error.code, "TRANSITION_REJECTED");
  assert.equal(error.mayHaveCommitted, false);
  assert.equal(error.message, "event at position " + position + " rejected: $.data: " + reason);
  assert.deepEqual(error.detail, { position, code: "EVENT_DATA_INVALID" });
  return true;
};
const apiRefusal = (error) => {
  assert.equal(error.code, "INVALID_INPUT");
  assert.equal(error.mayHaveCommitted, false);
  return true;
};
const existsRefusal = (error) => {
  assert.equal(error.code, "TRANSITION_REJECTED");
  assert.equal(error.mayHaveCommitted, false);
  assert.equal(error.message, EXISTS);
  return true;
};

const newDir = () => tracked(mkdtempSync(join(tmpdir(), "m5b-")));
const fixture = (name) => JSON.parse(readFileSync(new URL("./fixtures/m5b/" + name + ".json", import.meta.url), "utf8"));
const eventsOf = (fx) => fx.files.history.trimEnd().split("\n").map((line) => JSON.parse(line).event);
const isSnapshotFile = (name) => name.endsWith(".state") || name.endsWith(".state.journal");
/** The fixture's files in a new directory, with or without the state snapshot and its journal. */
function place(fx, snapshot) {
  const dir = newDir();
  for (const [name, text] of Object.entries(fx.files)) {
    if (snapshot || !isSnapshotFile(name)) writeFileSync(join(dir, name), text, { flag: "wx", mode: 0o600 });
  }
  const historyFile = join(dir, "history");
  assert.equal(existsSync(core.snapshotPathFor(historyFile)), snapshot);
  return historyFile;
}
/** The on-disk files of a closed history as a fixture (key files left out: the tests sign with the seed key). */
function capture(historyFile, domain) {
  const dir = join(historyFile, ".."), files = {};
  for (const name of readdirSync(dir).sort()) if (!name.includes("key")) files[name] = readFileSync(join(dir, name), "utf8");
  return { domain, files };
}
const optionsFor = (historyFile, domain, extra = {}) => ({ historyFile, domain, owner: "o", controller: "c", now: () => tick, signer: signer(), ...extra });
const decision = (owner, actor) => owner.authorize({ actor, action: "read", resource: "repo" }, { at: tick }).evidence.decision;

/**
 * One history read six ways: the store, verifyHistory and the owner handle, each on its own copy with the snapshot and on
 * its own copy without it. Every reader must give the same outcome; the outcomes are returned for the caller's exact check.
 */
function readSixWays(fx, extra = {}) {
  const outcomes = [];
  for (const snapshot of [true, false]) {
    const mode = snapshot ? "with snapshot" : "without snapshot";
    {
      const store = core.openHistoryStore(place(fx, snapshot), { trust: "CHECKPOINT_RESUME", inspect: true });
      try {
        assert.equal(store.loadedBy(), snapshot ? "CHECKPOINT_RESUME" : "FULL_REPLAY");
        const head = store.head();
        outcomes.push({ reader: "store " + mode, ok: true, position: head.position, hash: head.hash, events: store.readAll() });
      } finally { store.close(); }
    }
    {
      const verified = core.verifyHistory(place(fx, snapshot));
      assert.deepEqual(verified.failures, []);
      outcomes.push({ reader: "verifyHistory " + mode, ok: verified.ok, position: verified.head.position, hash: verified.head.hash, events: eventsOf(fx) });
    }
    {
      const owner = core.openLocalOwner(optionsFor(place(fx, snapshot), fx.domain, extra));
      try {
        const events = owner.exportHistory();
        const last = core.replay(events);
        assert.equal(last.status, "ACCEPTED");
        outcomes.push({ reader: "owner " + mode, ok: true, position: last.state.head.position, hash: last.state.head.hash, events });
      } finally { owner.close(); }
    }
  }
  assert.equal(outcomes.length, 6);
  for (const outcome of outcomes) {
    assert.equal(outcome.ok, true, outcome.reader);
    assert.equal(outcome.position, outcomes[0].position, outcome.reader);
    assert.equal(outcome.hash, outcomes[0].hash, outcome.reader);
    assert.deepEqual(outcome.events, outcomes[0].events, outcome.reader);
  }
  return outcomes[0];
}

/** A raw control event through the public two-phase path (prepareControlEvent, one owner signature, submitControlEvent). With "id" the event carries that ID instead of the generated one, re-signed. */
async function raw(owner, domain, type, data, id, cosigners = []) {
  let prepared = await owner.prepareControlEvent({ type, data });
  if (id !== undefined) {
    const event = { ...prepared.event, id };
    const challengeHash = core.controlAuthorizationHash({
      domain, eventId: id, eventType: type, timestamp: event.timestamp,
      previousHead: { hash: prepared.previousHead.hash, position: prepared.previousHead.position }, effectHash: core.controlEffectHash(event, "sha256"),
    }, "sha256");
    prepared = { ...prepared, event, challengeHash };
  }
  const entries = [];
  for (const pair of [O1, ...cosigners]) entries.push(await core.authorizeControlEvent(signerFromKeyPair(pair), prepared));
  return owner.submitControlEvent(prepared, entries);
}
/** The write is refused exactly as "refusal" says, and the history is unchanged. */
async function refused(owner, write, refusal, label) {
  const before = owner.exportHistory();
  await assert.rejects(write(), refusal, label);
  assert.deepEqual(owner.exportHistory(), before, label);
}
/** A new history with agents A and B and role R. */
async function fresh(extra = {}) {
  const historyFile = join(newDir(), "history"), domain = core.createLocalDomain();
  const options = optionsFor(historyFile, domain, extra);
  const owner = await core.createLocalOwner(options);
  await owner.createAgent({ id: A });
  await owner.createAgent({ id: B });
  await owner.createRole({ id: R });
  return { owner, historyFile, domain, options, principal: options.owner };
}
const position = (owner) => owner.exportHistory().length;
const grantData = (principal, over = {}) => {
  const id = over.authorityId ?? grantIdOf(A, tick);
  return { grant: {
    authorityId: id, constraints: { actions: ["read"], expiresAt: tick + 5000, maxDelegationDepth: 0, quantitative: false, requiredIntersectionIds: [], resources: ["repo"] },
    granteeId: A, grantorId: principal, independent: true, kind: "PERMISSION", rootAuthorityId: id, ...over,
  } };
};
const tenureData = (principal, over = {}) => ({ agentId: A, roleId: R, roleTenureId: tenureIdOf(R, 1), tenureNumber: 1, principalId: principal, ...over });

// ---------------------------------------------------------------- a. parity of the three readers

test("a. parity, legacy names: a pre-reservation history with six reserved-prefix names reads the same with the snapshot, without it and in verifyHistory", () => {
  const fx = fixture("legacy-reserved"), events = eventsOf(fx);
  assert.equal(core.replay(events).status, "ACCEPTED");
  assert.equal(legacyHookIdCount(events), 6);
  const seen = readSixWays(fx);
  assert.equal(seen.position, 9);
  assert.deepEqual(seen.events, events);
});

test("a. parity, valid new history: generated and ordinary names written by this build read the same in all three readers", async () => {
  const { owner, historyFile, domain } = await fresh();
  let events;
  try {
    await owner.appoint({ agent: A, role: R, number: 1, hookTenure: true });
    await owner.grant({ ...perm, to: A, hookGrantAt: tick });
    await owner.grant({ ...perm, to: B, id: "grant:b:1" });
    events = owner.exportHistory();
  } finally { owner.close(); }
  assert.deepEqual(events.slice(-3).map((e) => e.id), [hookCreationId(tenureIdOf(R, 1)), hookCreationId(grantIdOf(A, tick)), events.at(-1).id]);
  assert.equal(legacyHookIdCount(events), 0);
  const seen = readSixWays(capture(historyFile, domain));
  assert.equal(seen.position, 7);
  assert.deepEqual(seen.events, events);
});

test("a. parity, forbidden new writes: each is refused the same way on a handle opened with the snapshot and on one opened without it, nothing reaches the file, and the readers still agree", async () => {
  const fx = fixture("legacy-reserved"), bytes = fx.files.history;
  const attempts = (owner) => [
    ["new agent, owner API", () => owner.createAgent({ id: "grant-sha256:new" }), apiRefusal],
    ["new role, owner API", () => owner.createRole({ id: "tenure-sha256:new" }), apiRefusal],
    ["new grant, owner API", () => owner.grant({ ...perm, to: A, id: "grant-sha256:mine2" }), apiRefusal],
    ["new tenure, owner API", () => owner.appoint({ agent: B, role: "tenure-sha256:role", tenure: "tenure-sha256:new", number: 1 }), apiRefusal],
    ["new agent, raw event", () => raw(owner, fx.domain, "AGENT_CREATED", { agentId: "grant-sha256:new", principalId: "o", controllerId: "c", initialControlEpoch: 1 }), writerRefusal(10, RESERVED)],
    ["new grant, raw event", () => raw(owner, fx.domain, "AUTHORITY_GRANTED", grantData("o", { authorityId: "grant-sha256:mine2" })), writerRefusal(10, RESERVED)],
    ["generated grant ID held by a legacy grant", () => owner.grant({ ...perm, to: A, hookGrantAt: tick }), existsRefusal],
    ["generated tenure ID held by a legacy tenure", () => owner.appoint({ agent: A, role: R, number: 1, hookTenure: true }), existsRefusal],
  ];
  const after = [];
  for (const snapshot of [true, false]) {
    const historyFile = place(fx, snapshot);
    const owner = core.openLocalOwner(optionsFor(historyFile, fx.domain));
    try {
      const list = attempts(owner);
      assert.equal(list.length, 8);
      for (const [label, write, refusal] of list) await refused(owner, write, refusal, label + (snapshot ? " (snapshot)" : " (no snapshot)"));
    } finally { owner.close(); }
    assert.equal(readFileSync(historyFile, "utf8"), bytes);
    after.push(capture(historyFile, fx.domain));
  }
  for (const copy of after) {
    const seen = readSixWays(copy);
    assert.equal(seen.position, 9);
    assert.deepEqual(seen.events, eventsOf(fx));
  }
});

test("a. import is a new write: the legacy history is refused at its first reserved name and leaves no history; the readers of the source are unaffected", () => {
  const fx = fixture("legacy-reserved"), events = eventsOf(fx);
  assert.equal(events[3].type, "AGENT_CREATED");
  assert.equal(events[3].data.agentId, "grant-sha256:agent");
  const target = join(newDir(), "history");
  assert.throws(() => core.createHistoryStore(target, events), (error) => {
    assert.equal(error.code, "EVENT_DATA_INVALID");
    assert.equal(error.message, "event at position 3 rejected: $.data: " + RESERVED);
    assert.deepEqual(error.detail, { position: 3, code: "EVENT_DATA_INVALID" });
    return true;
  });
  assert.equal(existsSync(target), false);
  assert.equal(core.replay(events).status, "ACCEPTED");
});

// ---------------------------------------------------------------- legacy names stay usable

for (const snapshot of [true, false]) {
  test("legacy names stay usable " + (snapshot ? "with" : "without") + " the snapshot: authorize, revoke by the recorded ID, new records that refer to them, and ordinary writes", async () => {
    const fx = fixture("legacy-reserved"), historyFile = place(fx, snapshot);
    const legacyAgent = "grant-sha256:agent", legacyRole = "tenure-sha256:role";
    const owner = core.openLocalOwner(optionsFor(historyFile, fx.domain));
    let events;
    try {
      assert.equal(owner.handover(A).tenures[0].tenureId, tenureIdOf(R, 1));
      assert.equal(decision(owner, A), "ALLOW");
      assert.equal((await owner.revoke("grant-sha256:mine")).head.position, 10);
      assert.equal(decision(owner, A), "ALLOW"); // the second legacy grant, named like a generated one
      assert.equal((await owner.revoke(grantIdOf(A, tick))).head.position, 11);
      assert.equal(decision(owner, A), "DENY");
      assert.equal(decision(owner, legacyAgent), "ALLOW");
      assert.equal((await owner.revoke("tenure-sha256:odd")).head.position, 12);
      assert.equal(decision(owner, legacyAgent), "DENY");
      // New records may name a legacy agent and a legacy role; their own new names are ordinary.
      assert.equal((await owner.grant({ ...perm, to: legacyAgent, id: "grant:new" })).head.position, 13);
      assert.equal(decision(owner, legacyAgent), "ALLOW");
      assert.equal((await owner.appoint({ agent: legacyAgent, role: legacyRole, tenure: "tenure:new", number: 1 })).head.position, 14);
      assert.equal(owner.handover(legacyAgent).tenures[0].tenureId, "tenure:new");
      assert.equal((await owner.createAgent({ id: "next" })).head.position, 15);
      // A revoked legacy grant still holds the generated name.
      await refused(owner, () => owner.grant({ ...perm, to: A, hookGrantAt: tick }), existsRefusal, "revoked legacy grant");
      events = owner.exportHistory();
    } finally { owner.close(); }
    assert.equal(events.length, 16);
    assert.equal(legacyHookIdCount(events), 6);
    const verified = core.verifyHistory(historyFile);
    assert.equal(verified.ok, true);
    assert.deepEqual(verified.failures, []);
    assert.equal(verified.head.position, 15);
    const seen = readSixWays(capture(historyFile, fx.domain));
    assert.equal(seen.position, 15);
    assert.deepEqual(seen.events, events);
  });
}

// ---------------------------------------------------------------- b. the names rc.3.2 Hooks composed

const RC32 = { rule: "rule:project", first: "tenure:project:1", second: "tenure:project:2", builderGrant: "grant:builder:" + tick, reviewerGrant: "grant:reviewer:" + tick };
async function writeRc32Form(owner) {
  await owner.createAgent({ id: "builder" });
  await owner.createAgent({ id: "reviewer" });
  await owner.createRole({ id: "project" });
  await owner.declareSuccession({ id: RC32.rule, from: "builder", to: "reviewer", role: "project" });
  await owner.appoint({ agent: "builder", role: "project", tenure: RC32.first, number: 1, succession: RC32.rule });
  await owner.grant({ ...perm, id: RC32.builderGrant, to: "builder" });
  await owner.grant({ ...perm, id: RC32.reviewerGrant, to: "reviewer" });
  const done = await owner.succeed({ id: "h1", rule: RC32.rule, fromAgent: "builder", fromTenure: RC32.first, toAgent: "reviewer", toTenure: RC32.second, role: "project", number: 2 });
  assert.equal(done.status, "HANDOVER_RECORDED");
}
/** Opens, verifies and accepts normal writes, on a copy with the snapshot and on a copy without it. */
async function rc32FormWorks(fx) {
  const events = eventsOf(fx);
  assert.equal(events.length, 12);
  assert.deepEqual(events.map((e) => e.type), ["DEPLOYMENT_INITIALIZED", "PRINCIPAL_CREATED", "AGENT_CREATED", "AGENT_CREATED", "ROLE_CREATED", "SUCCESSION_RULE_DECLARED",
    "AGENT_APPOINTED", "AUTHORITY_GRANTED", "AUTHORITY_GRANTED", "AGENT_TERMINATED", "ROLE_TRANSFERRED", "STATE_CHECKPOINT"]);
  assert.equal(events[6].data.roleTenureId, RC32.first);
  assert.equal(events[7].data.grant.authorityId, RC32.builderGrant);
  assert.equal(events[10].data.toRoleTenureId, RC32.second);
  assert.equal(legacyHookIdCount(events), 0);
  const seen = readSixWays(fx);
  assert.equal(seen.position, 11);
  assert.deepEqual(seen.events, events);
  for (const snapshot of [true, false]) {
    const historyFile = place(fx, snapshot);
    const owner = core.openLocalOwner(optionsFor(historyFile, fx.domain));
    let after;
    try {
      assert.equal(owner.handover("reviewer").tenures[0].tenureId, RC32.second);
      assert.equal(decision(owner, "reviewer"), "ALLOW");
      assert.equal((await owner.revoke(RC32.reviewerGrant)).head.position, 12);
      assert.equal(decision(owner, "reviewer"), "DENY");
      assert.equal((await owner.createAgent({ id: "next" })).head.position, 13);
      assert.equal((await owner.grant({ ...perm, id: "grant:next:" + (tick + 1), to: "next" })).head.position, 14);
      assert.equal(decision(owner, "next"), "ALLOW");
      after = owner.exportHistory();
    } finally { owner.close(); }
    assert.equal(after.length, 15);
    assert.deepEqual(after.slice(0, 12), events);
    const verified = core.verifyHistory(historyFile);
    assert.equal(verified.ok, true);
    assert.deepEqual(verified.failures, []);
    assert.equal(verified.head.position, 14);
    assert.equal(readSixWays(capture(historyFile, fx.domain)).position, 14);
  }
  // Importing it into a new store is a new write of ordinary names: accepted whole.
  const store = core.createHistoryStore(join(newDir(), "history"), events);
  try { assert.equal(store.head().position, 11); assert.deepEqual(store.readAll(), events); } finally { store.close(); }
}

test("b. rc.3.2-form history written before the reservation (tenure:<role>:<n>, grant:<agent>:<time>, a role handover) opens, verifies and accepts normal writes", async () => {
  await rc32FormWorks(fixture("rc32-form"));
});

test("b. rc.3.2-form history written by this build, handover included, opens, verifies and accepts normal writes", async () => {
  const historyFile = join(newDir(), "history"), domain = core.createLocalDomain();
  const owner = await core.createLocalOwner(optionsFor(historyFile, domain));
  try { await writeRc32Form(owner); } finally { owner.close(); }
  await rc32FormWorks(capture(historyFile, domain));
});

// ---------------------------------------------------------------- c. a real directory on disk

test("c. on disk: a history with its own key file is created, closed and reopened twice (with the snapshot, then without); generated names survive, and a revoked grant and an ended tenure still hold theirs", async () => {
  const dir = newDir(), historyFile = join(dir, "history");
  const options = { historyFile, domain: core.createLocalDomain(), owner: "o", controller: "c", now: () => tick }; // no signer: the key file on disk signs
  const grant = grantIdOf(A, tick), tenure = tenureIdOf(R, 1);
  let first;
  const owner = await core.createLocalOwner(options);
  try {
    await owner.createAgent({ id: A });
    await owner.createRole({ id: R });
    assert.equal((await owner.appoint({ agent: A, role: R, number: 1, hookTenure: true })).eventId, hookCreationId(tenure));
    assert.equal((await owner.grant({ ...perm, to: A, hookGrantAt: tick })).eventId, hookCreationId(grant));
    assert.equal(decision(owner, A), "ALLOW");
    first = owner.exportHistory();
  } finally { owner.close(); }
  assert.equal(first.length, 6);
  for (const name of ["history", "history.head", "history.state", "history.owner-key.json"]) assert.equal(statSync(join(dir, name)).isFile(), true, name);
  assert.equal(readFileSync(historyFile, "utf8").trimEnd().split("\n").length, 6);
  assert.deepEqual(readFileSync(historyFile, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line).event), first);
  assert.equal(core.verifyHistory(historyFile).ok, true);

  // Reopened from disk with the snapshot.
  assert.equal(existsSync(core.snapshotPathFor(historyFile)), true);
  let second;
  const reopened = core.openLocalOwner(options);
  try {
    assert.deepEqual(reopened.exportHistory(), first);
    assert.equal(reopened.handover(A).tenures[0].tenureId, tenure);
    assert.equal(decision(reopened, A), "ALLOW");
    assert.equal((await reopened.revoke(grant)).head.position, 6);
    assert.equal(decision(reopened, A), "DENY");
    assert.equal((await reopened.unappoint({ agent: A, role: R, tenure })).head.position, 7);
    await refused(reopened, () => reopened.grant({ ...perm, to: A, hookGrantAt: tick }), existsRefusal, "revoked grant, snapshot");
    await refused(reopened, () => reopened.appoint({ agent: A, role: R, number: 1, hookTenure: true }), existsRefusal, "ended tenure, snapshot");
    second = reopened.exportHistory();
  } finally { reopened.close(); }
  assert.equal(second.length, 8);
  assert.equal(core.verifyHistory(historyFile).ok, true);

  // Reopened from disk without the snapshot: the same refusals from a full replay, then new generated names.
  rmSync(core.snapshotPathFor(historyFile));
  rmSync(core.journalPathFor(historyFile), { force: true });
  assert.equal(existsSync(core.snapshotPathFor(historyFile)), false);
  let third;
  const replayed = core.openLocalOwner(options);
  try {
    assert.deepEqual(replayed.exportHistory(), second);
    await refused(replayed, () => replayed.grant({ ...perm, to: A, hookGrantAt: tick }), existsRefusal, "revoked grant, full replay");
    await refused(replayed, () => replayed.appoint({ agent: A, role: R, number: 1, hookTenure: true }), existsRefusal, "ended tenure, full replay");
    assert.equal((await replayed.grant({ ...perm, to: A, hookGrantAt: tick + 1 })).eventId, hookCreationId(grantIdOf(A, tick + 1)));
    assert.equal((await replayed.appoint({ agent: A, role: R, number: 2, hookTenure: true })).eventId, hookCreationId(tenureIdOf(R, 2)));
    assert.equal(decision(replayed, A), "ALLOW");
    third = replayed.exportHistory();
  } finally { replayed.close(); }
  assert.equal(third.length, 10);
  assert.equal(legacyHookIdCount(third), 0);
  const verified = core.verifyHistory(historyFile);
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.failures, []);
  assert.equal(verified.head.position, 9);
  assert.deepEqual(readFileSync(historyFile, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line).event), third);
});

// ---------------------------------------------------------------- the authorizer path (two owner signatures)

test("authorizer path: under a two-signature policy the generated grant and tenure are written through authorize, a repeat is refused, and a reserved name with both signatures is still refused", async () => {
  const historyFile = join(newDir(), "history"), domain = core.createLocalDomain();
  const common = optionsFor(historyFile, domain);
  const creator = await core.createLocalOwner({ ...common, coOwnerKeys: [{ keyId: O2.keyId, scheme: O2.scheme, credential: O2.credential }] });
  try {
    await creator.createAgent({ id: A });
    await creator.createRole({ id: R });
    await creator.rotateOwnerPolicy({ ownerPolicy: { threshold: 2 } });
    await refused(creator, () => creator.grant({ ...perm, to: A, hookGrantAt: tick }), (error) => {
      assert.equal(error.code, "CONTROL_AUTHORIZATION_INVALID");
      assert.deepEqual(error.detail, { required: 2, present: 1 });
      return true;
    }, "one signature");
  } finally { creator.close(); }
  let asked = 0;
  const owner = core.openLocalOwner({ ...common, authorize: async (prepared) => { asked += 1; return [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)]; } });
  let events;
  try {
    assert.equal((await owner.grant({ ...perm, to: A, hookGrantAt: tick })).eventId, hookCreationId(grantIdOf(A, tick)));
    assert.equal((await owner.appoint({ agent: A, role: R, number: 1, hookTenure: true })).eventId, hookCreationId(tenureIdOf(R, 1)));
    assert.equal(asked, 2);
    assert.equal(decision(owner, A), "ALLOW");
    await refused(owner, () => owner.grant({ ...perm, to: A, hookGrantAt: tick }), existsRefusal, "repeat");
    await refused(owner, () => owner.createAgent({ id: "grant-sha256:new" }), apiRefusal, "owner API");
    assert.equal(asked, 2);
    await refused(owner, () => raw(owner, domain, "AGENT_CREATED", { agentId: "grant-sha256:new", principalId: "o", controllerId: "c", initialControlEpoch: 1 }, undefined, [O2]), writerRefusal(7, RESERVED), "raw, two signatures");
    await refused(owner, () => raw(owner, domain, "AUTHORITY_GRANTED", grantData("o", { authorityId: grantIdOf(A, tick + 1) }), hookCreationId(grantIdOf(A, tick + 1)), [O2]), writerRefusal(7, NEEDS_CORE), "copied generated form, two signatures");
    assert.equal((await owner.revoke(grantIdOf(A, tick))).head.position, 7);
    assert.equal(asked, 3);
    assert.equal(decision(owner, A), "DENY");
    events = owner.exportHistory();
  } finally { owner.close(); }
  assert.equal(events.length, 8);
  assert.equal(legacyHookIdCount(events), 0);
  const verified = core.verifyHistory(historyFile);
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.failures, []);
  assert.equal(verified.head.position, 7);
});

// ---------------------------------------------------------------- d. mutation rows

test("mutation M01 (writer, ROLE_TRANSFERRED): a handover written as raw events is refused when the successor's tenure has a reserved prefix, and accepted with an ordinary one", async () => {
  const { owner, historyFile, domain } = await fresh();
  try {
    await owner.declareSuccession({ id: "rule", from: A, to: B, role: R });
    await owner.appoint({ agent: A, role: R, tenure: "t1", number: 1, succession: "rule" });
    await raw(owner, domain, "AGENT_TERMINATED", { agentId: A, principalId: "o", successionRuleId: "rule", roleId: R, roleTenureId: "t1" });
    const transfer = { roleId: R, fromAgentId: A, fromRoleTenureId: "t1", toAgentId: B, toTenureNumber: 2, principalId: "o", transferKind: "SUCCESSION", successionRuleId: "rule" };
    assert.equal(position(owner), 8);
    for (const toRoleTenureId of ["tenure-sha256:chosen", "grant-sha256:chosen"])
      await refused(owner, () => raw(owner, domain, "ROLE_TRANSFERRED", { ...transfer, toRoleTenureId }), writerRefusal(8, RESERVED), toRoleTenureId);
    assert.equal((await raw(owner, domain, "ROLE_TRANSFERRED", { ...transfer, toRoleTenureId: "t2" })).head.position, 8);
    assert.equal(owner.handover(B).tenures[0].tenureId, "t2");
  } finally { owner.close(); }
  assert.equal(core.verifyHistory(historyFile).ok, true);
});

test("mutation M02 (owner API, succession target): succeed refuses a reserved successor tenure before the retirement is written", async () => {
  const { owner, historyFile } = await fresh();
  const step = { id: "step", rule: "rule", fromAgent: A, fromTenure: "t1", toAgent: B, role: R, number: 2 };
  try {
    await owner.declareSuccession({ id: "rule", from: A, to: B, role: R });
    await owner.appoint({ agent: A, role: R, tenure: "t1", number: 1, succession: "rule" });
    assert.equal(position(owner), 7);
    for (const toTenure of ["tenure-sha256:chosen", "grant-sha256:chosen"]) {
      await refused(owner, () => owner.succeed({ ...step, toTenure }), apiRefusal, toTenure);
      assert.equal(owner.exportHistory().some((e) => e.type === "AGENT_TERMINATED"), false);
    }
    const done = await owner.succeed({ ...step, toTenure: "t2" });
    assert.equal(done.status, "HANDOVER_RECORDED");
    assert.equal(owner.exportHistory().find((e) => e.type === "ROLE_TRANSFERRED").data.toRoleTenureId, "t2");
  } finally { owner.close(); }
  assert.equal(core.verifyHistory(historyFile).ok, true);
});

for (const [tag, what, type, data, ordinary] of [
  ["M03", "principal", "PRINCIPAL_CREATED", (id) => ({ principalId: id }), "p2"],
  ["M04", "agent", "AGENT_CREATED", (id) => ({ agentId: id, principalId: "o", controllerId: "c", initialControlEpoch: 1 }), "n1"],
  ["M05", "controller", "AGENT_CREATED", (id) => ({ agentId: "n2", principalId: "o", controllerId: id, initialControlEpoch: 1 }), "c2"],
  ["M06", "role", "ROLE_CREATED", (id) => ({ roleId: id, principalId: "o", exclusive: true }), "role2"],
]) {
  test("mutation " + tag + " (writer, new " + what + " name): the raw event is refused with either reserved prefix and accepted with an ordinary name", async () => {
    const { owner, historyFile, domain } = await fresh();
    try {
      assert.equal(position(owner), 5);
      for (const id of ["grant-sha256:x", "tenure-sha256:x"])
        await refused(owner, () => raw(owner, domain, type, data(id)), writerRefusal(5, RESERVED), id);
      assert.equal((await raw(owner, domain, type, data(ordinary))).head.position, 5);
    } finally { owner.close(); }
    assert.equal(core.verifyHistory(historyFile).ok, true);
  });
}

// A reserved grant or tenure name passes the writer's name check only in the complete generated form. A raw event in that
// form is then refused for a different reason (NEEDS_CORE, row M07): so each row below changes ONE property of the complete
// form and expects the name check's own refusal (RESERVED). Removing that one condition turns the refusal into NEEDS_CORE.
test("mutation M07 (writer, generation is Core's): a raw grant and a raw appointment in the complete generated form, signed by the owner, are refused", async () => {
  const { owner, domain } = await fresh();
  try {
    await refused(owner, () => raw(owner, domain, "AUTHORITY_GRANTED", grantData("o"), hookCreationId(grantIdOf(A, tick))), writerRefusal(5, NEEDS_CORE), "grant");
    await refused(owner, () => raw(owner, domain, "AGENT_APPOINTED", tenureData("o"), hookCreationId(tenureIdOf(R, 1))), writerRefusal(5, NEEDS_CORE), "tenure");
    // The same two records through the owner's generating forms are written.
    assert.equal((await owner.grant({ ...perm, to: A, hookGrantAt: tick })).eventId, hookCreationId(grantIdOf(A, tick)));
    assert.equal((await owner.appoint({ agent: A, role: R, number: 1, hookTenure: true })).eventId, hookCreationId(tenureIdOf(R, 1)));
    const written = owner.exportHistory();
    assert.deepEqual(written[5].data.grant, grantData("o").grant);
    const { controlAuthorization, ...appointed } = written[6].data;
    assert.deepEqual(appointed, tenureData("o"));
  } finally { owner.close(); }
});

const otherGrant = grantIdOf(B, tick);
for (const [tag, what, over, id] of [
  ["M08", "event ID link", {}, null],
  ["M09", "root is the grant itself", { rootAuthorityId: "other" }],
  ["M10", "no parent", { parentAuthorityId: "par" }],
  ["M11", "independent", { independent: false }],
  ["M12", "digest of the grantee", { authorityId: otherGrant, rootAuthorityId: otherGrant }, hookCreationId(otherGrant)],
  ["M12", "suffix without a leading zero", { authorityId: "grant-sha256:" + sha(A) + ":05", rootAuthorityId: "grant-sha256:" + sha(A) + ":05" }, hookCreationId("grant-sha256:" + sha(A) + ":05")],
  ["M12", "suffix in plain decimal", { authorityId: "grant-sha256:" + sha(A) + ":1e3", rootAuthorityId: "grant-sha256:" + sha(A) + ":1e3" }, hookCreationId("grant-sha256:" + sha(A) + ":1e3")],
]) {
  test("mutation " + tag + " (writer, generated grant, " + what + "): the complete form with only this property changed is refused by the name check", async () => {
    const { owner, domain } = await fresh();
    try {
      const eventId = id === null ? undefined : id ?? hookCreationId(grantIdOf(A, tick));
      await refused(owner, () => raw(owner, domain, "AUTHORITY_GRANTED", grantData("o", over), eventId), writerRefusal(5, RESERVED), what);
    } finally { owner.close(); }
  });
}

test("mutation M13 (writer, generated grant, kind): no schema-valid event reaches this condition, so it is checked on the name check directly", async () => {
  const { owner, domain } = await fresh();
  try {
    // A prohibition cannot carry a grantee or a root, so the event is refused before the writer.
    await refused(owner, () => raw(owner, domain, "AUTHORITY_GRANTED", grantData("o", { kind: "PROHIBITION" }), hookCreationId(grantIdOf(A, tick))), (error) => {
      assert.equal(error.code, "INVALID_INPUT");
      assert.deepEqual(error.detail, { code: "EVENT_DATA_INVALID" });
      return true;
    }, "schema");
  } finally { owner.close(); }
  const id = hookCreationId(grantIdOf(A, tick));
  assert.equal(validHookNames("AUTHORITY_GRANTED", id, grantData("o")), true);
  assert.equal(validHookNames("AUTHORITY_GRANTED", id, grantData("o", { kind: "PROHIBITION" })), false);
});

for (const [tag, what, over, id] of [
  ["M14", "event ID link", {}, null],
  ["M15", "no succession rule", { successionRuleId: "rule" }],
  ["M16", "tenure number above 0", { roleTenureId: tenureIdOf(R, 0), tenureNumber: 0 }, hookCreationId(tenureIdOf(R, 0))],
  ["M17", "digest of the role", { roleTenureId: tenureIdOf("x", 1) }, hookCreationId(tenureIdOf("x", 1))],
  ["M17", "suffix is the tenure number", { tenureNumber: 2 }],
]) {
  test("mutation " + tag + " (writer, generated tenure, " + what + "): the complete form with only this property changed is refused by the name check", async () => {
    const { owner, domain } = await fresh();
    try {
      await owner.declareSuccession({ id: "rule", from: A, to: B, role: R });
      const eventId = id === null ? undefined : id ?? hookCreationId(tenureIdOf(R, 1));
      await refused(owner, () => raw(owner, domain, "AGENT_APPOINTED", tenureData("o", over), eventId), writerRefusal(6, RESERVED), what);
    } finally { owner.close(); }
  });
}

test("mutation M18 (writer, a generated grant needs an agent): the generating form is refused for a principal and for an unknown name; an ordinary grant to the same principal is written", async () => {
  const { owner, historyFile } = await fresh({ owner: P });
  try {
    assert.equal(position(owner), 5);
    await refused(owner, () => owner.grant({ ...perm, to: P, hookGrantAt: tick }), writerRefusal(5, NEEDS_AGENT), "principal");
    await refused(owner, () => owner.grant({ ...perm, to: "u".repeat(128), hookGrantAt: tick }), writerRefusal(5, NEEDS_AGENT), "unknown");
    assert.equal((await owner.grant({ ...perm, to: P, id: "grant:principal" })).head.position, 5);
    assert.equal((await owner.grant({ ...perm, to: A, hookGrantAt: tick })).eventId, hookCreationId(grantIdOf(A, tick)));
  } finally { owner.close(); }
  assert.equal(core.verifyHistory(historyFile).ok, true);
});

test("mutation M19 (owner API, a generated ID that exists): the repeat of a generated grant and of a generated tenure is refused before anything is signed", async () => {
  const { owner } = await fresh();
  try {
    await owner.grant({ ...perm, to: A, hookGrantAt: tick });
    await owner.appoint({ agent: A, role: R, number: 1, hookTenure: true });
    await refused(owner, () => owner.grant({ ...perm, to: A, hookGrantAt: tick }), existsRefusal, "grant");
    await refused(owner, () => owner.appoint({ agent: A, role: R, number: 1, hookTenure: true }), existsRefusal, "tenure");
    assert.equal((await owner.grant({ ...perm, to: A, hookGrantAt: tick + 1 })).head.position, 7);
  } finally { owner.close(); }
});

test("mutation M20 (owner API, new owner and controller names): creation refuses either reserved prefix and writes no file", async () => {
  for (const id of ["grant-sha256:x", "tenure-sha256:x"]) for (const field of ["owner", "controller"]) {
    const historyFile = join(newDir(), "history");
    await assert.rejects(core.createLocalOwner(optionsFor(historyFile, core.createLocalDomain(), { [field]: id })), apiRefusal, field + " " + id);
    assert.equal(existsSync(historyFile), false);
  }
});

test("mutation M21 (writer, second layer for a generated ID that exists): the owner API refuses first (M19), so the writer's own check is called directly on the replayed state of the legacy history", () => {
  const events = eventsOf(fixture("legacy-reserved")), replayed = core.replay(events);
  assert.equal(replayed.status, "ACCEPTED");
  const generated = (type, id, data) => hookWriteFailure(replayed.state, { type, id: hookCreationId(id), data }, true);
  // Held by a legacy grant and by a legacy tenure of the same spelling.
  assert.equal(generated("AUTHORITY_GRANTED", grantIdOf(A, tick), grantData("o")), "generated hook identifier already exists in this history");
  assert.equal(generated("AGENT_APPOINTED", tenureIdOf(R, 1), tenureData("o")), "generated hook identifier already exists in this history");
  // Free names pass; without Core's generation mark the same events are refused.
  const free = grantData("o", { authorityId: grantIdOf(A, tick + 1), rootAuthorityId: grantIdOf(A, tick + 1) });
  assert.equal(generated("AUTHORITY_GRANTED", grantIdOf(A, tick + 1), free), undefined);
  assert.equal(generated("AGENT_APPOINTED", tenureIdOf(R, 2), tenureData("o", { roleTenureId: tenureIdOf(R, 2), tenureNumber: 2 })), undefined);
  assert.equal(hookWriteFailure(replayed.state, { type: "AUTHORITY_GRANTED", id: hookCreationId(grantIdOf(A, tick + 1)), data: free }, false), NEEDS_CORE);
});

// ---------------------------------------------------------------- M5d: a legacy controller, and migration

const LEGACY_OWNER = { owner: "grant-sha256:owner", controller: "tenure-sha256:controller" };
const agentData = (agentId, principalId, controllerId) => ({ agentId, principalId, controllerId, initialControlEpoch: 1 });

for (const snapshot of [true, false]) {
  test("mutation M22 and M23 (writer, a recorded legacy controller) " + (snapshot ? "with" : "without") + " the snapshot: a history whose owner and controller have reserved prefixes still creates agents; the controller is no reference for another principal, and another reserved controller is new", async () => {
    const fx = fixture("legacy-owner-controller"), historyFile = place(fx, snapshot);
    assert.equal(legacyHookIdCount(eventsOf(fx)), 2);
    const owner = core.openLocalOwner(optionsFor(historyFile, fx.domain, LEGACY_OWNER));
    let events;
    try {
      assert.equal(position(owner), 4);
      assert.equal(decision(owner, "first"), "ALLOW");
      assert.equal((await owner.createAgent({ id: "second" })).head.position, 4);
      assert.equal(owner.exportHistory()[4].data.controllerId, LEGACY_OWNER.controller);
      assert.equal((await owner.createRole({ id: "role" })).head.position, 5);
      assert.equal((await owner.grant({ ...perm, id: "grant:second", to: "second" })).head.position, 6);
      assert.equal(decision(owner, "second"), "ALLOW");
      await refused(owner, () => raw(owner, fx.domain, "AGENT_CREATED", agentData("n3", LEGACY_OWNER.owner, "tenure-sha256:other")), writerRefusal(7, RESERVED), "another reserved controller");
      await refused(owner, () => raw(owner, fx.domain, "AGENT_CREATED", agentData("grant-sha256:n", LEGACY_OWNER.owner, LEGACY_OWNER.controller)), writerRefusal(7, RESERVED), "reserved agent name with the legacy controller");
      await refused(owner, () => raw(owner, fx.domain, "PRINCIPAL_CREATED", { principalId: "grant-sha256:p" }), writerRefusal(7, RESERVED), "new reserved principal");
      assert.equal((await raw(owner, fx.domain, "PRINCIPAL_CREATED", { principalId: "p2" })).head.position, 7);
      await refused(owner, () => raw(owner, fx.domain, "AGENT_CREATED", agentData("n4", "p2", LEGACY_OWNER.controller)), writerRefusal(8, RESERVED), "the legacy controller under another principal");
      assert.equal((await raw(owner, fx.domain, "AGENT_CREATED", agentData("n5", LEGACY_OWNER.owner, LEGACY_OWNER.controller))).head.position, 8);
      events = owner.exportHistory();
    } finally { owner.close(); }
    assert.equal(events.length, 9);
    assert.equal(legacyHookIdCount(events), 2);
    const verified = core.verifyHistory(historyFile);
    assert.equal(verified.ok, true);
    assert.deepEqual(verified.failures, []);
    assert.equal(verified.head.position, 8);
    const seen = readSixWays(capture(historyFile, fx.domain), LEGACY_OWNER);
    assert.equal(seen.position, 8);
    assert.deepEqual(seen.events, events);
  });
}

test("M5d limit, stated exactly: a reserved controller that no agent records yet is a NEW name, so the first agent under it is refused by the writer; other writes go through, and the history stays readable", async () => {
  const fx = fixture("legacy-controller-unrecorded"), historyFile = place(fx, true);
  assert.equal(legacyHookIdCount(eventsOf(fx)), 1);
  assert.equal(readSixWays(fx, LEGACY_OWNER).position, 2);
  const owner = core.openLocalOwner(optionsFor(historyFile, fx.domain, LEGACY_OWNER));
  try {
    await refused(owner, () => owner.createAgent({ id: "first" }), writerRefusal(3, RESERVED), "first agent");
    assert.equal((await owner.createRole({ id: "role2" })).head.position, 3);
    await refused(owner, () => owner.createAgent({ id: "first" }), writerRefusal(4, RESERVED), "first agent, again");
  } finally { owner.close(); }
  assert.equal(core.verifyHistory(historyFile).ok, true);
});

test("mutation M24 (migration is not an import): a legacy-format source with a reserved grant name migrates to format 2 whole; the source bytes are unchanged; importing the migrated events into a new store is still refused at that name", async () => {
  const fx = fixture("legacy02-source"), dir = newDir();
  for (const [name, text] of Object.entries(fx.files)) writeFileSync(join(dir, name), text, { flag: "wx", mode: 0o600 });
  const source = join(dir, "legacy.jsonl"), target = join(dir, "target.jsonl"), before = readFileSync(source, "utf8");
  assert.equal(before, fx.files["legacy.jsonl"]);
  const result = await migrateRecorded({ source, target, now: () => 5000, signer: signer(), nextKey: false });
  assert.equal(result.phase, "FENCED");
  assert.equal(result.sourceHead.position, 12);
  assert.equal(readFileSync(source, "utf8"), before);
  const verified = core.verifyHistory(target);
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.failures, []);
  assert.equal(verified.head.position, result.targetHead.position);
  const heads = [];
  let events;
  for (const snapshot of [true, false]) {
    if (!snapshot) { rmSync(core.snapshotPathFor(target)); rmSync(core.journalPathFor(target), { force: true }); }
    const store = core.openHistoryStore(target, { trust: "CHECKPOINT_RESUME", inspect: true });
    try {
      assert.equal(store.loadedBy(), snapshot ? "CHECKPOINT_RESUME" : "FULL_REPLAY");
      heads.push({ position: store.head().position, hash: store.head().hash });
      events = store.readAll();
    } finally { store.close(); }
  }
  assert.deepEqual(heads[0], heads[1]);
  assert.equal(heads[0].position, result.targetHead.position);
  assert.equal(events[12].type, "AUTHORITY_GRANTED");
  assert.equal(events[12].data.grant.authorityId, "grant-sha256:progress-b");
  assert.equal(legacyHookIdCount(events), 1);
  const copy = join(newDir(), "history");
  assert.throws(() => core.createHistoryStore(copy, events), (error) => {
    assert.equal(error.code, "EVENT_DATA_INVALID");
    assert.equal(error.message, "event at position 12 rejected: $.data: " + RESERVED);
    assert.deepEqual(error.detail, { position: 12, code: "EVENT_DATA_INVALID" });
    return true;
  });
  assert.equal(existsSync(copy), false);
});

// ---------------------------------------------------------------- rows owed before H (FABLE-REVIEW-M5-02, finding 1)
// The proofs that each row fails when the code it guards is taken away are recorded in M5B-BUILDER-ROWS-02-README.md.

test("owed 1a, migrateHistory on a legacy source that holds a reserved name: the source migrates whole, the reserved name stays usable in the result (authorize, handover read, revoke by the recorded ID) with and without the snapshot, new reserved names are refused there, and a direct import of the result is still refused", async () => {
  const LEGACY = "grant-sha256:progress-b", AGENT = "b:first-look";
  const fx = fixture("legacy02-source"), dir = newDir();
  for (const [name, text] of Object.entries(fx.files)) writeFileSync(join(dir, name), text, { flag: "wx", mode: 0o600 });
  const source = join(dir, "legacy.jsonl"), target = join(dir, "target.jsonl"), before = readFileSync(source, "utf8");
  assert.equal(before.includes('"' + LEGACY + '"'), true); // the reserved name is in the source records
  // The source migrates: the M5b break was a refusal here (TRANSITION_REJECTED at the reserved name).
  const result = await migrateRecorded({ source, target, now: () => 5000, signer: signer() });
  assert.equal(result.phase, "FENCED");
  assert.deepEqual({ position: result.sourceHead.position, time: result.sourceHead.canonicalTime }, { position: 12, time: 12 });
  assert.deepEqual({ position: result.targetHead.position, time: result.targetHead.canonicalTime }, { position: 12, time: 12 });
  assert.equal(result.eventCount, 13);
  assert.equal(readFileSync(source, "utf8"), before);
  const checked = core.verifyHistory(target);
  assert.equal(checked.ok, true);
  assert.deepEqual(checked.failures, []);
  assert.deepEqual({ position: checked.head.position, hash: checked.head.hash }, { position: 12, hash: result.targetHead.hash });
  const store = core.openHistoryStore(target, { trust: "CHECKPOINT_RESUME", inspect: true });
  let migrated;
  try { assert.equal(store.loadedBy(), "CHECKPOINT_RESUME"); migrated = store.readAll(); } finally { store.close(); }
  assert.equal(migrated.length, 13);
  assert.equal(migrated[0].data.migratedFrom.position, 12);
  assert.deepEqual([migrated[12].type, migrated[12].data.grant.authorityId, migrated[12].data.grant.granteeId], ["AUTHORITY_GRANTED", LEGACY, AGENT]);
  assert.equal(legacyHookIdCount(migrated), 1);
  // A direct import of the result is a new write of the reserved name: refused there, and no file is left.
  const copy = join(newDir(), "history");
  assert.throws(() => core.createHistoryStore(copy, migrated), (error) => {
    assert.equal(error.code, "EVENT_DATA_INVALID");
    assert.equal(error.message, "event at position 12 rejected: $.data: " + RESERVED);
    assert.deepEqual(error.detail, { position: 12, code: "EVENT_DATA_INVALID" });
    return true;
  });
  assert.equal(existsSync(copy), false);

  // The reserved name stays usable in the migrated history. Each mode works on its own copy of the migrated files.
  const domain = migrated[0].data.domain;
  const request = { actor: AGENT, action: "record-review-progress", resource: "obligation:first-look" };
  const ends = [];
  for (const snapshot of [true, false]) {
    const mode = snapshot ? "with the snapshot" : "without the snapshot";
    const own = newDir(), historyFile = join(own, "target.jsonl");
    for (const name of readdirSync(dir)) {
      if (!name.startsWith("target.jsonl") || name.includes("key") || (!snapshot && isSnapshotFile(name))) continue;
      writeFileSync(join(own, name), readFileSync(join(dir, name)), { flag: "wx", mode: 0o600 });
    }
    assert.equal(existsSync(core.snapshotPathFor(historyFile)), snapshot, mode);
    const owner = core.openLocalOwner({ historyFile, domain, owner: "principal:first-look", controller: "controller:first-look", now: () => 600, signer: signer() });
    let events;
    try {
      assert.deepEqual(owner.exportHistory(), migrated, mode);
      assert.equal(owner.authorize(request, { at: 600 }).evidence.decision, "ALLOW", mode);
      assert.equal(owner.handover(AGENT).liveGrants.filter((grant) => grant.authorityId === LEGACY).length, 1, mode);
      await refused(owner, () => owner.grant({ actions: ["read"], resources: ["repo"], expiresAt: 900, to: AGENT, id: "grant-sha256:other" }), apiRefusal, "new reserved grant, owner API, " + mode);
      await refused(owner, () => raw(owner, domain, "AGENT_CREATED", agentData("grant-sha256:n", "principal:first-look", "controller:first-look")), writerRefusal(13, RESERVED), "new reserved agent, raw, " + mode);
      await refused(owner, () => raw(owner, domain, "PRINCIPAL_CREATED", { principalId: "grant-sha256:p" }), writerRefusal(13, RESERVED), "new reserved principal, raw, " + mode);
      assert.equal((await owner.grant({ actions: ["read"], resources: ["repo"], expiresAt: 900, to: AGENT, id: "grant:ordinary" })).head.position, 13, mode);
      assert.equal((await owner.revoke(LEGACY)).head.position, 14, mode);
      const denied = owner.authorize(request, { at: 600 }).evidence;
      assert.deepEqual([denied.decision, denied.code], ["DENY", "REVOKED"], mode);
      assert.equal(owner.handover(AGENT).liveGrants.filter((grant) => grant.authorityId === LEGACY).length, 0, mode);
      assert.equal(owner.authorize({ actor: AGENT, action: "read", resource: "repo" }, { at: 600 }).evidence.decision, "ALLOW", mode);
      assert.equal((await owner.createAgent({ id: "after-migration" })).head.position, 15, mode);
      events = owner.exportHistory();
    } finally { owner.close(); }
    assert.equal(events.length, 16, mode);
    assert.deepEqual(events.slice(0, 13), migrated, mode);
    assert.equal(legacyHookIdCount(events), 1, mode);
    const verified = core.verifyHistory(historyFile);
    assert.equal(verified.ok, true, mode);
    assert.deepEqual(verified.failures, [], mode);
    assert.equal(verified.head.position, 15, mode);
    ends.push(events.map((event) => [event.type, event.timestamp]));
  }
  assert.deepEqual(ends[0], ends[1]);
});

/** The seed key as the history's own key file (a test key: it protects nothing), so that no signer is passed and the file on disk signs. */
function placeKeyFile(historyFile) {
  writeFileSync(historyFile + ".owner-key.json", JSON.stringify({ version: core.OWNER_KEY_VERSION, keyId: O1.keyId, scheme: O1.scheme, credential: O1.credential, privateKey: O1.privateKey }) + "\n", { flag: "wx", mode: 0o600 });
}
const linesOf = (historyFile) => readFileSync(historyFile, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line).event);

test("owed 1b, on disk: a legacy history whose owner and controller have reserved prefixes, with its own key file, takes a new agent under the recorded controller when first opened, after a reopen with the snapshot and after a reopen without it; another reserved controller stays refused each time", async () => {
  const fx = fixture("legacy-owner-controller"), historyFile = place(fx, true), dir = join(historyFile, "..");
  placeKeyFile(historyFile);
  const options = { historyFile, domain: fx.domain, ...LEGACY_OWNER, now: () => tick }; // no signer: the key file on disk signs
  const legacy = eventsOf(fx);
  assert.equal(legacy[2].data.controllerId, LEGACY_OWNER.controller); // the controller is recorded by one agent of the legacy history
  assert.equal(legacyHookIdCount(legacy), 2);
  for (const name of ["history", "history.head", "history.state", "history.owner-key.json"]) assert.equal(statSync(join(dir, name)).isFile(), true, name);
  const otherController = (owner, at, label) => refused(owner, () => raw(owner, fx.domain, "AGENT_CREATED", agentData("never", LEGACY_OWNER.owner, "tenure-sha256:other")), writerRefusal(at, RESERVED), label);
  const underLegacy = (events, at, agentId) => assert.deepEqual([events[at].type, events[at].data.agentId, events[at].data.principalId, events[at].data.controllerId], ["AGENT_CREATED", agentId, LEGACY_OWNER.owner, LEGACY_OWNER.controller]);

  // Opened from disk (the snapshot the older build left is there): create, then close.
  assert.equal(existsSync(core.snapshotPathFor(historyFile)), true);
  let first;
  const opened = core.openLocalOwner(options);
  try {
    assert.deepEqual(opened.exportHistory(), legacy);
    assert.equal((await opened.createAgent({ id: "second" })).head.position, 4);
    await otherController(opened, 5, "first open");
    assert.equal((await opened.grant({ ...perm, id: "grant:second", to: "second" })).head.position, 5);
    assert.equal(decision(opened, "second"), "ALLOW");
    first = opened.exportHistory();
  } finally { opened.close(); }
  assert.equal(first.length, 6);
  underLegacy(first, 4, "second");
  assert.deepEqual(linesOf(historyFile), first);
  assert.equal(core.verifyHistory(historyFile).ok, true);

  // Reopened from disk with the snapshot.
  assert.equal(existsSync(core.snapshotPathFor(historyFile)), true);
  let second;
  const reopened = core.openLocalOwner(options);
  try {
    assert.deepEqual(reopened.exportHistory(), first);
    assert.equal(decision(reopened, "second"), "ALLOW");
    assert.equal((await reopened.createAgent({ id: "third" })).head.position, 6);
    await otherController(reopened, 7, "reopen with the snapshot");
    assert.equal((await reopened.revoke("grant:second")).head.position, 7);
    assert.equal(decision(reopened, "second"), "DENY");
    second = reopened.exportHistory();
  } finally { reopened.close(); }
  assert.equal(second.length, 8);
  underLegacy(second, 6, "third");
  assert.equal(core.verifyHistory(historyFile).ok, true);

  // Reopened from disk without the snapshot: a full replay of the legacy names, then the same outcome.
  rmSync(core.snapshotPathFor(historyFile));
  rmSync(core.journalPathFor(historyFile), { force: true });
  assert.equal(existsSync(core.snapshotPathFor(historyFile)), false);
  let third;
  const replayed = core.openLocalOwner(options);
  try {
    assert.deepEqual(replayed.exportHistory(), second);
    assert.equal(decision(replayed, "first"), "ALLOW");
    assert.equal((await replayed.createAgent({ id: "fourth" })).head.position, 8);
    await otherController(replayed, 9, "reopen without the snapshot");
    await refused(replayed, () => replayed.createAgent({ id: "grant-sha256:n" }), apiRefusal, "reserved agent name, owner API");
    third = replayed.exportHistory();
  } finally { replayed.close(); }
  assert.equal(third.length, 9);
  underLegacy(third, 8, "fourth");
  assert.deepEqual(third.slice(0, 4), legacy);
  assert.equal(legacyHookIdCount(third), 2);
  const verified = core.verifyHistory(historyFile);
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.failures, []);
  assert.equal(verified.head.position, 8);
  assert.deepEqual(linesOf(historyFile), third);
  const seen = readSixWays(capture(historyFile, fx.domain), LEGACY_OWNER);
  assert.equal(seen.position, 8);
  assert.deepEqual(seen.events, third);
});

for (const snapshot of [true, false]) {
  test("owed 1b, a terminated agent is the only record of the legacy controller, " + (snapshot ? "with" : "without") + " the snapshot: a new agent under that controller is still accepted, before and after a reopen", async () => {
    const fx = fixture("legacy-owner-controller"), historyFile = place(fx, snapshot);
    placeKeyFile(historyFile);
    const options = { historyFile, domain: fx.domain, ...LEGACY_OWNER, now: () => tick };
    const recorders = (events) => events.filter((event) => event.type === "AGENT_CREATED" && event.data.controllerId === LEGACY_OWNER.controller).map((event) => event.data.agentId);
    let events;
    const owner = core.openLocalOwner(options);
    try {
      assert.deepEqual(recorders(owner.exportHistory()), ["first"]);
      // The successor has an ordinary controller, so "first" stays the only agent that records the legacy one.
      assert.equal((await raw(owner, fx.domain, "AGENT_CREATED", agentData("heir", LEGACY_OWNER.owner, "c2"))).head.position, 4);
      assert.equal((await owner.createRole({ id: "role" })).head.position, 5);
      assert.equal((await owner.declareSuccession({ id: "rule", from: "first", to: "heir", role: "role" })).head.position, 6);
      assert.equal((await owner.appoint({ agent: "first", role: "role", tenure: "t1", number: 1, succession: "rule" })).head.position, 7);
      assert.equal((await owner.terminate({ agent: "first", succession: "rule", role: "role", tenure: "t1" })).head.position, 8);
      assert.equal(owner.handover("first").terminated, true);
      assert.equal(decision(owner, "first"), "DENY");
      assert.deepEqual(recorders(owner.exportHistory()), ["first"]);
      assert.equal((await owner.createAgent({ id: "later" })).head.position, 9);
      await refused(owner, () => raw(owner, fx.domain, "AGENT_CREATED", agentData("never", LEGACY_OWNER.owner, "tenure-sha256:other")), writerRefusal(10, RESERVED), "another reserved controller");
    } finally { owner.close(); }
    if (!snapshot) { rmSync(core.snapshotPathFor(historyFile)); rmSync(core.journalPathFor(historyFile), { force: true }); }
    assert.equal(existsSync(core.snapshotPathFor(historyFile)), snapshot);
    const reopened = core.openLocalOwner(options);
    try {
      assert.equal(reopened.handover("first").terminated, true);
      assert.equal((await reopened.createAgent({ id: "latest" })).head.position, 10);
      events = reopened.exportHistory();
    } finally { reopened.close(); }
    assert.equal(events.length, 11);
    assert.deepEqual(recorders(events), ["first", "later", "latest"]);
    assert.equal(legacyHookIdCount(events), 2);
    const verified = core.verifyHistory(historyFile);
    assert.equal(verified.ok, true);
    assert.deepEqual(verified.failures, []);
    assert.equal(verified.head.position, 10);
    assert.deepEqual(linesOf(historyFile), events);
  });
}
