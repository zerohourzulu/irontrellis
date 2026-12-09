// SPEC §5.1.1 (normative): the format-2.1 version set renames the two protocol literals that still carried the former
// product name, `continuity-query-envelope/0.2` → `irontrellis-query-envelope/2` (genesis `versions` and query
// envelopes) and `continuity-remote-service-report-ack/1` → `irontrellis-remote-service-report-ack/1` (remote-report
// acknowledgments, bound by a second descriptor and the editions E7–E9). Writers emit them only for a 2.1 genesis;
// readers accept both; every existing history (legacy, format 1, format 2.0) replays and answers exactly as before.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { fixture } = await import("./helpers/duty-fixture.mjs");
const { knownAdapterAcknowledgmentVersion } = await import("../src/adapter-editions.ts");
const { replay, createLocalOwner, createLocalDomain, openLocalAttemptRecorder, survivesPortable, publicQueryDisclosure } = core;

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const OLD_QUERY = "continuity-query-envelope/0.2", NEW_QUERY = "irontrellis-query-envelope/2";
const OLD_ACK = "continuity-remote-service-report-ack/1", NEW_ACK = "irontrellis-remote-service-report-ack/1";
const clone = (value) => JSON.parse(JSON.stringify(value));
const accepted = (events) => { const r = replay(events); assert.equal(r.status, "ACCEPTED", `${r.code} ${r.reason}`); return r; };
const rejectedAt = (events, position, code) => {
  const r = replay(events);
  assert.equal(r.status, "REJECTED", `expected ${code}@${position}`);
  assert.equal(`${r.code}@${r.position}`, `${code}@${position}`, r.reason);
  return r;
};
const survives = (events, operationVersion, targetAgentId = "worker") => survivesPortable({
  operationVersion, observedEvents: events, targetAgentId, evaluationTime: events.at(-1).timestamp, disclosure: publicQueryDisclosure("SURVIVES"),
}, replay);

async function plainOwner(t, extra = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-f21-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let n = 0;
  const owner = await createLocalOwner({ historyFile: join(dir, "h.jsonl"), domain: createLocalDomain(), owner: "owner", controller: "controller", now: () => 100, ids: () => `id:${(n += 1)}`, nextKey: false, witness: false, ...extra });
  await owner.createAgent({ id: "worker" });
  return owner;
}

// ---------------------------------------------------------------- constants and hashes

test("2.1 version set: the format-2 set with only queryEnvelopeVersion renamed; the 2.0 set is unchanged", () => {
  assert.equal(core.FORMAT2_VERSIONS.queryEnvelopeVersion, OLD_QUERY);
  assert.equal(core.FORMAT2_1_VERSIONS.queryEnvelopeVersion, NEW_QUERY);
  const differing = Object.keys(core.FORMAT2_VERSIONS).filter((k) => core.FORMAT2_VERSIONS[k] !== core.FORMAT2_1_VERSIONS[k]);
  assert.deepEqual(differing, ["queryEnvelopeVersion"]);
  assert.deepEqual(Object.keys(core.FORMAT2_1_VERSIONS), Object.keys(core.FORMAT2_VERSIONS));
  assert.equal(core.TRELLIS_VERSIONS.queryEnvelopeVersion, OLD_QUERY);
  assert.equal(core.LEGACY_VERSIONS.queryEnvelopeVersion, OLD_QUERY);
  assert.equal(core.QUERY_VERSION, OLD_QUERY);
  assert.equal(core.QUERY_VERSION_2, NEW_QUERY);
  assert.equal(core.REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION, OLD_ACK);
  assert.equal(core.REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION_2, NEW_ACK);
});

test("adapter editions: E1–E6 hashes are byte-identical to the published identifiers; E7–E9 are new and distinct", () => {
  // The E5/E6 identifiers are pinned independently (query-survives.ts and the published reference); E1 is the hash every
  // conformance genesis carries. Every E1–E6 hash is a keccak over descriptors this change does not touch.
  assert.equal(core.ADAPTER_POLICY_E5_HASH, "0x32c2a5608c7110f1a291517e136cedf62d59a2cb81be1141dd2705bce307ab29");
  assert.equal(core.ADAPTER_POLICY_E6_HASH, "0xa90baac702f22f5a5f71141318a7651c1d963bbbee28138bbea835d942d0114c");
  assert.equal(core.ADAPTER_POLICY_HASH, "0x00c3498e2744943663475d0187ca979cdd09763b88427781883693c4b8c163a7");
  const hashes = Object.values(core.ADAPTER_POLICY_HASHES);
  assert.equal(new Set(hashes).size, 9);
  assert.deepEqual(core.RENAMED_ADAPTER_POLICY_HASHES, [core.ADAPTER_POLICY_E7_HASH, core.ADAPTER_POLICY_E8_HASH, core.ADAPTER_POLICY_E9_HASH]);
  // Same profiles and order as E4, with the renamed remote-report tuple in place of the original.
  const e4 = core.resolveAdapterPolicy(core.ADAPTER_POLICY_E4_HASH), e7 = core.resolveAdapterPolicy(core.ADAPTER_POLICY_E7_HASH);
  assert.deepEqual(e7.profiles.map((p) => p.profileId), e4.profiles.map((p) => p.profileId));
  const remote = (p) => p.profiles.find((x) => x.profileId === core.REMOTE_SERVICE_REPORT_ADAPTER_ID);
  assert.notEqual(remote(e7).descriptorHash, remote(e4).descriptorHash);
  assert.deepEqual(remote(e7), core.REMOTE_SERVICE_REPORT_PROFILE_2);
  assert.equal(knownAdapterAcknowledgmentVersion(remote(e4)), OLD_ACK);
  assert.equal(knownAdapterAcknowledgmentVersion(remote(e7)), NEW_ACK);
  assert.equal(core.policyEnablesAttemptDuties(core.ADAPTER_POLICY_E8_HASH), true);
  assert.equal(core.policyEnablesAttemptReviews(core.ADAPTER_POLICY_E9_HASH), true);
  assert.equal(core.policyEnablesAttemptReviews(core.ADAPTER_POLICY_E8_HASH), false);
  assert.equal(core.renamedAdapterPolicyHash(core.ADAPTER_POLICY_E5_HASH), core.ADAPTER_POLICY_E8_HASH);
  assert.equal(core.renamedAdapterPolicyHash(core.ADAPTER_POLICY_HASH), core.ADAPTER_POLICY_HASH);
});

// ---------------------------------------------------------------- writers

test("writer: the default is the newest version set (founder's standing rule: a new format version is the default in the release that introduces it)", async (t) => {
  // When a version set is added, FORMAT2_VERSION_SET_NAMES gains it, and this fails until the default is switched too.
  assert.equal(core.DEFAULT_FORMAT2_VERSION_SET, core.FORMAT2_VERSION_SET_NAMES.at(-1));
  assert.equal(core.FORMAT2_VERSION_SET_NAMES.length, core.FORMAT2_VERSION_SETS.length, "one name per readable set");
  assert.deepEqual(core.FORMAT2_VERSION_SETS.at(-1), core.FORMAT2_4_VERSIONS, "the newest set is the last one");
  const events = (await plainOwner(t)).exportHistory();
  assert.deepEqual(events[0].data.versions, { ...core.FORMAT2_4_VERSIONS, signatureScheme: "ed25519" });
  assert.deepEqual(events[0].data.writtenBy, { implementation: "irontrellis", release: core.IRONTRELLIS_RELEASE }, "this release, as the writer states");
  accepted(events);
});

test("writer: versionSet 2.0 still writes the frozen set, byte-compatible with every earlier reader, and no writtenBy", async (t) => {
  const events = (await plainOwner(t, { versionSet: "2.0" })).exportHistory();
  assert.equal(events[0].data.writtenBy, undefined);
  assert.equal(events[0].data.versions.queryEnvelopeVersion, OLD_QUERY);
  assert.equal(events[0].data.adapterPolicyHash, core.ADAPTER_POLICY_HASH);
  assert.equal(JSON.stringify(events).includes("irontrellis-query-envelope"), false);
  assert.equal(survives(accepted(events) && events, OLD_QUERY).version, OLD_QUERY);
});

test("writer: versionSet 2.1 writes the renamed genesis literal; queries over it answer in the renamed envelope", async (t) => {
  const events = (await plainOwner(t, { versionSet: "2.1" })).exportHistory();
  assert.deepEqual(events[0].data.versions, { ...core.FORMAT2_1_VERSIONS, signatureScheme: "ed25519" });
  assert.equal(events[0].data.adapterPolicyHash, core.ADAPTER_POLICY_HASH, "E1 has no remote-report profile and is kept");
  assert.equal(JSON.stringify(events).includes(OLD_QUERY), false, "no former-name query literal is written");
  accepted(events);
  for (const operationVersion of [OLD_QUERY, NEW_QUERY]) {
    const result = survives(events, operationVersion);
    assert.equal(result.epistemicStatus, "ESTABLISHED", result.code);
    assert.equal(result.version, NEW_QUERY);
    assert.equal(result.scope.versions.queryEnvelopeVersion, NEW_QUERY);
  }
});

test("writer: an unknown versionSet is INVALID_INPUT", async (t) => {
  await assert.rejects(plainOwner(t, { versionSet: "3" }), (e) => e.code === "INVALID_INPUT");
});

test("writer: writtenBy can be pinned; a malformed one, or one with version set 2.0, is INVALID_INPUT", async (t) => {
  const pinned = { implementation: "irontrellis", release: "conformance" };
  assert.deepEqual((await plainOwner(t, { writtenBy: pinned })).exportHistory()[0].data.writtenBy, pinned);
  for (const writtenBy of [{ ...pinned, host: "x" }, { implementation: "IronTrellis", release: "1" }, { implementation: "irontrellis", release: "" }, { implementation: "irontrellis" }, "irontrellis"]) {
    await assert.rejects(plainOwner(t, { writtenBy }), (e) => e.code === "INVALID_INPUT", JSON.stringify(writtenBy));
  }
  await assert.rejects(plainOwner(t, { writtenBy: pinned, versionSet: "2.0" }), (e) => e.code === "INVALID_INPUT");
});

test("genesis writtenBy: optional in 2.1, a closed record of two bounded strings, refused in 2.0, and never decides anything", async (t) => {
  const events = (await plainOwner(t)).exportHistory();
  const withWrittenBy = (value) => {
    const data = { ...events[0].data };
    if (value === undefined) delete data.writtenBy; else data.writtenBy = value;
    return [{ ...events[0], data }];
  };
  accepted(withWrittenBy(undefined));
  accepted(withWrittenBy({ implementation: "another-writer", release: "9.9.9-beta.1+build.7" }));
  accepted(withWrittenBy({ implementation: "a".repeat(32), release: "1".repeat(64) }));
  for (const value of [
    { implementation: "irontrellis", release: "1.0.0", host: "build-01" }, { implementation: "irontrellis" }, { release: "1.0.0" },
    { implementation: "IronTrellis", release: "1.0.0" }, { implementation: "1trellis", release: "1.0.0" }, { implementation: "a".repeat(33), release: "1.0.0" },
    { implementation: "irontrellis", release: "" }, { implementation: "irontrellis", release: "1.0 rc" }, { implementation: "irontrellis", release: "1".repeat(65) },
    { implementation: "irontrellis", release: "1.0.0\n" }, { implementation: "irontrellis", release: 1 }, "irontrellis 1.0.0", null, [],
  ]) rejectedAt(withWrittenBy(value), 0, "EVENT_DATA_INVALID");
  // A 2.0 genesis with the key: refused as before the field existed (an unknown genesis key), with the same reason.
  const as20 = (value) => { const g = withWrittenBy(value); const { refusalAccountingVersion: _r, overrideDispositionVersion: _o, storageGenerationVersion: _s, recordRetentionVersion: _t, ...versions } = g[0].data.versions; g[0].data.versions = { ...versions, queryEnvelopeVersion: OLD_QUERY }; return g; };
  accepted(as20(undefined));
  const refused20 = rejectedAt(as20({ implementation: "irontrellis", release: "1.0.0" }), 0, "EVENT_DATA_INVALID");
  const unknownKey = rejectedAt((() => { const g = as20(undefined); g[0].data.someOtherKey = 1; return g; })(), 0, "EVENT_DATA_INVALID");
  assert.equal(refused20.reason.replace("writtenBy", "someOtherKey"), unknownKey.reason, "the same refusal as any unknown key");
  // A set this release does not know is UNSUPPORTED_VERSION by its literals, with or without writtenBy.
  for (const value of [undefined, { implementation: "irontrellis", release: "9.0.0" }]) {
    const g = withWrittenBy(value); g[0].data.versions = { ...g[0].data.versions, queryEnvelopeVersion: "irontrellis-query-envelope/3" };
    rejectedAt(g, 0, "UNSUPPORTED_VERSION");
  }
});

test("writtenBy never decides: two histories that differ only in it replay, authorize and answer alike", async (t) => {
  const build = async (extra) => {
    const owner = await plainOwner(t, extra);
    await owner.createRole({ id: "desk" });
    await owner.appoint({ agent: "worker", role: "desk", tenure: "desk:1", number: 1 });
    await owner.grant({ id: "inspect", to: "worker", actions: ["inspect"], resources: ["incident"], expiresAt: 100_000 });
    return owner.exportHistory();
  };
  const a = await build({ writtenBy: { implementation: "irontrellis", release: "1.0.0" } });
  const b = await build({ writtenBy: { implementation: "someone-else", release: "77.0.0+x" } });
  const ra = accepted(a), rb = accepted(b);
  // The hashes differ (the field is part of what was written); every decision is the same.
  assert.equal(ra.head.position, rb.head.position);
  const facts = (r) => [[...r.state.authorities.keys()], [...r.state.agents.keys()], [...r.state.roles.keys()]];
  assert.deepEqual(facts(ra), facts(rb));
  for (const op of [NEW_QUERY, OLD_QUERY]) {
    const [sa, sb] = [survives(a, op), survives(b, op)];
    assert.deepEqual([sa.epistemicStatus, sa.code ?? null], [sb.epistemicStatus, sb.code ?? null]);
  }
  // Tampering with the field is caught like any change to a written event: the next record no longer chains.
  const changed = clone(a); changed[0].data.writtenBy = { implementation: "irontrellis", release: "1.0.1" };
  assert.equal(replay(changed).status, "REJECTED");
});

test("E8 (2.1) attempt history: the remote-report ACK carries the renamed literal and the history replays", async (t) => {
  const f = await fixture(t, { versionSet: "2.1" });
  const events0 = f.events;
  assert.equal(events0[0].data.adapterPolicyHash, core.ADAPTER_POLICY_E8_HASH);
  assert.equal(events0[0].data.versions.queryEnvelopeVersion, NEW_QUERY);
  const identity = f.state().intentAdmissions.get("job").adapterIdentity;
  assert.deepEqual(identity.adapterProfile, core.REMOTE_SERVICE_REPORT_PROFILE_2);
  const acknowledgment = core.createRemoteServiceReportAcknowledgment(identity, `0x${"d".repeat(64)}`);
  assert.equal(acknowledgment.schemaVersion, NEW_ACK);
  await openLocalAttemptRecorder(f.setupOptions).observe({ id: "report", intent: "job", acknowledgment });
  const events = f.events, text = JSON.stringify(events);
  assert.equal(text.includes(OLD_ACK) || text.includes(OLD_QUERY), false, "no former-name literal anywhere in the new history");
  const r = accepted(events);
  assert.equal(r.state.outcomeObservations.get("job").length, 1);
  assert.equal(core.inspectAttemptHistory(events).attempts.length, 1);
  // Evidence references name the ACK literal the history carries.
  assert.equal(core.adapterAcknowledgmentEvidence(identity, acknowledgment).evidenceType, NEW_ACK);
  // The former literal inside a 2.1 history is refused at the schema stage, exactly like any other wrong ACK literal.
  const observation = events.findIndex((e) => e.type === "OUTCOME_OBSERVATION_RECORDED");
  const tampered = clone(events); tampered[observation].data.acknowledgment.schemaVersion = OLD_ACK;
  rejectedAt(tampered, observation, "EVENT_DATA_INVALID");
});

test("E5 (2.0) attempt history: unchanged literals; the renamed ACK literal is refused there", async (t) => {
  const f = await fixture(t, { versionSet: "2.0" });
  assert.equal(f.events[0].data.adapterPolicyHash, core.ADAPTER_POLICY_E5_HASH);
  const identity = f.state().intentAdmissions.get("job").adapterIdentity;
  const acknowledgment = core.createRemoteServiceReportAcknowledgment(identity, `0x${"d".repeat(64)}`);
  assert.equal(acknowledgment.schemaVersion, OLD_ACK);
  await openLocalAttemptRecorder(f.setupOptions).observe({ id: "report", intent: "job", acknowledgment });
  const events = f.events;
  accepted(events);
  const observation = events.findIndex((e) => e.type === "OUTCOME_OBSERVATION_RECORDED");
  const renamed = clone(events); renamed[observation].data.acknowledgment.schemaVersion = NEW_ACK;
  rejectedAt(renamed, observation, "EVENT_DATA_INVALID");
  // The renamed tuple with the renamed literal (shape-consistent) is still not a member of E5.
  const swapped = clone(events);
  Object.assign(swapped[observation].data.acknowledgment, { schemaVersion: NEW_ACK, adapterProfile: clone(core.REMOTE_SERVICE_REPORT_PROFILE_2) });
  assert.equal(replay(swapped).status, "REJECTED");
  // A writer refuses a hand-built renamed ACK for an E5 identity.
  await assert.rejects(openLocalAttemptRecorder(f.setupOptions).observe({ id: "bad", intent: "job", acknowledgment: { ...acknowledgment, schemaVersion: NEW_ACK } }), (e) => e.code === "TRANSITION_REJECTED");
});

// ---------------------------------------------------------------- genesis cross-mixing

test("genesis: the version set and the edition must agree; every refusal is the code an unknown literal or hash had before", async (t) => {
  const events = (await plainOwner(t, { versionSet: "2.0" })).exportHistory();
  const genesis = (versions, adapterPolicyHash) => [{ ...events[0], data: { ...events[0].data, versions: { ...events[0].data.versions, ...versions }, adapterPolicyHash } }];
  accepted(genesis({}, core.ADAPTER_POLICY_E5_HASH));
  accepted(genesis({ queryEnvelopeVersion: NEW_QUERY }, core.ADAPTER_POLICY_E8_HASH));
  accepted(genesis({ queryEnvelopeVersion: NEW_QUERY }, core.ADAPTER_POLICY_E2_HASH));
  rejectedAt(genesis({ queryEnvelopeVersion: NEW_QUERY }, core.ADAPTER_POLICY_E5_HASH), 0, "EVENT_DATA_INVALID");
  rejectedAt(genesis({}, core.ADAPTER_POLICY_E8_HASH), 0, "EVENT_DATA_INVALID");
  rejectedAt(genesis({ queryEnvelopeVersion: "irontrellis-query-envelope/3" }, core.ADAPTER_POLICY_HASH), 0, "UNSUPPORTED_VERSION");
  // Mixing the 2.1 literal into another key's slot is still a wrong literal.
  rejectedAt(genesis({ queryEnvelopeVersion: NEW_QUERY, receiptSchemaVersion: "irontrellis-receipt/1" }, core.ADAPTER_POLICY_HASH), 0, "UNSUPPORTED_VERSION");
});

test("genesis: legacy and format-1 genesis blocks never accept the renamed literal or E7–E9", () => {
  const v1 = JSON.parse(readFileSync(join(ROOT, "conformance/v1/histories/handover-v1.json"), "utf8"));
  const events = Array.isArray(v1) ? v1 : v1.events;
  assert.equal(replay(events).status, "ACCEPTED");
  const g = clone(events.slice(0, 1));
  g[0].data.versions.queryEnvelopeVersion = NEW_QUERY;
  rejectedAt(g, 0, "UNSUPPORTED_VERSION");
  const h = clone(events.slice(0, 1));
  h[0].data.adapterPolicyHash = core.ADAPTER_POLICY_E8_HASH;
  rejectedAt(h, 0, "EVENT_DATA_INVALID");
});

// ---------------------------------------------------------------- queries

test("queries: either operation literal is accepted; a failure before replay answers in the caller's literal; unknown literals stay UNSUPPORTED_VERSION", async (t) => {
  const events = (await plainOwner(t, { versionSet: "2.0" })).exportHistory();
  assert.equal(survives(events, NEW_QUERY).version, OLD_QUERY, "a 2.0 history answers in the original envelope even when asked in the new literal");
  const empty = (operationVersion) => survivesPortable({ operationVersion, observedEvents: [], targetAgentId: "worker", evaluationTime: 1, disclosure: publicQueryDisclosure("SURVIVES") }, replay);
  assert.deepEqual([empty(OLD_QUERY).code, empty(OLD_QUERY).version], ["STATE_NOT_AUTHORITATIVE", OLD_QUERY]);
  assert.deepEqual([empty(NEW_QUERY).code, empty(NEW_QUERY).version], ["STATE_NOT_AUTHORITATIVE", NEW_QUERY]);
  const unknown = empty("irontrellis-query-envelope/3");
  assert.deepEqual([unknown.code, unknown.version], ["UNSUPPORTED_VERSION", OLD_QUERY]);
});

// ---------------------------------------------------------------- every existing conformance history still verifies

const revive = (value) => {
  if (value === null || typeof value !== "object") return value;
  if (Object.hasOwn(value, "$continuity.bigint")) return BigInt(value["$continuity.bigint"]);
  if (Array.isArray(value)) return value.map(revive);
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, revive(v)]));
};
for (const [suite, profile] of [["v1", "g3"], ["v2", "frozen-r2.3"], ["v2-regenerated", "g3"], ["v2-g3", "g3"], ["v2-owner-policy", "g3"], ["v2-human-attestation", "g3"]]) {
  test(`old fixtures: every ${suite} replay vector answers exactly as recorded`, (t) => {
    const before = core.challengeProfile();
    core.setChallengeProfile(profile);
    t.after(() => core.setChallengeProfile(before));
    const dir = join(ROOT, "conformance", suite);
    const vectors = JSON.parse(readFileSync(join(dir, "vectors.json"), "utf8")).filter((v) => v.kind === "replay" && v.input?.testCapacityLimits === undefined);
    let checked = 0, oldLiterals = 0;
    for (const v of vectors) {
      let events = v.events;
      if (events === undefined && v.history !== undefined) {
        const raw = JSON.parse(readFileSync(join(dir, "histories", `${v.history.ref}.json`), "utf8"));
        events = (Array.isArray(raw) ? raw : raw.events).slice(0, v.history.eventCount);
      }
      if (!Array.isArray(events)) continue;
      const input = events[0]?.data?.versions?.eventSchemaVersion === "irontrellis-event/2" ? events : revive(events);
      const r = replay(input);
      assert.equal(r.status, v.expect.status, `${v.id}: ${r.code} ${r.reason}`);
      assert.equal(r.code ?? null, v.expect.code ?? null, v.id);
      if (v.expect.head != null) assert.deepEqual(r.head, v.expect.head, v.id);
      if (v.expect.stateRoot != null) assert.equal(r.stateRoot, v.expect.stateRoot, v.id);
      if (v.rejection !== undefined) assert.equal(r.position, v.rejection.position, v.id);
      if (JSON.stringify(events).includes(OLD_QUERY)) oldLiterals += 1;
      checked += 1;
    }
    assert.ok(checked > 0 && oldLiterals > 0, `${suite}: ${checked} vectors, ${oldLiterals} with the original literal`);
  });
}
