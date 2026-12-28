import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  createHistoryStore, createLocalDomain, createLocalOwner, openHistoryStore, openLocalOwner,
  replay, snapshotPathFor, verifyHistory,
} from "@ramex-labs/irontrellis";
import { legacyHookIdCount } from "@ramex-labs/irontrellis/internal-operator";

const tick = 1800000000000;
function config(t) {
  const dir = mkdtempSync(join(tmpdir(), "core-hook-open-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { historyFile: join(dir, "history"), domain: createLocalDomain(), owner: "o", controller: "c", now: () => tick };
}

test("a role handover records the successor's tenure and reopens", async t => {
  const options = config(t), owner = await createLocalOwner(options);
  const step = { id: "step", rule: "rule", fromAgent: "a", fromTenure: "t1", toAgent: "b", role: "role", number: 2 };
  try {
    await owner.createAgent({ id: "a" });
    await owner.createAgent({ id: "b" });
    await owner.createRole({ id: "role" });
    await owner.declareSuccession({ id: "rule", from: "a", to: "b", role: "role" });
    await owner.appoint({ agent: "a", role: "role", tenure: "t1", number: 1, succession: "rule" });
    const before = owner.exportHistory();
    await assert.rejects(owner.succeed({ ...step, toTenure: "tenure-sha256:chosen" }),
      { code: "INVALID_INPUT", mayHaveCommitted: false });
    assert.deepEqual(owner.exportHistory(), before);
    assert.equal((await owner.succeed({ ...step, toTenure: "t2" })).status, "HANDOVER_RECORDED");
    const events = owner.exportHistory();
    assert.equal(events.find(e => e.type === "ROLE_TRANSFERRED").data.toRoleTenureId, "t2");
    assert.equal(replay(events).status, "ACCEPTED");
  } finally { owner.close(); }
  assert.equal(verifyHistory(options.historyFile).ok, true);
  const reopened = openLocalOwner(options);
  try { assert.equal(reopened.handover("b").tenures[0].tenureId, "t2"); } finally { reopened.close(); }
});

test("rc.3.2 hook naming remains readable, usable and revocable on disk", async t => {
  const options = config(t), owner = await createLocalOwner(options);
  const agent = "builder", role = "project", id = "grant:" + agent + ":" + tick;
  try {
    await owner.createAgent({ id: agent });
    await owner.createRole({ id: role });
    await owner.appoint({ agent, role, tenure: "tenure:project:1", number: 1 });
    await owner.grant({ id, to: agent, actions: ["read"], resources: ["repo"], expiresAt: tick + 5000 });
    assert.equal(legacyHookIdCount(owner.exportHistory()), 0);
  } finally { owner.close(); }
  assert.equal(verifyHistory(options.historyFile).ok, true);
  const reopened = openLocalOwner(options);
  try {
    const decision = () => reopened.authorize({ actor: agent, action: "read", resource: "repo" }, { at: tick }).evidence.decision;
    assert.equal(reopened.handover(agent).tenures[0].tenureId, "tenure:project:1");
    assert.equal(decision(), "ALLOW");
    await reopened.revoke(id);
    assert.equal(decision(), "DENY");
  } finally { reopened.close(); }
  assert.equal(verifyHistory(options.historyFile).ok, true);
});


// These are unmodified public files from the owner API before the reservation.
// Each reader gets a new directory. No keys or existing files are needed.
const existing = JSON.parse(readFileSync(new URL("./fixtures/m5/existing.json", import.meta.url), "utf8"));
function historyCopy(t, withSnapshot) {
  const { historyFile } = config(t);
  const suffixes = withSnapshot ? ["", ".head", ".state", ".state.journal"] : ["", ".head"];
  for (const suffix of suffixes)
    writeFileSync(historyFile + suffix, existing["history" + suffix], { flag: "wx", mode: 0o600 });
  return historyFile;
}

test("the same pre-reservation history opens with and without its snapshot and verifies", t => {
  const events = existing.history.trimEnd().split("\n").map(line => JSON.parse(line).event);
  assert.equal(replay(events).status, "ACCEPTED");
  assert.equal(legacyHookIdCount(events), 6);
  const heads = [];
  for (const withSnapshot of [true, false]) {
    const historyFile = historyCopy(t, withSnapshot);
    assert.equal(existsSync(snapshotPathFor(historyFile)), withSnapshot);
    const store = openHistoryStore(historyFile, { trust: "CHECKPOINT_RESUME", inspect: true });
    try {
      assert.equal(store.loadedBy(), withSnapshot ? "CHECKPOINT_RESUME" : "FULL_REPLAY");
      assert.deepEqual(store.readAll(), events);
      heads.push(store.head());
    } finally { store.close(); }
    assert.equal(verifyHistory(historyFile).ok, true);
    const owner = openLocalOwner({ historyFile, domain: events[0].data.domain, owner: "grant-sha256:owner",
      controller: "tenure-sha256:controller", now: () => tick, inspect: true });
    try {
      assert.equal(owner.handover("b").tenures[0].tenureId, "tenure-sha256:t2");
      const read = owner.authorize({ actor: "a".repeat(128), action: "read", resource: "repo" }, { at: tick });
      assert.equal(read.evidence.decision, "ALLOW");
    } finally { owner.close(); }
  }
  assert.deepEqual(heads[0], heads[1]);
});

test("a new import requires Core generation even when the source is a valid generated grant", async t => {
  const options = config(t), owner = await createLocalOwner(options);
  let events;
  try {
    const to = "x".repeat(128);
    await owner.createAgent({ id: to });
    await owner.grant({ to, hookGrantAt: tick, actions: ["read"], resources: ["repo"], expiresAt: tick + 5000 });
    events = owner.exportHistory();
    assert.equal(legacyHookIdCount(events), 0);
  } finally { owner.close(); }
  assert.equal(replay(events).status, "ACCEPTED");
  assert.throws(() => createHistoryStore(config(t).historyFile, events),
    { code: "EVENT_DATA_INVALID", message: /requires Core generation/ });
});
