import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createHistoryStore, createLocalDomain, createLocalOwner, openLocalOwner, replay, verifyHistory } from "@ramex-labs/irontrellis";
import { generatedHookId } from "../dist/hook.js";

const tick = 1800000000000;
const name = "a".repeat(128), role = "r".repeat(128);
const permission = { to: name, actions: ["read"], resources: ["repo"], expiresAt: tick + 5000 };
const appointment = { agent: name, role, number: 1 };
const invalid = { code: "INVALID_INPUT", mayHaveCommitted: false };
const hash = text => createHash("sha256").update(text).digest("hex");

function config(t) {
  const dir = mkdtempSync(join(tmpdir(), "hook-ids-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { historyFile: join(dir, "history"), domain: createLocalDomain(), owner: "o", controller: "c", now: () => tick };
}

test("Core refuses both reserved prefixes when naming identities, authorities and tenures", async t => {
  for (const id of ["grant-sha256:old", "tenure-sha256:old"]) {
    await assert.rejects(createLocalOwner({ ...config(t), owner: id }), invalid);
    await assert.rejects(createLocalOwner({ ...config(t), controller: id }), invalid);
  }
  const owner = await createLocalOwner(config(t));
  try {
    await owner.createAgent({ id: name });
    await owner.createRole({ id: role });
    const before = owner.exportHistory();
    for (const id of [generatedHookId("grant", name, tick), generatedHookId("tenure", role, 1)]) {
      await assert.rejects(owner.createAgent({ id }), invalid);
      await assert.rejects(owner.createRole({ id }), invalid);
      await assert.rejects(owner.grant({ ...permission, id }), invalid);
      await assert.rejects(owner.grant({ ...permission, hookGrantAt: tick, id }), invalid);
      await assert.rejects(owner.delegate({ ...permission, id, from: name, parent: "p" }), invalid);
      await assert.rejects(owner.prohibit({ id, global: true, actions: ["read"], resources: ["repo"] }), invalid);
      await assert.rejects(owner.appoint({ ...appointment, tenure: id }), invalid);
      await assert.rejects(owner.appoint({ ...appointment, hookTenure: true, tenure: id }), invalid);
    }
    await assert.rejects(owner.grant({ ...permission, to: "short", hookGrantAt: tick }), invalid);
    await assert.rejects(owner.appoint({ ...appointment, role: "short", hookTenure: true }), invalid);
    assert.deepEqual(owner.exportHistory(), before);
  } finally { owner.close(); }
});

test("one grant per agent and tick, exact generated references survive a history read and revoke", async t => {
  const options = config(t);
  const owner = await createLocalOwner(options);
  const grant = "grant-sha256:" + hash(name) + ":" + tick, tenure = "tenure-sha256:" + hash(role) + ":1";
  try {
    await owner.createAgent({ id: name });
    await owner.createRole({ id: role });
    await owner.appoint({ ...appointment, hookTenure: true });
    await owner.grant({ ...permission, hookGrantAt: tick });
    const before = owner.exportHistory();
    assert.equal(before.find(e => e.type === "AUTHORITY_GRANTED").data.grant.authorityId, grant);
    assert.equal(before.find(e => e.type === "AGENT_APPOINTED").data.roleTenureId, tenure);
    await assert.rejects(owner.grant({ ...permission, hookGrantAt: tick }), { code: "TRANSITION_REJECTED", mayHaveCommitted: false });
    assert.deepEqual(owner.exportHistory(), before);
    assert.equal(replay(before).status, "ACCEPTED");
  } finally { owner.close(); }
  assert.equal(verifyHistory(options.historyFile).ok, true);
  const reopened = openLocalOwner(options);
  try {
    const decision = () => reopened.authorize({ actor: name, action: "read", resource: "repo" }, { at: tick }).evidence.decision;
    assert.equal(decision(), "ALLOW");
    await reopened.revoke(grant);
    assert.equal(decision(), "DENY");
    assert.equal(reopened.handover(name).tenures[0].tenureId, tenure);
  } finally { reopened.close(); }
});

test("an ordinary agent beginning sha256: keeps the colon form", async t => {
  const owner = await createLocalOwner(config(t));
  try {
    const to = "sha256:dev";
    await owner.createAgent({ id: to });
    const id = generatedHookId("grant", to, tick);
    assert.equal(id, "grant:sha256:dev:" + tick);
    await owner.grant({ ...permission, to, id });
    assert.equal(owner.exportHistory().find(e => e.type === "AUTHORITY_GRANTED").data.grant.granteeId, to);
  } finally { owner.close(); }
});

// Unmodified public event exports from Core before the reservation. The old
// writer accepted these exact digest names as ordinary user-supplied IDs.
for (const kind of ["grant", "tenure"]) test("import refuses a previously accepted reserved " + kind + " name", t => {
  const history = JSON.parse(readFileSync(new URL("./fixtures/m5/" + kind + ".json", import.meta.url), "utf8"));
  assert.equal(replay(history).status, "ACCEPTED");
  const store = createHistoryStore(config(t).historyFile, history.slice(0, 2));
  try {
    const before = readFileSync(store.path);
    assert.throws(() => store.appendAll(history.slice(2)), error => {
      assert.equal(error.code, "EVENT_DATA_INVALID");
      assert.equal(error.detail.position, kind === "grant" ? 3 : 4);
      assert.match(error.message, /reserved hook identifier/);
      return true;
    });
    assert.deepEqual(readFileSync(store.path), before);
  } finally { store.close(); }
});
