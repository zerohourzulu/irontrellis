// The owner lifts a global prohibition with revoke(): replay lets only the history's policy source withdraw it (state.ts
// applyAuthorityRevoked), so the event names that source, as prohibit() does; everything else is withdrawn as the owner.
import test from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts"); // A-185.3 / A-194: older formats are test tooling
const core = await import("../src/index.ts");
const { createLocalDomain, createLocalOwner, openLocalOwner } = await import("../src/owner.ts");
const { LEGACY_FORMAT, TRELLIS_FORMAT, TRELLIS2_FORMAT } = await import("../src/events.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair, ownerKeyPathFor } = await import("../src/signer.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");

const END = Date.now() + 86_400_000;
const LIMITS = { actions: ["read"], resources: ["doc:1"], expiresAt: END };
const Q = { actor: "bea", action: "read", resource: "doc:1" };
const code = (expected, reason) => (e) => e.code === expected && (reason === undefined || e.detail?.reason === reason);

async function setup(t, options = {}) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-global-lift-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let tick = Date.now();
  const now = () => (tick = Math.max(tick + 1, Date.now()));
  const format = options.format ?? TRELLIS2_FORMAT, old = format === TRELLIS2_FORMAT ? {} : { format, [FORMAT1_TEST_TOOLING]: true };
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(old), owner: "operations", controller: "operator", now, ...old, ...(options.signer === undefined ? {} : { signer: options.signer }) };
  const owner = await createLocalOwner({ ...config, ...options.create });
  await owner.createAgent({ id: "bea" });
  await owner.grant({ id: "access", to: "bea", delegable: 1, ...LIMITS });
  await owner.prohibit({ id: "stop-global", actions: ["read"], resources: ["doc:1"], global: true });
  return { owner, config, dir, open: (extra = {}) => openLocalOwner({ ...config, ...extra }) };
}

for (const [label, format] of [["legacy", LEGACY_FORMAT], ["format 1", TRELLIS_FORMAT], ["format 2", TRELLIS2_FORMAT]]) {
  test(`${label}: a global prohibition denies, is lifted by revoke, and an open reader sees it; a second revoke, an unknown name, a root prohibition and a permission answer as before`, async (t) => {
    const { owner, open } = await setup(t, { format }), reader = open();
    assert.equal(reader.authorize(Q).evidence.code, "PROHIBITED");
    await owner.revoke("stop-global");
    const history = owner.exportHistory();
    assert.deepEqual([history.at(-1).type, history.at(-1).data.revokerId], ["AUTHORITY_REVOKED", history[0].data.globalPolicySourceId]);
    assert.equal(owner.authorize(Q).decision, "ALLOW");
    assert.equal(reader.authorize(Q).decision, "ALLOW", "the reader that was open before");
    await owner.prohibit({ id: "stop-root", root: "access", ...LIMITS });
    assert.equal(reader.authorize(Q).decision, "DENY");
    await owner.revoke("stop-root");
    assert.equal(owner.exportHistory().at(-1).data.revokerId, "operations");
    assert.equal(reader.authorize(Q).decision, "ALLOW");
    await owner.revoke("access");
    assert.equal(owner.exportHistory().at(-1).data.revokerId, "operations");
    const events = owner.exportHistory().length;
    const answer = (id) => owner.revoke(id).then(() => assert.fail("recorded"), (e) => [e.code, e.message, e.detail]);
    const asGrant = await answer("access");
    assert.equal(asGrant[0], "TRANSITION_REJECTED");
    for (const id of ["stop-global", "stop-root", "nothing"]) assert.deepEqual(await answer(id), asGrant, id);
    assert.equal(owner.exportHistory().length, events);
    assert.equal(owner.verify().ok, true);
  });
}

test("three owners, two votes, one for reductions: one signature withdraws a permission and lifts no prohibition; two lift it", async (t) => {
  const pairs = [1, 2, 3].map((n) => keyPairFromPrivateKey("ed25519", `owner:${n}`, `0x${(0x7600 + n).toString(16).padStart(64, "0")}`));
  const [O1, O2, O3] = pairs.map(signerFromKeyPair), pub = ({ keyId, scheme, credential }) => ({ keyId, scheme, credential });
  const { owner, open } = await setup(t, { signer: O1, create: { coOwnerKeys: [pub(O2), pub(O3)], nextKey: false } });
  await owner.grant({ id: "spare", to: "bea", ...LIMITS });
  await owner.prohibit({ id: "stop-root", root: "access", ...LIMITS });
  await owner.rotateOwnerPolicy({ ownerPolicy: { threshold: 2, byType: { AUTHORITY_REVOKED: 1 } } });
  await owner.revoke("spare");
  const needed = [];
  const two = open({ authorize: async (prepared) => { needed.push(prepared.required); return [await core.authorizeControlEvent(O2, prepared)]; } });
  for (const id of ["stop-root", "stop-global"]) {
    await assert.rejects(owner.revoke(id), code("CONTROL_AUTHORIZATION_INVALID"), `${id}: one signature`);
    assert.equal(owner.authorize(Q).decision, "DENY");
    await two.revoke(id);
    assert.equal(owner.exportHistory().at(-1).data.additionalControlAuthorizations.length, 1);
  }
  assert.deepEqual(needed, [2, 2]);
  assert.equal(owner.authorize(Q).decision, "ALLOW");
  assert.equal(owner.verify().ok, true);
});

test("requireOnOpen: a fresh process asks the witness before it reads the prohibition; a rolled-back copy lifts nothing", async (t) => {
  const w = await startFakeWitness({ seed: 7610 });
  t.after(() => w.close());
  const { owner, config, open } = await setup(t, { create: { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "sync", requireOnOpen: true, cacheMs: 0 } } });
  const copy = `${config.historyFile}.copy`, files = ["", ".head", ".witness.json"];
  for (const suffix of files) cpSync(config.historyFile + suffix, copy + suffix);
  await owner.createAgent({ id: "cal" });
  resetWitnessViews(); // a new process: nothing was asked yet
  const fresh = open();
  assert.throws(() => fresh.authorize(Q), code("WITNESS_UNAVAILABLE", "NOT_CHECKED"));
  const { head } = await fresh.revoke("stop-global");
  assert.deepEqual(w.latest(openHistoryStore(config.historyFile, { inspect: true, witness: false }).state().eventHistoryHashes[0]), head, "asked, written and witnessed");
  resetWitnessViews();
  for (const suffix of files) cpSync(copy + suffix, config.historyFile + suffix);
  const before = readFileSync(config.historyFile, "utf8");
  await assert.rejects(open().revoke("stop-global"), code("ROLLBACK_DETECTED", "WITNESS_AHEAD"));
  assert.equal(readFileSync(config.historyFile, "utf8"), before);
});

test("nobody but the owner lifts it: without the owner key, with an agent's key, or with the policy source's name and another key it is refused", async (t) => {
  const { owner, config, open } = await setup(t);
  const state = openHistoryStore(config.historyFile, { inspect: true, witness: false }).state();
  const prepared = await owner.prepareControlEvent({ type: "AUTHORITY_REVOKED", data: { authorityId: "stop-global", revokerId: state.genesis.globalPolicySourceId } });
  const stranger = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:1", `0x${"77".repeat(32)}`));
  const forged = await core.authorizeControlEvent(stranger, prepared);
  await assert.rejects(owner.submitControlEvent(prepared, [forged]), code("CONTROL_AUTHORIZATION_INVALID"));
  const store = openHistoryStore(config.historyFile, {}); // no signer: as a runtime session, a delegated agent or a hook's session has it
  t.after(() => store.close());
  for (const data of [prepared.event.data, { ...prepared.event.data, controlAuthorization: forged }, { authorityId: "stop-global", revokerId: "bea", controlAuthorization: forged }]) {
    assert.throws(() => store.append({ ...prepared.event, data }), (e) => ["CONTROL_AUTHORIZATION_INVALID", "EVENT_DATA_INVALID"].includes(e.code));
  }
  rmSync(ownerKeyPathFor(config.historyFile));
  await assert.rejects(async () => open().revoke("stop-global"), code("KEY_UNAVAILABLE"));
  assert.equal(openHistoryStore(config.historyFile, { inspect: true, witness: false }).state().events.length, state.events.length);
  assert.equal(owner.authorize(Q).evidence.code, "PROHIBITED");
});
