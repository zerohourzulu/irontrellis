// 1.0.0-rc.3 (Astra-Sec task 4, finding 2): the official client refuses an ALREADY_WITNESSED receipt whose held statement
// has the same head hash and position but another canonicalTime. The fake witness answers by hash and position only (it is
// the lying witness here): the test first makes it hold a retimed statement, then submits the genuine one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const { createLocalOwner: createLocalOwnerDefault, createLocalDomain: createLocalDomainDefault } = await import("../src/owner.ts");
const createLocalOwner = (options) => createLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const createLocalDomain = (options = {}) => createLocalDomainDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const { openHistoryStore: openHistoryStoreStrict } = await import("../src/store.ts");
const openHistoryStore = (path, options = {}) => openHistoryStoreStrict(path, { readOnlyFormats: false, [FORMAT1_TEST_TOOLING]: true, ...options });
const { loadOwnerKeyFile, ownerKeyPathFor } = await import("../src/signer.ts");
const { remoteWitness } = await import("../src/witness-client.ts");
const { signStatement } = await import("../src/witness-session.ts");
const { signHeadStatement, HEAD_STATEMENT_VERSION } = await import("../src/transparency/index.ts");

async function history(events = 2) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "wclient-t4-")));
  const historyFile = join(directory, "history.jsonl");
  let clock = 1_000;
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "owner", controller: "controller", now: () => (clock += 1), witness: false });
  for (let n = 0; n < events; n += 1) await owner.createAgent({ id: `agent:${n}` });
  const signer = loadOwnerKeyFile(ownerKeyPathFor(historyFile));
  return { signer, state: openHistoryStore(historyFile, { witness: false }).state() };
}

test("a retimed ALREADY_WITNESSED receipt (same hash and position, another canonicalTime) is WITNESS_INVALID_RESPONSE; the genuine one is accepted", async (t) => {
  const w = await startFakeWitness();
  t.after(() => w.close());
  const h = await history(2);
  const state = h.state;
  const c = remoteWitness({ url: w.url, verifierKey: w.verifierKey });
  await c.register(state.events[0]);

  // Control: a witness that holds the genuine statement answers ALREADY_WITNESSED and the client accepts it.
  const genuine = await signStatement(h.signer, state, null);
  assert.equal((await c.submit(genuine)).status, "APPENDED");
  assert.equal((await c.submit(genuine)).status, "ALREADY_WITNESSED");

  // A second history whose held statement is the same head retimed by one unit (signed by the owner key, so it is held).
  const other = await history(2);
  const otherState = other.state;
  await c.register(otherState.events[0]);
  const real = await signStatement(other.signer, otherState, null);
  const retimed = await signHeadStatement(other.signer, Object.freeze({
    version: HEAD_STATEMENT_VERSION, historyId: real.statement.historyId, domain: real.statement.domain,
    head: { ...real.statement.head, canonicalTime: real.statement.head.canonicalTime + 1 }, previous: null,
  }));
  assert.equal(retimed.statement.head.hash, real.statement.head.hash);
  assert.equal(retimed.statement.head.position, real.statement.head.position);
  const planted = await fetch(`${w.url}/v1/histories/${real.statement.historyId}/heads`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(retimed) });
  assert.equal(planted.status, 201, await planted.text());

  const checkpointBefore = await c.checkpoint();
  await assert.rejects(c.submit(real), (e) => e.code === "WITNESS_INVALID_RESPONSE" && /states another head/.test(e.message), "the retimed receipt is refused");
  // The refused answer appended nothing, and the client still reads the same checkpoint.
  assert.equal((await c.checkpoint()).size, checkpointBefore.size);
});
