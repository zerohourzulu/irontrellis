// flush() and close(): a flush that the close overtook, or one on a closed handle, never says that the witnesses hold the head.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { createLocalOwner, createLocalDomain, openLocalOwner } = await import("../src/index.ts");
const { openHistoryStore } = await import("../src/store.ts");

/** An owner in async mode with one event that the witness doesn't hold yet (it was away). */
async function unsent(t, witnessed = true) {
  const dir = tracked(realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-flush-close-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const w = await startFakeWitness({ name: "flush-close", seed: 7900 });
  t.after(() => w.close());
  const config = { historyFile, domain: createLocalDomain(), owner: "operator", controller: "host", now: Date.now };
  const owner = await createLocalOwner({ ...config, ...(witnessed ? { witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } } : {}) });
  t.after(() => owner.close());
  if (witnessed) { await owner.flush(); w.down = true; }
  await owner.createAgent({ id: "agent:1" });
  w.down = false;
  const reader = openHistoryStore(historyFile, { inspect: true, witness: false });
  const head = reader.head(), id = reader.state().eventHistoryHashes[0];
  reader.close();
  return { w, owner, config, head, held: () => w.latest(id)?.position };
}
const closedFirst = (error) => error.code === "READ_UNAVAILABLE" && /closed before flush\(\) asked its remote witnesses/.test(error.message) && error.mayHaveCommitted === false;

test("flush started, then close at once: it rejects and nothing was sent; a new handle's flush sends it", async (t) => {
  const h = await unsent(t);
  const flushing = h.owner.flush();
  h.owner.close();
  await assert.rejects(flushing, closedFirst);
  assert.notEqual(h.held(), h.head.position, "the witness holds only the earlier head");
  await assert.rejects(h.owner.flush(), closedFirst, "a flush on the closed handle says so too");
  const again = openLocalOwner(h.config);
  try { await again.flush(); } finally { again.close(); }
  assert.equal(h.held(), h.head.position);
});

test("close while flush is asking the witness: it rejects, or the witness really holds the head", async (t) => {
  const h = await unsent(t);
  h.w.delayRequests(/./, 200);
  const flushing = h.owner.flush().then(() => "resolved", (error) => error.code);
  await new Promise((resolve) => setTimeout(resolve, 100));
  h.owner.close();
  const outcome = await flushing;
  t.diagnostic(outcome);
  if (outcome === "resolved") assert.equal(h.held(), h.head.position);
  else assert.match(outcome, /^(READ_UNAVAILABLE|WITNESS_UNAVAILABLE)$/);
});

test("flush awaited, then close: resolved, and the witness holds the head", async (t) => {
  const h = await unsent(t);
  await h.owner.flush();
  h.owner.close();
  assert.equal(h.held(), h.head.position);
});

test("without remote witnesses a flush that the close overtook resolves as before", async (t) => {
  const h = await unsent(t, false);
  const flushing = h.owner.flush();
  h.owner.close();
  await flushing;
});
