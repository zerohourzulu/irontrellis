// The round that finds a rollback or a split view seals no answer, whichever witness gave it, so every later program asks again.
// Here in one process with a fresh view per opening; the command line is in packages/witness, the whole hook in packages/hooks.
// Two witnesses, quorum 2: A holds the records the copy lacks, B is as old as the copy.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const ownerApi = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { keyPairFromPrivateKey } = await import("../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../src/signer.ts");
const fmt = (o) => ({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...o });
let tick = Date.now(), seed = 610;
const now = () => (tick = Math.max(tick + 1, Date.now()));
const codeOf = (p) => p.then(() => "ok", (e) => e.code);

/** An owner signer; `async`: only the asynchronous call, as an ssh-agent or a key service has. `beforeSeal` runs before each seal. */
function signerOf({ async = false, beforeSeal } = {}) {
  const base = signerFromKeyPair(keyPairFromPrivateKey("ed25519", "owner:alarm", "0x" + "6a".repeat(32))), seals = [];
  if (!async) return { signer: base, seals };
  return { seals, signer: Object.freeze({ keyId: base.keyId, scheme: base.scheme, credential: base.credential,
    signHash: async (hash, context) => {
      if (context?.purpose === "cache-seal") { seals.push(hash); await beforeSeal?.(); }
      return base.signHash(hash, context);
    } }) };
}

async function setup(t, { signer = signerOf().signer, requireOnOpen = true } = {}) {
  const [a, b] = await Promise.all(["a", "b"].map((name) => startFakeWitness({ name: `alarm-${name}`, seed: ++seed })));
  t.after(() => Promise.all([a.close(), b.close()]));
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-walarm-"))));
  const historyFile = join(dir, "history.jsonl"), statePath = witnessStatePathFor(historyFile);
  const options = fmt({ historyFile, domain: ownerApi.createLocalDomain(fmt({})), owner: "owner", controller: "controller", now, signer });
  const owner = await ownerApi.createLocalOwner(options);
  t.after(() => owner.close());
  await owner.addWitness({ url: a.url, verifierKey: a.verifierKey }, { mode: "sync" });
  await owner.addWitness({ url: b.url, verifierKey: b.verifierKey }, { quorum: 2, requireOnOpen, cacheMs: 60_000 });
  await owner.createAgent({ id: "agent:1" });
  await owner.flush();
  const open = () => { const handle = ownerApi.openLocalOwner(options); t.after(() => handle.close()); return handle; };
  const files = () => readdirSync(dir).filter((f) => f.startsWith("history.jsonl") && !f.endsWith(".lock")).map((f) => [join(dir, f), readFileSync(join(dir, f))]);
  const put = (saved) => { for (const [path, bytes] of saved) writeFileSync(path, bytes, { mode: 0o600 }); };
  const entry = (w) => Object.values(readWitnessState(statePath).witnesses).find((e) => e.verifierKey === w.verifierKey);
  /** No answer in the side file, and (unless `views` stay) a process that knows nothing: whoever opens now has to ask. */
  const forget = ({ views = false } = {}) => {
    const doc = JSON.parse(readFileSync(statePath, "utf8"));
    for (const e of Object.values(doc.witnesses)) delete e.latest;
    writeFileSync(statePath, JSON.stringify(doc), { mode: 0o600 });
    if (!views) resetWitnessViews();
  };
  return { a, b, historyFile, owner, open, files, put, entry, forget };
}
/** The older copy is back with its side file; A holds the records after it, B missed them. Returns the right copy's files. */
async function rolledBack(h, { answersKept = false } = {}) {
  const old = h.files();
  h.b.down = true;
  for (const id of ["agent:2", "agent:3"]) await codeOf(h.owner.createAgent({ id }));
  await codeOf(h.owner.flush());
  const right = h.files();
  h.owner.close();
  h.b.down = false;
  h.put(old);
  resetWitnessViews();
  if (!answersKept) h.forget();
  const { head, eventHistoryHashes } = openHistoryStore(h.historyFile, { inspect: true, witness: false }).state();
  assert.ok(h.a.latest(eventHistoryHashes[0]).position > head.position, "guard: A is ahead of the copy");
  assert.ok(h.b.latest(eventHistoryHashes[0]).position <= head.position, "guard: B is not");
  return right;
}

test("a check that finds the rollback stores the other witness's answer unsealed: every later process asks and finds it again", async (t) => {
  const h = await setup(t);
  await rolledBack(h);
  for (const name of ["first", "second", "third"]) {
    resetWitnessViews();
    const next = h.open();
    assert.equal(next.witnessStatus().checkRequired, true, `${name}: has to ask`);
    assert.equal(await codeOf(next.checkWitnesses()), "ROLLBACK_DETECTED", name);
    assert.ok(h.entry(h.b).latest, "guard: B's answer is stored");
    assert.equal(h.entry(h.b).latest.seal, undefined, name);
  }
});

test("contrast: with A only unreachable, B's answer is sealed and counts, as before (the price of quorum 2)", async (t) => {
  const h = await setup(t);
  await rolledBack(h);
  h.a.down = true;
  assert.equal(await codeOf(h.open().checkWitnesses()), "ok");
  assert.ok(h.entry(h.b).latest.seal);
  resetWitnessViews();
  assert.equal(h.open().witnessStatus().checkRequired, false);
});

test("in one process: a handle opened after the finding asks too; with the right copy back, one good check is enough for the next ones", async (t) => {
  const h = await setup(t), right = await rolledBack(h);
  assert.equal(await codeOf(h.open().checkWitnesses()), "ROLLBACK_DETECTED");
  const second = h.open();
  assert.equal(second.witnessStatus().checkRequired, true, "B's answer in this process's memory doesn't open the copy");
  assert.equal(await codeOf(second.checkWitnesses()), "ROLLBACK_DETECTED");
  h.put(right);
  const healed = h.open();
  assert.equal(await codeOf(healed.checkWitnesses({ force: true })), "ok");
  assert.equal(h.open().witnessStatus().checkRequired, false);
  assert.equal(await codeOf(healed.createAgent({ id: "agent:4" })), "ok");
});

test("a verification that reports the rollback seals nothing either (it raises no alarm), and a handle opened after it has to ask", async (t) => {
  const h = await setup(t);
  await rolledBack(h, { answersKept: true });
  const reader = h.open(); // reads the copy from the answers saved with it
  assert.equal(reader.witnessStatus().checkRequired, false, "guard");
  h.forget({ views: true });
  const report = await reader.verifyWithWitnesses();
  assert.ok(JSON.stringify(report).includes("REMOTE_WITNESS_ROLLBACK"), "guard: the verification saw it");
  assert.ok(h.entry(h.b).latest, "guard: B's answer is stored");
  assert.equal(h.entry(h.b).latest.seal, undefined);
  assert.equal(h.open().witnessStatus().checkRequired, true);
});

test("with an asynchronous signer, whose checks seal nothing: with the right copy back, one good check opens the next handles of this process", async (t) => {
  const h = await setup(t, { signer: signerOf({ async: true }).signer }), right = await rolledBack(h);
  assert.equal(await codeOf(h.open().checkWitnesses()), "ROLLBACK_DETECTED");
  h.put(right);
  assert.equal(await codeOf(h.open().checkWitnesses({ force: true })), "ok");
  assert.equal(h.open().witnessStatus().checkRequired, false);
});

test("an asynchronous signer isn't asked for a seal after a rollback", async (t) => {
  const s = signerOf({ async: true }), h = await setup(t, { signer: s.signer, requireOnOpen: false });
  assert.ok(s.seals.length > 0, "guard: this signer seals");
  await rolledBack(h);
  const owner = h.open(), before = s.seals.length;
  assert.equal(await codeOf(owner.flush()), "ROLLBACK_DETECTED");
  owner.close();
  assert.equal(s.seals.length, before);
  assert.ok(h.entry(h.b).latest, "guard: B's answer is stored");
  assert.equal(h.entry(h.b).latest.seal, undefined);
});

test("a seal that an asynchronous signer returns after the alarm is not written", async (t) => {
  let release, reached, armed = false;
  const gate = new Promise((done) => { release = done; }), asked = new Promise((done) => { reached = done; });
  const s = signerOf({ async: true, beforeSeal: async () => { if (!armed) return; reached(); await gate; } });
  const h = await setup(t, { signer: s.signer, requireOnOpen: false });
  armed = true;
  const flushed = codeOf(h.owner.createAgent({ id: "agent:2" }).then(() => h.owner.flush()));
  await asked;
  assert.equal(h.entry(h.b).latest.seal, undefined, "guard: the answer waits for its seal");
  h.a.splitView();
  h.b.down = true;
  assert.equal(await codeOf(h.owner.checkWitnesses({ force: true })), "WITNESS_SPLIT_VIEW");
  release();
  await flushed;
  h.owner.close();
  assert.equal(h.entry(h.b).latest.seal, undefined);
});
