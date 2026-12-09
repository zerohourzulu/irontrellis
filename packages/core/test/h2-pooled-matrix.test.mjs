// RULING-H2-ACCEPTANCE-01 §4 (Astra-Sec 20261109T165437Z): a pooled store (the gateway's execution pool: CHECKPOINT_RESUME,
// EXECUTION_PREFIX_DIGEST, pooled prefix checks) must judge every change to the history and its side files exactly as a fresh
// handle does. The probe is a write under the writer lock that the store must refuse either way: a pin or anchor problem
// refuses it with that problem; without one, the event's own validation refuses it. So the two outcomes are equal exactly when
// the pooled handle judged the files as a fresh one would, and nothing is ever written.
import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, truncateSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { storeCounters, resetStoreCountersForTests } from "#test-seams";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { openHistoryStore, enablePooledPrefixChecks, EXECUTION_PREFIX_DIGEST } = await import("../src/store.ts");
const { anchorsPathFor } = await import("../src/anchor.ts");

const history = async (t, name, agents = 5) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), `irontrellis-h2m-${name}-`)));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operator", controller: "host", now: Date.now, witness: false });
  for (let i = 0; i < agents; i += 1) await owner.createAgent({ id: `agent:${i}` });
  return { dir, historyFile, owner };
};
const options = (allowUnpinned) => ({ trust: "CHECKPOINT_RESUME", witness: false, ...(allowUnpinned ? { allowUnpinned: true } : {}), [EXECUTION_PREFIX_DIGEST]: true });
const pooled = (historyFile, allowUnpinned = false) => { const store = openHistoryStore(historyFile, options(allowUnpinned)); enablePooledPrefixChecks(store); return store; };
const JUNK = Object.freeze({ id: "h2-matrix-probe", type: "AGENT_CREATED", timestamp: 1, data: {} });
const probe = (store) => {
  try { store.withExclusiveWriter((writer) => writer.appendAtExpectedHead(JUNK, store.head())); return "WROTE"; }
  catch (error) { return error?.code ?? error?.name; }
};
const fresh = (historyFile, allowUnpinned = false) => {
  let store;
  try { store = openHistoryStore(historyFile, options(allowUnpinned)); } catch (error) { return `open:${error?.code ?? error?.name}`; }
  try { return probe(store); } finally { store.close(); }
};
const outcome = (store) => { const r = probe(store); return r; };
const sameAsFresh = (store, historyFile, allowUnpinned, label) => {
  const before = readFileSync(historyFile);
  const p = outcome(store), f = fresh(historyFile, allowUnpinned);
  // A fresh open that refuses at open is the pooled handle's refusal at its check: compare the codes.
  assert.equal(p, f.replace(/^open:/, ""), `${label}: pooled ${p}, fresh ${f}`);
  assert.notEqual(p, "WROTE", `${label}: the probe never writes`);
  assert.deepEqual(readFileSync(historyFile), before, `${label}: nothing written`);
  return p;
};

// ---- item 1: #pinProblem parity (invalid -> repaired) under allowUnpinned
test("H2 parity: a deleted pin (MISSING, tolerated by allowUnpinned) and then the pin restored: the pooled handle accepts again, as a fresh one", async (t) => {
  const h = await history(t, "pin");
  const store = pooled(h.historyFile, true); t.after(() => store.close());
  const control = sameAsFresh(store, h.historyFile, true, "control");
  const pin = readFileSync(`${h.historyFile}.head`);
  unlinkSync(`${h.historyFile}.head`);
  const missing = sameAsFresh(store, h.historyFile, true, "pin deleted");
  assert.notEqual(missing, control, "a missing pin is a problem the write reports");
  writeFileSync(`${h.historyFile}.head`, pin, { mode: 0o600 });
  assert.equal(sameAsFresh(store, h.historyFile, true, "pin restored"), control, "repaired: accepted again (no stale pin problem)");
});

test("H2 parity: an unreadable anchor log (tolerated by allowUnpinned) and then removed: the pooled handle accepts again, as a fresh one", async (t) => {
  const h = await history(t, "anchor");
  const store = pooled(h.historyFile, true); t.after(() => store.close());
  const control = sameAsFresh(store, h.historyFile, true, "control");
  const anchors = anchorsPathFor(h.historyFile);
  let saved; try { saved = readFileSync(anchors); } catch { saved = undefined; }
  writeFileSync(anchors, "{ not an anchor log\n", { mode: 0o600 });
  const broken = sameAsFresh(store, h.historyFile, true, "anchor log unreadable");
  assert.notEqual(broken, control, "an unreadable anchor log is a problem the write reports");
  if (saved === undefined) unlinkSync(anchors); else writeFileSync(anchors, saved, { mode: 0o600 });
  assert.equal(sameAsFresh(store, h.historyFile, true, "anchor log repaired"), control, "repaired: accepted again");
});

// ---- item 2: the exact-head matrix (each case on its own history; the pooled handle was opened and checked before the change)
const CASES = {
  "rename-over (another history at the path)": async (h, t) => { const other = await history(t, "other"); other.owner.close(); renameSync(other.historyFile, h.historyFile); },
  "truncate": async (h) => { truncateSync(h.historyFile, statSync(h.historyFile).size - 10); },
  "truncate then restore the same bytes": async (h) => { const b = readFileSync(h.historyFile); truncateSync(h.historyFile, b.length - 10); writeFileSync(h.historyFile, b); },
  "mtime-only touch": async (h) => { const s = statSync(h.historyFile); utimesSync(h.historyFile, s.atime, new Date(s.mtimeMs + 60_000)); },
  "one prefix byte changed (same size)": async (h) => { const b = readFileSync(h.historyFile); const i = Math.floor(b.length / 3); b[i] = b[i] === 0x41 ? 0x42 : 0x41; writeFileSync(h.historyFile, b); },
  "same bytes, new inode (path identity changes)": async (h) => { copyFileSync(h.historyFile, `${h.historyFile}.copy`); renameSync(`${h.historyFile}.copy`, h.historyFile); },
  "appended by another writer": async (h) => { await h.owner.createAgent({ id: "agent:later" }); },
  ".head modified": async (h) => { writeFileSync(`${h.historyFile}.head`, "{\"version\":\"bogus\"}\n"); },
  ".head replaced by an older pin": async (h) => { /* set up below */ },
  ".head deleted": async (h) => { unlinkSync(`${h.historyFile}.head`); },
  ".migrated created": async (h) => { writeFileSync(`${h.historyFile}.migrated`, "{\"version\":\"irontrellis-migrated/1\",\"target\":\"elsewhere.jsonl\"}\n"); },
  "anchor log changed (unreadable)": async (h) => { writeFileSync(anchorsPathFor(h.historyFile), "garbage\n"); },
  "witness side file changed (a policy requiring a witness)": async (h) => {
    writeFileSync(`${h.historyFile}.witness.json`, JSON.stringify({ version: "irontrellis-witness-state/1", policy: { witnesses: [{ url: "http://127.0.0.1:9", verifierKey: "witness.example+00000000+AAAA" }], quorum: 1, mode: "sync", requireOnOpen: true }, witnesses: {}, pending: [] }));
  },
};
for (const [name, change] of Object.entries(CASES)) {
  for (const allowUnpinned of [false, true]) {
    test(`H2 matrix: ${name}${allowUnpinned ? " (allowUnpinned)" : ""}: the pooled handle's judgment equals a fresh handle's`, async (t) => {
      const h = await history(t, "m");
      let olderPin;
      if (name.startsWith(".head replaced")) { olderPin = readFileSync(`${h.historyFile}.head`); await h.owner.createAgent({ id: "agent:newer" }); }
      const store = pooled(h.historyFile, allowUnpinned); t.after(() => store.close());
      sameAsFresh(store, h.historyFile, allowUnpinned, `${name}: control`);
      resetStoreCountersForTests();
      if (olderPin !== undefined) writeFileSync(`${h.historyFile}.head`, olderPin); else await change(h, t);
      const result = sameAsFresh(store, h.historyFile, allowUnpinned, name);
      const counters = { prefixHashes: storeCounters.poolPrefixHashes, prefixBytes: storeCounters.poolPrefixBytes, reloads: storeCounters.poolReloads, resumes: storeCounters.resumes, fullReplays: storeCounters.fullReplays };
      t.diagnostic(`${name}${allowUnpinned ? " (allowUnpinned)" : ""}: ${result} ${JSON.stringify(counters)}`);
      h.owner.close();
    });
  }
}
