// What one handle of a program learned from a witness holds for all its handles: once the head of a later copy is known here, no
// handle opened before answers from an older copy put back (docs/reference/api-witness-custody.md). The ways out go on working.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const core = await import("../src/index.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { openConfiguredEventStore } = await import("../src/adapter.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { readWitnessState } = await import("../src/witness-state.ts");
let seed = 910;
const ask = { actor: "bea", action: "write", resource: "notes" };
const decide = (store) => core.observeState(store.state(), { at: Date.now() }).authorize(ask).decision;
const said = (fn) => { try { return fn(); } catch (error) { return error.code + " " + error.detail?.reason; } };
const codeOf = (p) => p.then(() => "ok", (error) => error.code + " " + error.detail?.reason);
const AHEAD = "ROLLBACK_DETECTED WITNESS_AHEAD";

/** A history with one permission, bound to `count` witnesses, and three kinds of handles opened before anything happens. */
async function setup(t, { count = 1, policy = {}, open = {} } = {}) {
  const witnesses = await Promise.all(Array.from({ length: count }, () => startFakeWitness({ name: "view-" + ++seed, seed })));
  t.after(() => Promise.all(witnesses.map((w) => w.close())));
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-wview-")))), historyFile = join(dir, "history.jsonl");
  const base = { historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: Date.now };
  const opened = [], keep = (handle) => { opened.push(handle); return handle; };
  t.after(() => { for (const handle of opened) handle.close(); });
  const owner = keep(await core.createLocalOwner({ ...base, witness: { witnesses: witnesses.map(({ url, verifierKey }) => ({ url, verifierKey })), mode: "sync", ...policy } }));
  const key = core.generateKeyPair("ed25519", "key:bea");
  await owner.createAgent({ id: "bea" });
  await owner.createRole({ id: "worker" });
  await owner.appoint({ agent: "bea", role: "worker", tenure: "shift:1", number: 1 });
  await owner.admitRuntime({ agent: "bea", session: "session:bea", epoch: 1, key: "key:bea", credential: key.credential, expiresAt: Date.now() + 3_600_000 });
  await owner.grant({ id: "g1", to: "bea", actions: ["write"], resources: ["notes"], expiresAt: Date.now() + 3_600_000 });
  const handles = {
    store: keep(openHistoryStore(historyFile, open)),
    configured: keep(openConfiguredEventStore({ ...base, ...open, session: "session:bea", signHash: core.signHashWith(key) })),
    owner: keep(core.openLocalOwner({ ...base, ...open })),
  };
  const answers = () => ({ store: said(() => decide(handles.store)), configured: said(() => decide(handles.configured)), owner: said(() => handles.owner.authorize(ask).decision) });
  const names = () => readdirSync(dir).filter((f) => f.startsWith("history.jsonl") && !f.includes("owner-") && !f.endsWith("lock"));
  const files = () => names().map((f) => [f, readFileSync(join(dir, f))]);
  const put = (saved) => {
    for (const f of names()) if (!saved.some(([name]) => name === f)) rmSync(join(dir, f));
    for (const [name, bytes] of saved) writeFileSync(join(dir, name), bytes, { mode: 0o600 });
  };
  return { witnesses, w: witnesses[0], dir, historyFile, base, owner, handles, answers, files, put, keep, open: (extra = {}) => keep(core.openLocalOwner({ ...base, ...extra })) };
}
const all = (answer) => ({ store: answer, configured: answer, owner: answer });
/** The permission is withdrawn and witnessed; then the copy from before it is back. `known`: a handle of this process learned the later head. */
async function rolledBack(h, { known = true, keepSide = false } = {}) {
  assert.deepEqual(h.answers(), all("ALLOW"), "guard: the permission counts");
  const old = h.files();
  await h.owner.revoke("g1");
  if (known) assert.deepEqual(h.answers(), all("DENY"), "guard: withdrawn");
  const right = h.files();
  h.owner.close();
  if (!known) resetWitnessViews();
  h.put(keepSide ? [...old.filter(([f]) => !f.includes(".witness.json")), ...right.filter(([f]) => f.includes(".witness.json"))] : old);
  return { old, right };
}

test("three kinds of handles opened before: after another handle learned the later head, none answers ALLOW from the older copy", async (t) => {
  const h = await setup(t), { right } = await rolledBack(h);
  assert.deepEqual(h.answers(), all(AHEAD));
  h.put(right);
  assert.deepEqual(h.answers(), all("DENY"), "with the right copy back every handle goes on");
});

test("the later head is first met by the check that finds the rollback: the other open handles refuse too, and one opened after it", async (t) => {
  const h = await setup(t), { right } = await rolledBack(h, { known: false });
  assert.deepEqual(h.answers(), all("ALLOW"), "guard: nobody in this process has asked yet (known: reads don't ask without requireOnOpen)");
  assert.equal(await codeOf(h.keep(openHistoryStore(h.historyFile)).checkWitnesses({ force: true })), AHEAD);
  assert.deepEqual(h.answers(), all(AHEAD));
  const later = h.open();
  assert.equal(said(() => later.authorize(ask)), "WITNESS_UNAVAILABLE NOT_CHECKED", "it has to ask first, without requireOnOpen too");
  assert.equal(await codeOf(later.checkWitnesses()), AHEAD);
  assert.equal(await codeOf(h.handles.store.checkWitnesses()), AHEAD, "and a check doesn't take this handle's own older answer");
  h.put(right);
  assert.equal(said(() => decide(h.handles.configured)), "DENY");
  assert.equal(await codeOf(h.open().checkWitnesses({ force: true })), "ok");
});

test("only the history is put back and the side file kept the later head: handles that read the later history refuse without being told", async (t) => {
  const h = await setup(t), { right } = await rolledBack(h, { keepSide: true });
  resetWitnessViews();
  assert.deepEqual(h.answers(), all(AHEAD));
  assert.deepEqual(h.answers(), all(AHEAD), "and go on refusing");
  h.put(right);
  assert.deepEqual(h.answers(), all("DENY"));
});

test("only the history is put back: handles that never read the later one refuse once another handle was refused for the side file", async (t) => {
  const h = await setup(t), { right } = await rolledBack(h, { known: false, keepSide: true });
  assert.deepEqual(h.answers(), all("ALLOW"), "guard: for these handles nothing has changed");
  assert.equal(said(() => h.open()), AHEAD);
  assert.deepEqual(h.answers(), all(AHEAD));
  h.put(right);
  assert.deepEqual(h.answers(), all("DENY"));
});

for (const how of ["check", "verification"]) for (const broken of ["damaged", "a dangling link"]) test(`the pending rotation file becomes ${broken} while a ${how} meets the later head: no handle goes on once it is gone`, { skip: broken !== "damaged" && process.platform === "win32" ? "a link needs a right of its own on Windows" : false }, async (t) => {
  const h = await setup(t);
  await rolledBack(h, { known: false });
  const pending = h.historyFile + ".rotation.pending.json", other = h.keep(openHistoryStore(h.historyFile));
  assert.deepEqual(h.answers(), all("ALLOW"), "guard: nobody in this process has asked yet");
  h.w.onRequest = async () => { if (broken === "damaged") writeFileSync(pending, "no record\n", { mode: 0o600 }); else symlinkSync(join(h.dir, "nowhere"), pending); };
  if (how === "check") assert.notEqual(await codeOf(other.checkWitnesses({ force: true })), "ok");
  else assert.notEqual(await other.verifyWithWitnesses().then((report) => report.ok, () => false), true);
  assert.deepEqual(h.answers(), all(broken === "damaged" ? AHEAD : "READ_UNAVAILABLE undefined"));
  rmSync(pending);
  assert.deepEqual(h.answers(), all(AHEAD));
});

test("a handle opened after the finding is told to ask, not to use a saved answer", async (t) => {
  const h = await setup(t);
  await rolledBack(h, { known: false });
  await codeOf(h.handles.store.checkWitnesses({ force: true }));
  const later = h.open();
  assert.throws(() => later.authorize(ask), (e) => e.code === "WITNESS_UNAVAILABLE" && e.detail.reason === "NOT_CHECKED" && /met it\): await checkWitnesses\(\) before reading$/.test(e.message) && !/cacheMs/.test(e.message));
});

test("a refusal for one history doesn't make the handles of another one read their side file again", async (t) => {
  const refused = await setup(t), h = await setup(t);
  // Something only a new look at the side file would find: it shows whether the open handles looked.
  const side = h.historyFile + ".witness.json", doc = JSON.parse(readFileSync(side, "utf8"));
  Object.values(doc.witnesses)[0].splitView = { detectedAt: Date.now(), message: "planted" };
  writeFileSync(side, JSON.stringify(doc), { mode: 0o600 });
  await rolledBack(refused, { known: false, keepSide: true });
  assert.equal(said(() => refused.open()), AHEAD, "guard: the other history is refused for its side file");
  assert.deepEqual(h.answers(), all("ALLOW"), "they didn't look");
  assert.equal(said(() => h.open()), "WITNESS_SPLIT_VIEW undefined");
  assert.deepEqual(h.answers(), all("WITNESS_SPLIT_VIEW undefined"), "contrast: a refusal for their own history makes them look");
});

test("a verification that reports the rollback counts for the other handles as well", async (t) => {
  const h = await setup(t);
  await rolledBack(h, { known: false });
  assert.ok(JSON.stringify(await h.handles.owner.verifyWithWitnesses()).includes("REMOTE_WITNESS_ROLLBACK"), "guard");
  assert.equal(said(() => decide(h.handles.store)), AHEAD);
  assert.equal(said(() => decide(h.handles.configured)), AHEAD);
});

test("unchanged: a handle with the witnesses off and an inspector that reads past witness findings still answer from the older copy", async (t) => {
  const h = await setup(t);
  const off = h.keep(openHistoryStore(h.historyFile, { witness: false })), inspector = h.keep(openHistoryStore(h.historyFile, { inspect: true }));
  await rolledBack(h);
  assert.equal(said(() => decide(off)), "ALLOW");
  assert.equal(said(() => decide(inspector)), "ALLOW");
  assert.equal(said(() => decide(h.handles.store)), AHEAD, "contrast");
});

test("requireOnOpen: a handle whose first check is still open asks for itself, and its check refuses", async (t) => {
  const h = await setup(t, { policy: { requireOnOpen: true } });
  await rolledBack(h, { known: false });
  const first = h.open();
  assert.equal(await codeOf(first.checkWitnesses()), AHEAD);
  const second = h.open();
  assert.equal(second.witnessStatus().checkRequired, true);
  assert.equal(said(() => second.authorize(ask)), "WITNESS_UNAVAILABLE NOT_CHECKED");
  assert.equal(await codeOf(second.checkWitnesses()), AHEAD);
});

test("way out, an accepted loss: the recovery handle removes the witness, and the handles opened before go on with the accepted copy", async (t) => {
  const h = await setup(t);
  await rolledBack(h);
  assert.deepEqual(h.answers(), all(AHEAD));
  assert.equal(said(() => h.open()), AHEAD);
  const recovery = h.open({ witnessRecovery: true });
  await recovery.removeWitness(h.w.url, { acceptRemoteLoss: true, reason: "restored the last backup" });
  assert.deepEqual(h.answers(), all("ALLOW"), "the owner accepted this copy");
  assert.equal(h.open().authorize(ask).decision, "ALLOW");
  assert.equal(await codeOf(recovery.revoke("g1")), "ok");
  assert.deepEqual(h.answers(), all("DENY"));
});

test("way out, an accepted loss: a handle whose own options still name the removed witness isn't locked by what others learned", async (t) => {
  const h = await setup(t);
  const named = h.keep(openHistoryStore(h.historyFile, { witness: { witnesses: [{ url: h.w.url, verifierKey: h.w.verifierKey }] } }));
  await rolledBack(h, { known: false });
  assert.equal(await codeOf(h.keep(openHistoryStore(h.historyFile)).checkWitnesses({ force: true })), AHEAD);
  assert.equal(said(() => decide(named)), AHEAD);
  await h.open({ witnessRecovery: true }).removeWitness(h.w.url, { acceptRemoteLoss: true, reason: "restored the last backup" });
  const after = said(() => decide(named));
  assert.equal(after, "WITNESS_UNAVAILABLE NOT_CHECKED", "the binding changed: this handle asks for itself");
  resetWitnessViews();
  assert.equal(said(() => decide(named)), after, "the same without what others learned");
});

test("way out, a witness removed or replaced without a loss: what it told this process locks nothing", async (t) => {
  const h = await setup(t), next = await startFakeWitness({ name: "view-next", seed: ++seed });
  t.after(() => next.close());
  await h.owner.addWitness({ url: next.url, verifierKey: next.verifierKey }, {});
  await h.owner.removeWitness(h.w.url);
  await h.owner.revoke("g1");
  await h.owner.flush();
  for (const handle of [h.handles.store, h.handles.configured, h.handles.owner]) await handle.checkWitnesses();
  assert.deepEqual(h.answers(), all("DENY"));
  await h.owner.removeWitness(next.url);
  assert.deepEqual(h.answers(), all("DENY"));
  assert.equal(h.open().authorize(ask).decision, "DENY");
});

test("a replaced witness counts again in a copy from before its removal", async (t) => {
  const h = await setup(t), next = await startFakeWitness({ name: "view-next", seed: ++seed });
  t.after(() => next.close());
  const old = h.files();
  await h.owner.revoke("g1");
  await h.owner.addWitness({ url: next.url, verifierKey: next.verifierKey }, {});
  await h.owner.removeWitness(h.w.url);
  assert.deepEqual(h.answers(), { ...all("WITNESS_UNAVAILABLE NOT_CHECKED") }, "guard: a new binding asks first");
  h.owner.close();
  h.put(old);
  for (const answer of Object.values(h.answers())) assert.match(answer, /^(ROLLBACK_DETECTED|WITNESS_UNAVAILABLE) /);
});

test("the witness moved to another address and the later head was learned there: a copy from before the move is refused, by key", async (t) => {
  const h = await setup(t), { port, hostname } = new URL(h.w.url);
  const proxy = createServer((req, res) => {
    req.pipe(request({ host: hostname, port, path: req.url, method: req.method, headers: req.headers }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }));
  });
  await new Promise((done) => { proxy.listen(0, "127.0.0.1", done); });
  t.after(() => { proxy.closeAllConnections(); proxy.close(); });
  assert.deepEqual(h.answers(), all("ALLOW"), "guard: the permission counts");
  const old = h.files(), url = "http://127.0.0.1:" + proxy.address().port;
  await h.owner.addWitness({ url, verifierKey: h.w.verifierKey });
  await h.owner.revoke("g1");
  assert.deepEqual(h.owner.witnessStatus().witnesses.map((w) => w.url), [url], "guard: the later head was learned at the new address");
  h.owner.close();
  h.put(old); // it names the old address, as the handles opened before the move do
  assert.deepEqual(h.answers(), all(AHEAD));
  assert.match(said(() => h.open().authorize(ask).decision), /^(ROLLBACK_DETECTED WITNESS_AHEAD|WITNESS_UNAVAILABLE NOT_CHECKED)$/);
});

test("a split view found by one handle refuses for all of them, opened before or after", async (t) => {
  const h = await setup(t), { right } = await rolledBack(h);
  h.w.splitView();
  h.put(right);
  assert.equal(await codeOf(h.handles.owner.checkWitnesses({ force: true })), "WITNESS_SPLIT_VIEW undefined");
  assert.deepEqual(h.answers(), all("WITNESS_SPLIT_VIEW undefined"));
  assert.equal(said(() => h.open()), "WITNESS_SPLIT_VIEW undefined");
});

test("nothing is signed or sealed for the older copy by a handle that has not met the finding itself", async (t) => {
  const h = await setup(t, { count: 2, policy: { quorum: 2 } }), [a, b] = h.witnesses, old = h.files();
  b.down = true;
  await codeOf(h.owner.revoke("g1"));
  h.owner.close();
  h.put(old);
  a.down = true;
  b.down = false;
  const signed = b.state.statements.length, entry = () => Object.values(readWitnessState(h.historyFile + ".witness.json").witnesses).find((w) => w.verifierKey === b.verifierKey).latest, { fetchedAt } = entry();
  assert.equal(await codeOf(h.handles.owner.checkWitnesses({ force: true })), AHEAD);
  assert.equal(await codeOf(h.handles.owner.verifyWithWitnesses()), AHEAD);
  assert.equal(b.state.statements.length, signed, "no statement for the older copy");
  assert.ok(entry().fetchedAt > fetchedAt, "guard: B, which missed the later head, answered");
  assert.equal(entry().seal, undefined, "its answer is not sealed: the next program asks again");
  assert.equal(await codeOf(h.handles.owner.revoke("g1")), AHEAD);
});

test("an honest second writer: handles that read between its writes, while others learn each new head, never refuse", async (t) => {
  const h = await setup(t), wrong = [];
  let stop = false, reads = 0;
  const learn = async (handle) => { while (!stop) { const code = await codeOf(handle.checkWitnesses({ force: true })); if (code !== "ok") wrong.push(code); } };
  const read = async () => { while (!stop) { for (const answer of Object.values(h.answers())) { reads++; if (answer !== "ALLOW") wrong.push(answer); } await new Promise(setImmediate); } };
  const running = [learn(h.handles.store), learn(h.open()), read()];
  for (let i = 0; i < 40; i++) await h.owner.createAgent({ id: "agent:" + i });
  stop = true;
  await Promise.all(running);
  assert.deepEqual(wrong, []);
  assert.ok(reads > 40, "guard: it read meanwhile");
});
