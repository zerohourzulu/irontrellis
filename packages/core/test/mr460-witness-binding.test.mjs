// MR-460 (the Coordinator's yes on binding the witness side file; MR-458 (a)'s point of use kept): readWitnessState reads the side
// file once through a handle and, where the profile rule applies, records the rule's verdict decided on that same handle with the
// document it returns (it never refuses there: readers open as before). The owner's registration, the one request that sends a
// side-file token, uses the verdict recorded with the read that gave the token, not the side file's name at registration time.
// The swap here: the side file's name is a link to a file outside the profile when the owner opens the history (the read that
// gives the policy and its token), and is replaced by an ordinary file inside the profile before the write that registers (where
// this account cannot make a file link, the rule's profile-folder seam moves instead; see the test).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";

const { createLocalOwner, openLocalOwner, createLocalDomain } = await import("../src/owner.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { updateWitnessState, witnessStatePathFor, storedPolicyOf } = await import("../src/witness-state.ts");
const { resetWitnessViews } = await import("../src/witness-session.ts");
const { normalizeWitnessPolicy } = await import("../src/witness-client.ts");
const WINDOWS = process.platform === "win32";
const RULE_PLATFORM = "IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", RULE_HOME = "IRONTRELLIS_TEST_PROFILE_RULE_HOME";
const TOKEN = "itw_synthetic_mr458_token";
let clock = 9_000_000;
const now = () => (clock += 1);

/** A recording proxy in front of `target` (a fake witness): every request line and every authorization header it gets. */
async function recordingProxy(t, target) {
  const seen = { requests: [], authorizations: [] };
  const server = createServer((req, res) => {
    seen.requests.push(`${req.method} ${req.url.split("?")[0]}`);
    if (req.headers.authorization !== undefined) seen.authorizations.push(req.headers.authorization);
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      const headers = { ...req.headers };
      for (const name of ["host", "content-length", "connection"]) delete headers[name];
      try {
        const answer = await fetch(target + req.url, { method: req.method, headers, body: req.method === "GET" || req.method === "HEAD" ? undefined : Buffer.concat(chunks), redirect: "manual" });
        const out = {};
        answer.headers.forEach((value, name) => { if (!["content-length", "connection", "transfer-encoding", "content-encoding"].includes(name)) out[name] = value; });
        res.writeHead(answer.status, out);
        res.end(Buffer.from(await answer.arrayBuffer()));
      } catch { res.writeHead(502); res.end(); }
    });
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => new Promise((done) => server.close(done)));
  return { seen, url: `http://127.0.0.1:${server.address().port}` };
}
/** Folders (final paths), the rule seams, the real witness (it needs TOKEN) and the edited one (any token) behind a recording proxy. */
async function setup(t, { rule = true } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "it-mr458-")));
  const profile = join(root, "profile"), outside = join(root, "outside");
  mkdirSync(profile); mkdirSync(outside);
  const saved = { [RULE_PLATFORM]: process.env[RULE_PLATFORM], [RULE_HOME]: process.env[RULE_HOME] };
  if (rule) { process.env[RULE_PLATFORM] = "win32"; process.env[RULE_HOME] = profile; }
  const witness = await startFakeWitness({ name: "mr458", seed: 458, token: TOKEN });
  const other = await startFakeWitness({ name: "mr458-edited", seed: 459 });
  t.after(async () => {
    for (const [name, value] of Object.entries(saved)) { if (value === undefined) delete process.env[name]; else process.env[name] = value; }
    resetWitnessViews();
    await witness.close(); await other.close();
    rmSync(root, { recursive: true, force: true });
  });
  const edited = await recordingProxy(t, other.url);
  return { profile, outside, witness, edited: { ...edited, verifierKey: other.verifierKey } };
}
/** Runs `fn` without the rule's seams (making a history, as its owner would before anyone edits the side file). */
async function withoutRule(fn) {
  const saved = { p: process.env[RULE_PLATFORM], h: process.env[RULE_HOME] };
  delete process.env[RULE_PLATFORM]; delete process.env[RULE_HOME];
  try { return await fn(); } finally { if (saved.p !== undefined) process.env[RULE_PLATFORM] = saved.p; if (saved.h !== undefined) process.env[RULE_HOME] = saved.h; }
}
/** A history in `dir` whose side file's policy names `url` and `verifierKey` with TOKEN (sync mode: an owner write asks it). */
async function history(dir, url, verifierKey, viaDir = dir) {
  const domain = createLocalDomain();
  await withoutRule(async () => {
    const owner = await createLocalOwner({ historyFile: join(dir, "h.jsonl"), domain, owner: "owner", controller: "controller", now, witness: false });
    await owner.createAgent({ id: "agent:0" });
  });
  updateWitnessState(witnessStatePathFor(join(dir, "h.jsonl")), undefined, (doc) => ({ ...doc, policy: storedPolicyOf(normalizeWitnessPolicy({ witnesses: [{ url, verifierKey, token: TOKEN, allowInsecureHttp: true }], mode: "sync" })) }));
  resetWitnessViews();
  const file = join(viaDir, "h.jsonl");
  return {
    ownerWrite: async (between) => {
      try {
        const owner = await openLocalOwner({ historyFile: file, domain, owner: "owner", controller: "controller", now });
        between?.();
        await owner.createAgent({ id: "agent:1" });
        return { wrote: true };
      } catch (error) { return { error }; }
    },
    readerOpen: async () => {
      const store = openHistoryStore(file);
      try { await store.checkWitnesses?.(); return { opened: true, head: store.state().head }; } finally { store.close(); }
    },
  };
}

const refusedText = /the registration and its token were not sent/;

test("MR-460: the side file read through a link to outside the profile, then swapped for an ordinary in-profile file before the registration: refused, no token sent", async (t) => {
  const s = await setup(t);
  const dir = join(s.profile, "h");
  mkdirSync(dir);
  const h = await history(dir, s.edited.url, s.edited.verifierKey);
  const sideFile = witnessStatePathFor(join(dir, "h.jsonl")), outsideCopy = join(s.outside, "w.json");
  renameSync(sideFile, outsideCopy);
  // The name points outside the profile when the owner reads it: a file symbolic link where this account may make one. MR-460
  // (itrunner): a Windows standard user may not (EPERM, no symbolic-link privilege), and cannot follow its own junctions either;
  // there the same read-then-register gap is made through the rule's profile-folder seam instead: the folder the rule compares with
  // is another one at the read (so the side file read is outside it) and this profile folder at the registration.
  let between;
  try {
    symlinkSync(outsideCopy, sideFile);
    between = () => { unlinkSync(sideFile); writeFileSync(sideFile, JSON.stringify({ version: "irontrellis-witness-state/1", witnesses: {}, pending: [] }) + "\n", { mode: 0o600 }); };
    t.diagnostic("the swap: a file symbolic link to outside the profile, replaced by an ordinary in-profile file");
  } catch (error) {
    if (!WINDOWS || error?.code !== "EPERM") throw error;
    renameSync(outsideCopy, sideFile);
    const elsewhere = join(s.outside, "other-profile");
    mkdirSync(elsewhere);
    process.env[RULE_HOME] = elsewhere; // at the owner's read the side file is outside the folder the rule compares with
    between = () => { process.env[RULE_HOME] = s.profile; }; // and inside it at the registration
    t.diagnostic(`this account cannot make a file symbolic link (${error.code}): the swap goes through the profile-folder seam`);
  }
  const r = await h.ownerWrite(between);
  assert.deepEqual(s.edited.seen.authorizations, [], `no request carried the token (requests: ${s.edited.seen.requests.join(", ")})`);
  assert.ok(!s.edited.seen.requests.includes("POST /v1/histories"), "no registration was sent");
  assert.ok(r.error !== undefined, "the owner's write reported the refusal");
  assert.match(`${r.error.message} ${JSON.stringify(r.error.detail ?? {})}`, refusedText);
});

test("MR-460: a READER open of a history whose side file (with a token) lies outside the profile still succeeds and sends no token", async (t) => {
  const s = await setup(t);
  const h = await history(s.outside, s.edited.url, s.edited.verifierKey);
  assert.equal((await h.readerOpen()).opened, true);
  assert.deepEqual(s.edited.seen.authorizations, []);
});

test("MR-460 (contrast): a side file read inside the profile still registers with its token", async (t) => {
  const s = await setup(t);
  mkdirSync(join(s.profile, "h"));
  const h = await history(join(s.profile, "h"), s.witness.url, s.witness.verifierKey);
  const r = await h.ownerWrite();
  assert.ok(!refusedText.test(r.error?.message ?? ""), r.error?.message);
  assert.ok(s.witness.state.registrations >= 1, "registered with the token");
});

test("MR-460 (contrast), POSIX: without the rule the side file's token is sent at registration, as today", { skip: WINDOWS ? "POSIX only: on Windows the rule is always on" : false }, async (t) => {
  const s = await setup(t, { rule: false });
  const h = await history(s.outside, s.edited.url, s.edited.verifierKey);
  await h.ownerWrite();
  assert.deepEqual(s.edited.seen.authorizations, [`Bearer ${TOKEN}`]);
});

test("MR-460 (stricter): a side-file token whose text a HOST supplied (no recorded verdict), at a registration attempt: refused, no token sent", async (t) => {
  const s = await setup(t);
  const { openWitnessSession } = await import("../src/witness-session.ts");
  const { loadOwnerKeyFile, ownerKeyPathFor } = await import("../src/signer.ts");
  const dir = join(s.profile, "h");
  mkdirSync(dir);
  const historyFile = join(dir, "h.jsonl");
  await history(dir, s.edited.url, s.edited.verifierKey); // a history in the profile; its side file is not what the session reads
  const state = openHistoryStore(historyFile, { inspect: true, witness: false });
  const replay = state.state();
  state.close();
  const signer = loadOwnerKeyFile(ownerKeyPathFor(historyFile));
  const policy = storedPolicyOf(normalizeWitnessPolicy({ witnesses: [{ url: s.edited.url, verifierKey: s.edited.verifierKey, token: TOKEN, allowInsecureHttp: true }], mode: "sync" }));
  const supplied = Object.freeze({ version: "irontrellis-witness-state/1", policy, witnesses: Object.freeze({}), pending: Object.freeze([]) });
  const session = openWitnessSession({
    path: historyFile, inspect: false, signer: () => signer, state: () => replay,
    locked: async (critical) => critical(replay), completePending: async () => undefined,
    readWitnessState: () => supplied, // the host's port: the side file's text, not read through a handle this process checked
  }, undefined);
  t.after(() => { try { session.close(); } catch { /* closed */ } });
  let error;
  try { await session.check({ force: true }); } catch (e) { error = e; }
  assert.deepEqual(s.edited.seen.authorizations, [], `no request carried the token (requests: ${s.edited.seen.requests.join(", ")})`);
  assert.ok(!s.edited.seen.requests.includes("POST /v1/histories"), "no registration was sent");
  const text = `${error?.message ?? ""} ${JSON.stringify(error?.detail ?? {})}`;
  assert.match(text, refusedText, text);
  assert.match(text, /could not be confirmed as read from inside your profile folder/);
});
