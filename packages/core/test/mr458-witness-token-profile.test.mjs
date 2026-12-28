// MR-458 (a), under MR-457 (Windows), as the Coordinator ruled it: the witness side file <history>.witness.json holds each
// witness's URL and an optional registration token, and the one request that carries the token is the owner's registration
// (witness-client.ts #call with authorization: Bearer, register's POST /v1/histories). Where file modes mean nothing (Windows),
// a token the side file gives is sent only when the side file passes the profile rule (inside this account's profile folder, no
// link, junction or network path); else the registration is refused (WITNESS_UNREADABLE, reason OUTSIDE_PROFILE) before it is
// sent. Readers never register, so a reader opens as before and sends no token. The "edited" witness here is a second fake witness
// behind a recording proxy (it answers like a witness, so the owner reaches registration); the proxy records every request and
// every authorization header. The rule runs on any host through the live seams IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM=win32 and
// IRONTRELLIS_TEST_PROFILE_RULE_HOME; one arm is real Windows only (C:\Users\Public). POSIX without the rule: unchanged.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, symlinkSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { outsideProfileScratch } from "./helpers/outside-profile.mjs";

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
    ownerWrite: async () => {
      try {
        const owner = await openLocalOwner({ historyFile: file, domain, owner: "owner", controller: "controller", now });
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
/** The refusal, wherever the owner's write reports it (directly, or as the witness delivery's cause after a committed event). */
const refusedText = /the registration and its token were not sent/;
const refused = (r) => {
  assert.ok(r.error !== undefined, "the owner's write reported a refusal");
  const text = `${r.error.message} ${JSON.stringify(r.error.detail ?? {})}`;
  assert.match(text, refusedText, text);
  assert.match(text, /Next step: keep the history and its side files inside your own profile folder/);
};

test("MR-458 (a): an edited witness URL in a side file outside the profile: the registration is refused before it is sent; no request carries the token", async (t) => {
  const s = await setup(t);
  const h = await history(s.outside, s.edited.url, s.edited.verifierKey);
  const r = await h.ownerWrite();
  assert.deepEqual(s.edited.seen.authorizations, [], "no request to the edited URL carried an authorization header (the token)");
  assert.ok(!s.edited.seen.requests.includes("POST /v1/histories"), `no registration was sent: ${s.edited.seen.requests.join(", ")}`);
  refused(r);
  assert.match(r.error.message, /is outside your profile folder/);
});

test("MR-458 (a): a side file reached through a symbolic link or junction inside the profile: the registration is refused; no token sent", async (t) => {
  const s = await setup(t);
  const target = join(s.outside, "h-linked"), linked = join(s.profile, "linked");
  mkdirSync(target);
  symlinkSync(target, linked, "junction"); // Windows: a junction; elsewhere a folder symbolic link
  const h = await history(target, s.edited.url, s.edited.verifierKey, linked);
  // MR-460 (itrunner): Windows does not let a standard user follow some junctions it made itself (stat fails UNKNOWN, MR-453). There
  // the history cannot even be opened through the link, which also sends nothing: that premise is asserted, and that refusal taken.
  let follows = true;
  try { statSync(linked); } catch (error) {
    if (!WINDOWS) throw error;
    follows = false;
    t.diagnostic(`this account cannot follow the junction it made (${error.code}): the open through it is refused before any witness is asked`);
  }
  const r = await h.ownerWrite();
  assert.deepEqual(s.edited.seen.authorizations, [], "no request carried the token");
  assert.ok(!s.edited.seen.requests.includes("POST /v1/histories"));
  if (follows) refused(r);
  else {
    assert.ok(r.error !== undefined, "the open through the unfollowable junction was refused");
    assert.match(r.error.message, /history directory is unavailable/);
    assert.deepEqual(s.edited.seen.requests, [], "nothing at all was sent");
  }
});

test("MR-458 (a): a READER open of the same history (side file outside the profile) succeeds and sends no token", async (t) => {
  const s = await setup(t);
  const h = await history(s.outside, s.edited.url, s.edited.verifierKey);
  const r = await h.readerOpen();
  assert.equal(r.opened, true, "the reader opened the history");
  assert.deepEqual(s.edited.seen.authorizations, [], `no request carried a token (requests: ${s.edited.seen.requests.join(", ")})`);
  assert.ok(!s.edited.seen.requests.some((line) => line.startsWith("POST")), "a reader sends no registration");
});

test("MR-458 (a) (contrast): a history and side file inside the profile still register with the witness, with its token", async (t) => {
  const s = await setup(t);
  mkdirSync(join(s.profile, "h"));
  const h = await history(join(s.profile, "h"), s.witness.url, s.witness.verifierKey);
  const r = await h.ownerWrite();
  assert.ok(!refusedText.test(`${r.error?.message ?? ""}`), r.error?.message);
  assert.ok(s.witness.state.requests.includes("POST /v1/histories"), `the owner registered: ${s.witness.state.requests.join(", ")}`);
  assert.ok(s.witness.state.registrations >= 1, "the registration (which needs the token) succeeded");
});

test("MR-458 (a) (contrast), POSIX: without the rule the side file's token is sent at registration, as today (byte-identical)", { skip: WINDOWS ? "POSIX only: on Windows the rule is always on" : false }, async (t) => {
  const s = await setup(t, { rule: false });
  const h = await history(s.outside, s.edited.url, s.edited.verifierKey);
  await h.ownerWrite();
  assert.ok(s.edited.seen.requests.includes("POST /v1/histories"), `registered, as before MR-458: ${s.edited.seen.requests.join(", ")}`);
  assert.deepEqual(s.edited.seen.authorizations, [`Bearer ${TOKEN}`], "with the side file's token, as before (POSIX keeps the side file 0600)");
});

test("MR-458 (a) (real Windows): a side file outside the profile (C:\\Users\\Public, else a folder this account can write there): the registration is refused with no token sent, a reader still opens; TEMP (in the profile) still registers", { skip: WINDOWS ? false : "Windows only: the real profile rule (the seam arms above cover the logic on every host)" }, async (t) => {
  // MR-460 (itrunner): C:\\Users\\Public is refused (EPERM) to a standard user on the test machine; the helper finds a writable
  // folder outside the profile (asserting that premise) or fails.
  const pub = outsideProfileScratch(t, "it-mr458-");
  const s = await setup(t, { rule: false });
  const h = await history(pub, s.edited.url, s.edited.verifierKey);
  const r = await h.ownerWrite();
  assert.deepEqual(s.edited.seen.authorizations, [], "a side file outside the profile: no token sent");
  refused(r);
  assert.equal((await h.readerOpen()).opened, true, "a reader still opens it");
  assert.deepEqual(s.edited.seen.authorizations, []);
  mkdirSync(join(s.profile, "h"));
  const control = await history(join(s.profile, "h"), s.witness.url, s.witness.verifierKey);
  await control.ownerWrite();
  assert.ok(s.witness.state.registrations >= 1, "the profile (TEMP) control registered");
});
