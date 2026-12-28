// MR-460 item 1 (Astra's HIGH at 198c1a28, custody file identity) and item 2 (the mixed loader's order). Where the MR-457 profile
// rule applies (Windows; on any host through the live seams IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM=win32 and
// IRONTRELLIS_TEST_PROFILE_RULE_HOME), a file under the rule (a key reference, a vault-transit tokenFile or caFile) is opened once
// and the rule is decided on the OPENED object: its identity (fstat of the handle) must be what the name resolves to now
// (realpath.native, lstat), with no link on the way, inside the profile; the bytes come only from that handle, and the identity is
// checked again after the read; anything inconclusive is refused. A swap of the name between the decision and the read is made two
// ways: through the resolver the decision itself calls (fs.realpathSync.native, patched to swap right after it answers: this works
// at 198c1a28 too), and through the product's own test hook between the decision and the read (setProfileReadHookForTests).
// Every arm counts the requests (and the X-Vault-Token values) a loopback "Vault" listener gets.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";

const custody = await import("../src/custody/index.ts");
const signer = await import("../src/signer.ts");
const setHookSeam = testHook("setProfileReadHookForTests");
/** The product's hook between the open, the decision and the read (MR-460). Absent before MR-460 (198c1a28): then nothing is hooked. */
const setProfileReadHookForTests = (hook) => { try { setHookSeam(hook); return true; } catch { return false; } };
const HASH = `0x${"ab".repeat(32)}`;
const PUBLIC_KEY = `0x${"11".repeat(32)}`, OTHER_PUBLIC_KEY = `0x${"22".repeat(32)}`;
/** The same file (device and index/inode, exact as bigints: Windows file ids do not fit a double). */
const sameFile = (a, b) => { const x = statSync(a, { bigint: true }), y = statSync(b, { bigint: true }); return x.dev === y.dev && x.ino === y.ino; };
const WINDOWS = process.platform === "win32";
const RULE_PLATFORM = "IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", RULE_HOME = "IRONTRELLIS_TEST_PROFILE_RULE_HOME";

async function setup(t, { rule = true } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "it-mr460-")));
  const profile = join(root, "profile"), outside = join(root, "outside");
  mkdirSync(profile); mkdirSync(outside);
  const saved = { [RULE_PLATFORM]: process.env[RULE_PLATFORM], [RULE_HOME]: process.env[RULE_HOME] };
  if (rule) { process.env[RULE_PLATFORM] = "win32"; process.env[RULE_HOME] = profile; }
  const vault = { requests: 0, tokens: [] };
  const server = createServer((req, res) => { vault.requests += 1; vault.tokens.push(req.headers["x-vault-token"]); res.writeHead(404, { "content-type": "application/json" }); res.end("{}"); });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(async () => {
    for (const [name, value] of Object.entries(saved)) { if (value === undefined) delete process.env[name]; else process.env[name] = value; }
    setProfileReadHookForTests(undefined);
    await new Promise((done) => server.close(done));
    rmSync(root, { recursive: true, force: true });
  });
  const address = `http://127.0.0.1:${server.address().port}`;
  const spec = (tokenFile) => ({ kind: "vault-transit", address, key: "owner", keyVersion: 1, tokenFile });
  /** A folder in the profile holding a token file, and a same-named folder outside holding another; returns their paths. */
  const tokenPair = () => {
    const inner = join(profile, "tokens"), other = join(outside, "tokens");
    mkdirSync(inner); mkdirSync(other);
    writeFileSync(join(inner, "token"), "hvs.PROFILE_TOKEN\n", { mode: 0o600 });
    writeFileSync(join(other, "token"), "hvs.OUTSIDE_SECRET\n", { mode: 0o600 });
    return { inner, other, file: join(inner, "token") };
  };
  /** Points the profile folder's name at the outside one: the folder is moved aside and a junction (Windows) or link put there. */
  const swap = (pair) => { renameSync(pair.inner, pair.inner + ".old"); symlinkSync(pair.other, pair.inner, "junction"); };
  return { profile, outside, vault, address, spec, tokenPair, swap };
}
const signThrough = async (spec) => {
  try { await custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: PUBLIC_KEY, signer: spec })).signHash(HASH); return {}; }
  catch (error) { return { error }; }
};
/** Runs `fn` with fs.realpathSync.native answering as usual and then, once, for `path`, calling `after` (the swap). */
async function swapAfterResolve(path, after, fn) {
  const original = fs.realpathSync.native;
  let done = false;
  fs.realpathSync.native = function (p, ...rest) { const out = original.call(this, p, ...rest); if (!done && String(p) === path) { done = true; after(); } return out; };
  try { return await fn(); } finally { fs.realpathSync.native = original; }
}

test("MR-460 (1): the tokenFile's name is pointed outside the profile right after the profile decision resolved it: refused, ZERO requests, no outside token sent", async (t) => {
  const s = await setup(t);
  const pair = s.tokenPair();
  let blocked;
  const r = await swapAfterResolve(pair.file, () => { try { s.swap(pair); } catch (error) { blocked = error; } }, () => signThrough(s.spec(pair.file)));
  assert.ok(!s.vault.tokens.includes("hvs.OUTSIDE_SECRET"), `the outside token was never sent (${s.vault.tokens.join(", ")})`);
  if (blocked !== undefined) {
    // MR-464 (real Windows, itagent at 64d862a6): the token file is open, and Windows does not let its folder be renamed while
    // it is (EPERM), so the OS itself forbids this swap. The premise is asserted (the rename failed with EPERM, on Windows only,
    // and the profile's folder is still the real one); the decision and the read then see the profile's own file, so its token
    // is the one sent. The swap Windows does allow (the file itself, renamed aside while open) is the next test.
    assert.ok(WINDOWS, `the folder swap failed off Windows: ${blocked.message}`);
    assert.equal(blocked.code, "EPERM", `premise: an open file's folder cannot be renamed on Windows (${blocked.message})`);
    assert.ok(!lstatSync(pair.inner).isSymbolicLink() && existsSync(join(pair.inner, "token")), "premise: the profile folder was not moved");
    assert.deepEqual(s.vault.tokens, ["hvs.PROFILE_TOKEN"], "the opened (profile) file's token, and nothing else");
    return;
  }
  assert.deepEqual(s.vault.tokens, [], `no token was sent (${s.vault.tokens.join(", ")})`);
  assert.equal(s.vault.requests, 0);
  assert.equal(r.error?.detail?.reason, "OUTSIDE_PROFILE", r.error?.message);
  assert.match(r.error.message, /the Vault token file .* (is not the file that was opened|is reached through a symbolic link or junction|changed while it was read)/);
});

test("MR-460 (1), MR-464: the tokenFile itself is renamed aside right after the decision resolved it and a hard link to the outside token put at its name (a swap Windows allows while the file is open): refused, ZERO requests, no outside token sent", async (t) => {
  const s = await setup(t);
  const pair = s.tokenPair(), outsideToken = join(pair.other, "token");
  let swapError;
  const r = await swapAfterResolve(pair.file, () => { try { renameSync(pair.file, pair.file + ".old"); linkSync(outsideToken, pair.file); } catch (error) { swapError = error; } }, () => signThrough(s.spec(pair.file)));
  // Premise (every host, both Windows accounts): an open file can be renamed (Node opens with FILE_SHARE_DELETE on Windows) and
  // a hard link needs no privilege; the name now holds the outside file.
  assert.equal(swapError, undefined, `premise: the open file was renamed aside and linked over: ${swapError?.message}`);
  assert.ok(sameFile(pair.file, outsideToken), "premise: the name now holds the outside token file");
  assert.deepEqual(s.vault.tokens, [], `no token was sent (${s.vault.tokens.join(", ")})`);
  assert.equal(s.vault.requests, 0);
  assert.equal(r.error?.detail?.reason, "OUTSIDE_PROFILE", r.error?.message);
  assert.match(r.error.message, /the Vault token file .* (is not the file that was opened|changed while it was read)/);
});

test("MR-460 (1): a key reference's name is pointed elsewhere between the decision and the read (the product's hook): refused", async (t) => {
  const s = await setup(t);
  const pair = s.tokenPair();
  const dir = join(s.profile, "refs"), elsewhere = join(s.profile, "refs-other");
  mkdirSync(dir); mkdirSync(elsewhere);
  const ref = join(dir, "h.jsonl.owner-key.json"), body = (tokenFile, publicKey = PUBLIC_KEY) => JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey, signer: s.spec(tokenFile) });
  writeFileSync(ref, body(pair.file), { mode: 0o600 });
  writeFileSync(join(elsewhere, "h.jsonl.owner-key.json"), body(pair.file, OTHER_PUBLIC_KEY), { mode: 0o600 });
  let blocked;
  setProfileReadHookForTests((stage, path) => { if (stage === "checked" && path === ref) { try { renameSync(dir, dir + ".old"); } catch (e) { blocked = e; return; } renameSync(elsewhere, dir); } });
  let error, loaded;
  try { loaded = signer.readKeyReferenceFile(ref, "owner"); } catch (e) { error = e; }
  if (blocked !== undefined) {
    // MR-464 (real Windows, itagent at 64d862a6): the reference is open, and Windows does not let its folder be renamed while it
    // is (EPERM): the OS itself forbids this swap. Premise asserted (EPERM, on Windows only, nothing moved); the product reads the
    // file it opened and decided on, never the other one. The swap Windows does allow (the file itself) is the next test.
    assert.ok(WINDOWS, `the folder swap failed off Windows: ${blocked.message}`);
    assert.equal(blocked.code, "EPERM", `premise: an open file's folder cannot be renamed on Windows (${blocked.message})`);
    assert.ok(existsSync(elsewhere) && !existsSync(dir + ".old"), "premise: nothing was moved");
    assert.equal(error, undefined, `the opened reference was read: ${error?.message}`);
    assert.equal(loaded.publicKey, PUBLIC_KEY, "the opened file's content, never the other file's");
    return;
  }
  assert.equal(error?.detail?.reason, "OUTSIDE_PROFILE", `refused: ${error?.message}`);
  assert.match(error.message, /changed while it was read/);
});

test("MR-460 (1), MR-464: a key reference itself is renamed aside between the decision and the read and another file put at its name (a swap Windows allows while it is open): refused", async (t) => {
  const s = await setup(t);
  const pair = s.tokenPair();
  const dir = join(s.profile, "refs"), name = "h.jsonl.owner-key.json", ref = join(dir, name), other = join(s.profile, "other-" + name);
  mkdirSync(dir);
  const body = (publicKey) => JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey, signer: s.spec(pair.file) });
  writeFileSync(ref, body(PUBLIC_KEY), { mode: 0o600 });
  writeFileSync(other, body(OTHER_PUBLIC_KEY), { mode: 0o600 });
  let swapError, hooked = false;
  const seam = setProfileReadHookForTests((stage, path) => { if (stage === "checked" && path === ref) { hooked = true; try { renameSync(ref, ref + ".old"); renameSync(other, ref); } catch (e) { swapError = e; } } });
  let error, loaded;
  try { loaded = signer.readKeyReferenceFile(ref, "owner"); } catch (e) { error = e; }
  assert.ok(seam && hooked, "the product's hook between the decision and the read ran");
  // Premise (every host, both Windows accounts): the opened file can be renamed aside (FILE_SHARE_DELETE) and another put there.
  assert.equal(swapError, undefined, `premise: the open reference was renamed aside and replaced: ${swapError?.message}`);
  assert.ok(existsSync(ref + ".old"), "premise: the opened file was moved aside");
  assert.equal(loaded, undefined, `nothing was loaded (${loaded?.publicKey})`);
  assert.equal(error?.detail?.reason, "OUTSIDE_PROFILE", `refused: ${error?.message}`);
  assert.match(error.message, /changed while it was read/);
});

test("MR-460 (1): an identity that cannot be confirmed (the name gone after the open) is refused, ZERO requests", async (t) => {
  const s = await setup(t);
  const pair = s.tokenPair();
  setProfileReadHookForTests((stage, path) => { if (stage === "opened" && path === pair.file) unlinkSync(pair.file); });
  const r = await signThrough(s.spec(pair.file));
  assert.equal(s.vault.requests, 0, "nothing was sent");
  assert.equal(r.error?.detail?.reason, "OUTSIDE_PROFILE", r.error?.message);
  assert.match(r.error.message, /cannot be resolved to its final path|could not be confirmed as the file that was opened/);
});

test("MR-460 (2): the mixed owner-key loader decides on the opened file before it parses it: a malformed file outside the profile is the profile refusal", async (t) => {
  const s = await setup(t);
  const file = join(s.outside, "h.jsonl.owner-key.json");
  writeFileSync(file, "{ not json", { mode: 0o600 });
  let error;
  try { signer.loadOwnerKeyFile(file); } catch (e) { error = e; }
  assert.equal(error?.detail?.reason, "OUTSIDE_PROFILE", `the profile decision came first: ${error?.message}`);
  assert.match(error.message, /is outside your profile folder/);
});

test("MR-460 (2) (contrast): raw key material outside the profile is still loaded (MR-457 item 3)", async (t) => {
  const s = await setup(t);
  const file = join(s.outside, "h.jsonl.owner-key.json");
  await (async () => { const saved = process.env[RULE_PLATFORM]; delete process.env[RULE_PLATFORM]; try { signer.createOwnerKeyFile(file, "owner:1"); } finally { process.env[RULE_PLATFORM] = saved; } })();
  const loaded = signer.loadOwnerKeyFile(file);
  assert.equal(loaded.keyId, "owner:1");
});

test("MR-460 (contrast): a reference and its tokenFile fully inside the profile are used, and the signer contacted, as today", async (t) => {
  const s = await setup(t);
  const pair = s.tokenPair();
  const ref = join(s.profile, "h.jsonl.owner-key.json");
  writeFileSync(ref, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: PUBLIC_KEY, signer: s.spec(pair.file) }), { mode: 0o600 });
  try { await signer.loadOwnerKeyFile(ref).signHash(HASH); } catch { /* the listener answers 404 */ }
  assert.deepEqual(s.vault.tokens, ["hvs.PROFILE_TOKEN"], "the profile's token was sent, as today");
});

test("MR-460 (contrast), POSIX, MR-467: without the profile rule a tokenFile read through a link is refused by the trusted-input rule (TOKEN_FILE_UNSAFE, trust LINK), nothing sent; an owner-only token in an owner-only folder is still read", { skip: WINDOWS ? "POSIX only: on Windows the rule is always on" : false }, async (t) => {
  const s = await setup(t, { rule: false });
  const pair = s.tokenPair();
  s.swap(pair);
  const r = await signThrough(s.spec(pair.file));
  // MR-467 item 4 (ruling): an expectation change. Before: the file the name points at was read (its token sent, POSIX).
  assert.equal(s.vault.requests, 0, "nothing was sent");
  assert.deepEqual(s.vault.tokens, [], `no token was sent (${s.vault.tokens.join(", ")})`);
  assert.equal(r.error?.code, "SIGNER_FAILED", r.error?.message);
  assert.equal(r.error.detail?.reason, "TOKEN_FILE_UNSAFE", r.error.message);
  assert.equal(r.error.detail?.trust, "LINK", r.error.message);
  // The read path still works: an owner-only token in an owner-only folder is read and sent.
  const dir = join(s.outside, "owner-only"), file = join(dir, "token");
  mkdirSync(dir, { mode: 0o700 }); chmodSync(dir, 0o700); writeFileSync(file, "hvs.OWNER_ONLY\n", { mode: 0o600 });
  const read = await signThrough(s.spec(file));
  assert.deepEqual(s.vault.tokens, ["hvs.OWNER_ONLY"], `the owner-only token was read and sent (${read.error?.message})`);
});
