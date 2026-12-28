// MR-463 item 1 (Astra's HIGH at 64d862a6): the custody ancestry check is its OWN walk with three outcomes, CLEAR / LINK / UNKNOWN
// (custody/profile.ts custodyAncestry). A component that cannot be examined, a path deeper than the walk's limit, or an unexpected
// type is UNKNOWN; a symbolic link or junction is LINK; only CLEAR passes. (platform.ts windowsLinkOnPath, a diagnostic, passed
// over a folder it could not examine and answered "no link" when its depth ran out: "false" could mean "not checked".) The rule runs
// on any host through the live seams IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM=win32 and _HOME; a component's stat failure is made
// through the walk's own test seam (setProfileAncestryLstatForTests). Every arm counts the requests a loopback "Vault" listener gets.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";

const custody = await import("../src/custody/index.ts");
const signer = await import("../src/signer.ts");
const lstatSeam = testHook("setProfileAncestryLstatForTests");
/** The walk's stat seam; absent before MR-463 (64d862a6): then nothing is stood in for. */
const setAncestryLstat = (fn) => { try { lstatSeam(fn); return true; } catch { return false; } };
const HASH = `0x${"ab".repeat(32)}`;
const PUBLIC_KEY = `0x${"11".repeat(32)}`;
const WINDOWS = process.platform === "win32";
const RULE_PLATFORM = "IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", RULE_HOME = "IRONTRELLIS_TEST_PROFILE_RULE_HOME";
const UNCHECKED = /could not be checked for links or junctions on its path/;

async function setup(t, { rule = true } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "it-mr463-")));
  const profile = join(root, "profile"), outside = join(root, "outside");
  mkdirSync(profile); mkdirSync(outside);
  const saved = { [RULE_PLATFORM]: process.env[RULE_PLATFORM], [RULE_HOME]: process.env[RULE_HOME] };
  if (rule) { process.env[RULE_PLATFORM] = "win32"; process.env[RULE_HOME] = profile; }
  const vault = { requests: 0, tokens: [] };
  const server = createServer((req, res) => { vault.requests += 1; vault.tokens.push(req.headers["x-vault-token"]); res.writeHead(404, { "content-type": "application/json" }); res.end("{}"); });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(async () => {
    for (const [name, value] of Object.entries(saved)) { if (value === undefined) delete process.env[name]; else process.env[name] = value; }
    setAncestryLstat(undefined);
    await new Promise((done) => server.close(done));
    rmSync(root, { recursive: true, force: true });
  });
  const address = `http://127.0.0.1:${server.address().port}`;
  const spec = (tokenFile) => ({ kind: "vault-transit", address, key: "owner", keyVersion: 1, tokenFile });
  const token = (dir, value = "hvs.TOKEN") => { mkdirSync(dir, { recursive: true }); const file = join(dir, "token"); writeFileSync(file, value + "\n", { mode: 0o600 }); return file; };
  const reference = (dir, tokenFile) => { mkdirSync(dir, { recursive: true }); const file = join(dir, "h.jsonl.owner-key.json"); writeFileSync(file, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: PUBLIC_KEY, signer: spec(tokenFile) }), { mode: 0o600 }); return file; };
  return { root, profile, outside, vault, spec, token, reference };
}
const signThrough = async (spec) => {
  try { await custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: PUBLIC_KEY, signer: spec })).signHash(HASH); return {}; }
  catch (error) { return { error }; }
};
const loadAndSign = async (path) => {
  let loaded;
  try { loaded = signer.loadOwnerKeyFile(path); } catch (error) { return { refused: error }; }
  try { await loaded.signHash(HASH); return {}; } catch (error) { return { error }; }
};
/** Fails the walk's lstat for exactly `failing` (as Windows does for a folder this account may not examine); the real lstat elsewhere. */
const failOn = (failing) => (path) => { if (path === failing) throw Object.assign(new Error("UNKNOWN: unknown error, lstat (stand-in)"), { code: "UNKNOWN" }); return lstatSync(path); };

test("MR-463: a folder on the tokenFile's path that cannot be examined (stat fails) refuses the read: UNKNOWN, ZERO requests", async (t) => {
  const s = await setup(t);
  const dir = join(s.profile, "tokens"), file = s.token(dir);
  setAncestryLstat(failOn(dir));
  const r = await signThrough(s.spec(file));
  assert.equal(s.vault.requests, 0, `nothing was sent (tokens: ${s.vault.tokens.join(", ")})`);
  assert.equal(r.error?.detail?.reason, "OUTSIDE_PROFILE", r.error?.message);
  assert.match(r.error.message, UNCHECKED);
});

test("MR-463: a folder above a key reference that cannot be examined refuses the reference (the loaders' check), ZERO requests", async (t) => {
  const s = await setup(t);
  const dir = join(s.profile, "refs"), ref = s.reference(dir, s.token(join(s.profile, "tokens")));
  setAncestryLstat(failOn(dir));
  const r = await loadAndSign(ref);
  assert.equal(s.vault.requests, 0, "nothing was sent");
  assert.equal(r.refused?.detail?.reason, "OUTSIDE_PROFILE", r.refused?.message ?? r.error?.message);
  assert.match(r.refused.message, UNCHECKED);
});

test("MR-463: a tokenFile deeper than the walk's limit is refused (UNKNOWN: not every folder could be checked), ZERO requests", async (t) => {
  const s = await setup(t);
  const { ANCESTRY_LIMIT = 64 } = await import("../src/custody/profile.ts");
  const deep = join(s.profile, ...Array.from({ length: ANCESTRY_LIMIT + 6 }, () => "a"));
  const file = s.token(deep);
  const r = await signThrough(s.spec(file));
  assert.equal(s.vault.requests, 0, `nothing was sent (tokens: ${s.vault.tokens.join(", ")})`);
  assert.equal(r.error?.detail?.reason, "OUTSIDE_PROFILE", r.error?.message);
  assert.match(r.error.message, UNCHECKED);
});

test("MR-463 (contrast): a link on the path is refused (LINK; or UNKNOWN where this account cannot even examine the path through it)", async (t) => {
  const s = await setup(t);
  const target = join(s.outside, "t"), linked = join(s.profile, "linked");
  s.token(target);
  symlinkSync(target, linked, "junction"); // Windows: a junction; elsewhere a folder symbolic link
  const ref = s.reference(join(s.profile, "refs"), join(linked, "token"));
  const r = await loadAndSign(ref);
  assert.equal(s.vault.requests, 0);
  assert.equal(r.refused?.detail?.reason, "OUTSIDE_PROFILE", r.refused?.message ?? r.error?.message);
  assert.match(r.refused.message, /is reached through a symbolic link or junction|could not be checked for links or junctions on its path/);
});

test("MR-463 (contrast): a fully clear path inside the profile is accepted and the signer contacted, as today", async (t) => {
  const s = await setup(t);
  const ref = s.reference(join(s.profile, "refs"), s.token(join(s.profile, "tokens"), "hvs.CLEAR"));
  await loadAndSign(ref);
  assert.deepEqual(s.vault.tokens, ["hvs.CLEAR"], "the profile's token was sent, as today");
});

test("MR-463 (contrast), POSIX, MR-467: without the profile rule a tokenFile deeper than the walk (64) is refused by the trusted-input rule (TOKEN_FILE_UNSAFE, trust UNKNOWN), nothing sent; a shallow owner-only token is still read", { skip: WINDOWS ? "POSIX only: on Windows the rule is always on" : false }, async (t) => {
  const s = await setup(t, { rule: false });
  const file = s.token(join(s.profile, ...Array.from({ length: 70 }, () => "a")), "hvs.DEEP");
  const r = await signThrough(s.spec(file));
  // MR-467 item 4 (ruling): an expectation change. Before: the deep token was read and sent (POSIX).
  assert.equal(s.vault.requests, 0, "nothing was sent");
  assert.equal(r.error?.code, "SIGNER_FAILED", r.error?.message);
  assert.equal(r.error.detail?.reason, "TOKEN_FILE_UNSAFE", r.error.message);
  assert.equal(r.error.detail?.trust, "UNKNOWN", r.error.message);
  // The read path still works: an owner-only token in an owner-only folder, a few levels down, is read and sent.
  const dir = join(s.profile, "shallow");
  const shallow = s.token(dir, "hvs.SHALLOW"); chmodSync(dir, 0o700);
  const read = await signThrough(s.spec(shallow));
  assert.deepEqual(s.vault.tokens, ["hvs.SHALLOW"], `the owner-only token was read and sent (${read.error?.message})`);
});
