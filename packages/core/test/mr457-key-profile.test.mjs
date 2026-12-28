// MR-457 (H1 on Windows): where file modes mean nothing (Windows), the key loaders cannot refuse a planted owner-key reference by
// its mode or owner (MR-436). There a reference is used only when it, and every file it names (a vault-transit tokenFile and
// caFile), lies inside the current account's own profile folder with no link, junction or network path on the way; anything else
// is refused (KEY_UNAVAILABLE, reason OUTSIDE_PROFILE) before a named file is read or the signer is contacted. Every arm counts the
// requests a loopback "Vault" listener gets. The rule is applied on any host through the live test seams
// IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM=win32 and IRONTRELLIS_TEST_PROFILE_RULE_HOME=<a folder standing in for the profile>;
// the UNC arms also force process.platform to "win32" (a UNC path is an absolute path only there). POSIX: unchanged (last test).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const custody = await import("../src/custody/index.ts");
const signer = await import("../src/signer.ts");
const HASH = `0x${"ab".repeat(32)}`;
const PUBLIC_KEY = `0x${"11".repeat(32)}`;
const WINDOWS = process.platform === "win32";
const RULE_PLATFORM = "IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", RULE_HOME = "IRONTRELLIS_TEST_PROFILE_RULE_HOME";

async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** A profile folder and an outside folder (final paths: no link on the way), the rule seams set, and a request-counting listener. */
async function setup(t, { rule = true } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "it-mr457-")));
  const profile = join(root, "profile"), outside = join(root, "outside");
  mkdirSync(profile); mkdirSync(outside);
  const saved = { [RULE_PLATFORM]: process.env[RULE_PLATFORM], [RULE_HOME]: process.env[RULE_HOME] };
  if (rule) { process.env[RULE_PLATFORM] = "win32"; process.env[RULE_HOME] = profile; }
  const listener = { requests: 0 };
  const server = createServer((req, res) => { listener.requests += 1; res.writeHead(404, { "content-type": "application/json" }); res.end("{}"); });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(async () => {
    for (const [name, value] of Object.entries(saved)) { if (value === undefined) delete process.env[name]; else process.env[name] = value; }
    await new Promise((done) => server.close(done));
    rmSync(root, { recursive: true, force: true });
  });
  const address = `http://127.0.0.1:${server.address().port}`;
  const secret = (dir, name = "git-credentials") => { const file = join(dir, name); writeFileSync(file, "https://owner:ghp_SECRET@github.com\n", { mode: 0o600 }); return file; };
  const reference = (dir, signerSpec, name = "h.jsonl.owner-key.json") => {
    const file = join(dir, name);
    writeFileSync(file, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: PUBLIC_KEY, signer: signerSpec }), { mode: 0o600 });
    return file;
  };
  const vault = (tokenFile, extra = {}) => ({ kind: "vault-transit", address, key: "owner", keyVersion: 1, tokenFile, ...extra });
  return { profile, outside, listener, address, secret, reference, vault };
}
/** Loads the owner key file (a reference) and signs through it; returns the loader's refusal, or the sign's outcome. */
async function loadAndSign(path) {
  let loaded;
  try { loaded = signer.loadOwnerKeyFile(path); } catch (error) { return { refused: error }; }
  try { await loaded.signHash(HASH); return { signed: true }; } catch (error) { return { signError: error }; }
}
const outsideProfile = (r, field) => {
  assert.ok(r.refused !== undefined, `the loader refused the reference (got ${r.signError?.code ?? "a signature"}: ${r.signError?.message ?? ""})`);
  assert.equal(r.refused.code, "KEY_UNAVAILABLE");
  assert.equal(r.refused.detail?.reason, "OUTSIDE_PROFILE", r.refused.message);
  if (field !== undefined) assert.equal(r.refused.detail?.field, field);
  assert.match(r.refused.message, /nothing it names was read and its signer was not contacted|the file was not read and its signer was not contacted/);
  assert.match(r.refused.message, /Next step: move the reference and the files it names into your own profile folder/);
};

// MR-476 B: on Windows a junction a standard user made is not followed for that user (Redirection Guard), so the walk cannot examine
// past it and refuses as UNKNOWN ("could not be checked for links or junctions"), which is as safe as LINK. The premise decides which.
const ownJunctionTraversable = (dir) => { try { readdirSync(dir); return true; } catch (error) { return error?.code ?? "error"; } };
function assertLinkOrUnknown(message, linked, label) {
  const through = ownJunctionTraversable(linked);
  if (through === true) { assert.match(message, /symbolic link or junction/, label); return; }
  assert.equal(process.platform, "win32", label + ": premise: only Windows refuses to follow this account's own junction (" + through + ")");
  assert.match(message, /symbolic link or junction|could not be checked for links or junctions on its path/, label + " (this account cannot follow its own junction: " + through + "): LINK or UNKNOWN");
}

test("MR-457: a reference outside the profile folder is refused, its signer gets ZERO requests", async (t) => {
  const s = await setup(t);
  const ref = s.reference(s.outside, s.vault(s.secret(s.profile)));
  const r = await loadAndSign(ref);
  outsideProfile(r);
  assert.match(r.refused.message, /is outside your profile folder/);
  assert.equal(s.listener.requests, 0, "nothing was sent to the address the reference names");
});

test("MR-457: a reference inside the profile whose tokenFile is outside it is refused (field tokenFile), ZERO requests", async (t) => {
  const s = await setup(t);
  const ref = s.reference(s.profile, s.vault(s.secret(s.outside)));
  const r = await loadAndSign(ref);
  outsideProfile(r, "tokenFile");
  assert.equal(s.listener.requests, 0);
});

test("MR-457: a tokenFile reached through a symbolic link (a linked folder inside the profile) is refused, ZERO requests", async (t) => {
  const s = await setup(t);
  const linked = join(s.profile, "linked");
  symlinkSync(s.outside, linked, "junction"); // Windows: a junction (no privilege needed); elsewhere a folder symbolic link
  s.secret(s.outside);
  const ref = s.reference(s.profile, s.vault(join(linked, "git-credentials")));
  const r = await loadAndSign(ref);
  outsideProfile(r, "tokenFile");
  assertLinkOrUnknown(r.refused.message, linked, "a tokenFile through this account's own junction");
  assert.equal(s.listener.requests, 0);
});

test("MR-457: a UNC tokenFile, and a UNC reference, are refused before anything is read, ZERO requests", async (t) => {
  const s = await setup(t);
  const ref = s.reference(s.profile, s.vault("\\\\server\\share\\git-credentials"));
  const r = await asWin32(() => loadAndSign(ref));
  outsideProfile(r, "tokenFile");
  assert.match(r.refused.message, /network \(UNC\) or device path/);
  let refusal;
  await asWin32(() => { try { signer.readKeyReferenceFile("\\\\server\\share\\h.jsonl.owner-key.json", "owner"); } catch (error) { refusal = error; } });
  assert.equal(refusal?.detail?.reason, "OUTSIDE_PROFILE", `the UNC reference is refused by the rule, not by a failed read: ${refusal?.message}`);
  assert.equal(s.listener.requests, 0);
});

test("MR-457: a reference named explicitly (readKeyReferenceFile: --owner-key-ref, signer test --ref) outside the profile is refused", async (t) => {
  const s = await setup(t);
  const ref = s.reference(s.outside, s.vault(s.secret(s.profile)));
  let refusal;
  try { signer.readKeyReferenceFile(ref, "owner"); } catch (error) { refusal = error; }
  assert.equal(refusal?.detail?.reason, "OUTSIDE_PROFILE", `refused by the rule: ${refusal?.message}`);
  assert.equal(s.listener.requests, 0);
});

test("MR-457: a reference made in memory with a tokenFile, or a caFile, outside the profile is refused at the read, ZERO requests", async (t) => {
  const s = await setup(t);
  const inMemory = (spec) => custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: PUBLIC_KEY, signer: spec }));
  let error;
  try { await inMemory(s.vault(s.secret(s.outside))).signHash(HASH); } catch (e) { error = e; }
  assert.equal(error?.detail?.reason, "OUTSIDE_PROFILE", `the token file was not read: ${error?.message}`);
  assert.match(error.message, /it was not read and nothing was sent or signed/);
  const ca = join(s.outside, "ca.pem");
  writeFileSync(ca, "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n");
  error = undefined;
  try { await inMemory(s.vault(s.secret(s.profile, "token"), { address: s.address.replace("http:", "https:"), caFile: ca })).signHash(HASH); } catch (e) { error = e; }
  assert.equal(error?.detail?.reason, "OUTSIDE_PROFILE", `the CA file was not trusted: ${error?.message}`);
  assert.equal(s.listener.requests, 0);
});

test("MR-457 (contrast): a reference fully inside the profile folder is used and its signer contacted, as today", async (t) => {
  const s = await setup(t);
  const ref = s.reference(s.profile, s.vault(s.secret(s.profile)));
  const r = await loadAndSign(ref);
  assert.equal(r.refused, undefined, `not refused: ${r.refused?.message}`);
  assert.ok(s.listener.requests >= 1, "the signer named was contacted (the listener answers 404, so nothing is signed)");
});

test("MR-457 (contrast), POSIX: without the rule a reference and a tokenFile anywhere are used as today (byte-identical)", { skip: WINDOWS ? "POSIX only: on Windows the rule is always on" : false }, async (t) => {
  const s = await setup(t, { rule: false });
  const ref = s.reference(s.outside, s.vault(s.secret(s.outside)));
  const r = await loadAndSign(ref);
  assert.equal(r.refused, undefined, `not refused: ${r.refused?.message}`);
  assert.ok(s.listener.requests >= 1, "the signer was contacted, as before MR-457");
});
