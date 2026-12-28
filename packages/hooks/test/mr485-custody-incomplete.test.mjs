// MR-485 item 1 (Astra HIGH at 2112a0b5): an INCOMPLETE custody inventory (the retired-key listing refused or over its limit, or a
// key file that is there but cannot be loaded, whoever owns it) gave a usable but incomplete protected list: a custom
// signer path it could not derive was not protected. Now every decision that depends on it answers UNCHECKABLE_INPUT, with the next
// step named. MR-486 (ruling (B)) withdrew ruling (i)'s "recommended layout" exception: a reference the hook's account cannot read is
// incomplete whoever owns it (the hook runs as the key-holding account). Red at 2112a0b5: the Write to the custom signer path was allowed.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
const setup = await import("../dist/setup.js");
const { protection, custodyOf } = await import("../dist/protect.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const core = await import("@ramex-labs/irontrellis");

async function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr485-custody-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project"), home = join(root, "home");
  fs.mkdirSync(dir, { mode: 0o700 }); fs.mkdirSync(home, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  const env = { HOME: home, IRONTRELLIS_HOME: join(root, "state"), PATH: process.env.PATH };
  return { root, dir, config: result.config, env, custom: join(root, "custom", "agent.sock") };
}
// MR-489 item 1: a VALID reference by core's authoritative validation (scheme and publicKey included).
const OLD_KEY = core.generateKeyPair("ed25519", "owner:old").credential;
const reference = (socket) => JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:old", scheme: "ed25519", publicKey: OLD_KEY, signer: { kind: "ssh-agent", socket } }) + "\n";
const write = (p, path) => protection(p.config, "Write", { file_path: path, content: "x" }, p.dir, p.env);
const assertUnchecked = (verdict, why) => { assert.equal(verdict?.code, "UNCHECKABLE_INPUT", JSON.stringify(verdict)); assert.ok(verdict.reason.includes("the owner key inventory is incomplete"), verdict.reason); if (why) assert.match(verdict.reason, why); };

test("MR-485 item 1: a retired reference naming a CUSTOM socket, under a listing that is refused: the inventory is incomplete, a Write to that path is UNCHECKABLE_INPUT", async (t) => {
  const p = await project(t);
  const folder = dirname(p.config.history);
  fs.writeFileSync(p.config.history + ".owner-key.old.retired.json", reference(p.custom), { mode: 0o600 });
  const real = fs.readdirSync;
  fs.readdirSync = function (q, ...rest) { if (typeof q === "string" && resolve(q) === resolve(folder)) throw Object.assign(new Error("EACCES: stand-in, scandir"), { code: "EACCES", path: q }); return real.call(this, q, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.readdirSync = real; syncBuiltinESMExports(); });
  assertUnchecked(write(p, p.custom), /cannot be listed/);
});

test("MR-485 item 1: more than 256 retired key files: never a truncated list, the inventory is incomplete (the 257th's custom socket was unprotected)", async (t) => {
  const p = await project(t);
  for (let i = 0; i < 256; i += 1) fs.writeFileSync(`${p.config.history}.owner-key.k${String(i).padStart(3, "0")}.retired.json`, reference("/nowhere/" + i + ".sock"), { mode: 0o600 });
  fs.writeFileSync(`${p.config.history}.owner-key.z999.retired.json`, reference(p.custom), { mode: 0o600 }); // sorts last: past the limit
  assertUnchecked(write(p, p.custom), /more than 256/);
});

test("MR-485 item 1: one reference that cannot be read (not valid JSON): the inventory is incomplete", async (t) => {
  const p = await project(t);
  fs.writeFileSync(p.config.history + ".owner-key.old.retired.json", "{ not json\n", { mode: 0o600 });
  assertUnchecked(write(p, p.custom), /cannot be read \(it is not valid JSON\)/);
});

for (const code of ["EACCES", "EPERM"]) {
  test(`MR-485 item 1, ${code} on a reference this account cannot read (a chmod; macOS privacy gives EPERM): incomplete, and the refusal names the next step`, async (t) => {
    const p = await project(t);
    const ref = p.config.history + ".owner-key.old.retired.json";
    fs.writeFileSync(ref, reference(p.custom), { mode: 0o600 });
    const realR = fs.readFileSync, realO = fs.openSync;
    const deny = (q) => { if (typeof q === "string" && resolve(q) === resolve(ref)) throw Object.assign(new Error(code + ": stand-in, open"), { code, path: q }); };
    fs.openSync = function (q, ...rest) { deny(q); return realO.call(this, q, ...rest); };
    fs.readFileSync = function (q, ...rest) { deny(q); return realR.call(this, q, ...rest); };
    syncBuiltinESMExports();
    t.after(() => { fs.readFileSync = realR; fs.openSync = realO; syncBuiltinESMExports(); });
    assertUnchecked(write(p, p.custom), new RegExp("cannot be read \\(" + code + "\\): the hook's account must be able to read it \\(see CUSTODY\\.md §8\\); fix its permissions or move it\\)"));
  });
}

test("MR-486 (ruling (B)): a reference owned by ANOTHER account, in a folder this account does not own (the withdrawn \"recommended layout\"), that it cannot read (EACCES): the inventory is incomplete too; a Write to its custom socket is UNCHECKABLE_INPUT", { skip: process.platform === "win32" && "POSIX owners (on Windows every EACCES/EPERM is incomplete: the EACCES and EPERM arms above)" }, async (t) => {
  // Red at 2112a0b5: every custody rule applied but the reference's custom socket was not derived, so the Write was allowed.
  const p = await project(t);
  const ref = p.config.history + ".owner-key.old.retired.json";
  fs.writeFileSync(ref, reference(p.custom), { mode: 0o600 });
  const realL = fs.lstatSync, realR = fs.readFileSync, realO = fs.openSync, other = (process.getuid?.() ?? 0) + 4242;
  const owned = (q) => typeof q === "string" && (resolve(q) === resolve(ref) || resolve(q) === resolve(dirname(ref)));
  fs.lstatSync = function (q, ...rest) { const s = realL.call(this, q, ...rest); return owned(q) ? Object.assign(Object.create(Object.getPrototypeOf(s)), s, { uid: typeof s.uid === "bigint" ? BigInt(other) : other }) : s; };
  const deny = (q) => { if (typeof q === "string" && resolve(q) === resolve(ref)) throw Object.assign(new Error("EACCES: stand-in, open"), { code: "EACCES", path: q }); };
  fs.openSync = function (q, ...rest) { deny(q); return realO.call(this, q, ...rest); };
  fs.readFileSync = function (q, ...rest) { deny(q); return realR.call(this, q, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.lstatSync = realL; fs.readFileSync = realR; fs.openSync = realO; syncBuiltinESMExports(); });
  const c = custodyOf(p.config, p.env);
  assert.equal(c.sshAgent, true); assert.equal(c.vault, true);
  assert.match(c.incomplete ?? "", /cannot be read \(EACCES\): the hook's account must be able to read it \(see CUSTODY\.md §8\); fix its permissions or move it/, "incomplete, named (2112a0b5: not)");
  assert.equal("accountBoundary" in c, false, "no account-boundary branch (MR-486)");
  assertUnchecked(write(p, p.custom), /the hook's account must be able to read it/);
});
