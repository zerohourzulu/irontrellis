// MR-476 (named for Astra): a raw Windows errno on a trusted input's or a custody file's path is the NAMED refusal, never a raw error
// (itrunner pass 2 at 91948a57, a standard user: a junction it made is not followed for it, Redirection Guard, and stat, lstat or
// open through it throws errno UNKNOWN; EPERM or EACCES at a reparse point too). LINK when a link or junction lies on the path,
// else UNKNOWN. The Windows rule runs on any host through IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM=win32 and _HOME; the errno is made
// by a stand-in for Redirection Guard on node:fs (below; no product seam).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { tracked } from "./support/tmp.mjs";

const trusted = await import("../src/trusted-input.ts");
const custody = await import("../src/custody/index.ts");
const profileRule = await import("../src/custody/profile.ts");
const RULE_PLATFORM = "IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM", RULE_HOME = "IRONTRELLIS_TEST_PROFILE_RULE_HOME";
const LINKED = /is reached through a symbolic link or junction/;
/**
 * MR-476 stand-in for Windows Redirection Guard (itrunner pass 2): a junction a standard user made is not followed for that user,
 * so a file-system call that goes THROUGH it (any call on a path below it, and a following call on the junction itself: stat,
 * open, mkdir, realpath) fails with a raw errno (UNKNOWN; EPERM or EACCES at the reparse point), while lstat and readlink of the
 * junction itself still read it. `through`: the junctions; `at`: paths that cannot be examined at all (every call on them and
 * below fails); `only`: limit the stand-in to these calls. Patched on node:fs and synced into its ESM exports
 * (syncBuiltinESMExports), so the product's own `import { lstatSync } from "node:fs"` meets it; restored by restore() and in
 * t.after. `hits` counts the calls it refused (the premise that it was met).
 */
function redirectionGuard(t, { through = [], at = [], code = "UNKNOWN", only } = {}) {
  const roots = (list) => list.map((p) => resolve(p));
  const junctions = roots(through), blocked = roots(at);
  const NOT_FOLLOWING = new Set(["lstatSync", "readlinkSync"]);
  const refused = (name, abs) => blocked.some((r) => abs === r || abs.startsWith(r + sep)) ||
    junctions.some((r) => abs.startsWith(r + sep) || (abs === r && !NOT_FOLLOWING.has(name)));
  const state = { hits: 0 };
  const saved = {};
  const wrap = (name, real) => function (p, ...rest) {
    if (typeof p === "string" && (only === undefined || only.includes(name))) {
      const abs = resolve(p);
      if (refused(name, abs)) {
        state.hits += 1;
        if (name === "existsSync") return false;
        const syscall = name.replace(/Sync$/, "");
        throw Object.assign(new Error(code + ": stand-in for Redirection Guard, " + syscall + " '" + abs + "'"), { code, errno: code === "UNKNOWN" ? -4094 : -1, syscall, path: abs });
      }
    }
    return real.call(this, p, ...rest);
  };
  for (const name of ["lstatSync", "statSync", "openSync", "readFileSync", "mkdirSync", "readlinkSync", "readdirSync", "accessSync", "realpathSync", "existsSync"]) {
    const real = fs[name];
    saved[name] = real;
    const wrapped = wrap(name, real);
    if (name === "realpathSync") wrapped.native = wrap("realpathSync", real.native);
    fs[name] = wrapped;
  }
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; for (const [name, real] of Object.entries(saved)) fs[name] = real; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}

function scratch(t, { rule = true } = {}) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-mr476-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const profile = join(root, "profile"); mkdirSync(profile);
  if (rule) {
    const saved = { [RULE_PLATFORM]: process.env[RULE_PLATFORM], [RULE_HOME]: process.env[RULE_HOME] };
    process.env[RULE_PLATFORM] = "win32"; process.env[RULE_HOME] = profile;
    t.after(() => { for (const [name, value] of Object.entries(saved)) { if (value === undefined) delete process.env[name]; else process.env[name] = value; } });
  }
  return { root, profile };
}
const junctionTo = (target, at) => { symlinkSync(target, at, process.platform === "win32" ? "junction" : "dir"); assert.equal(lstatSync(at).isSymbolicLink(), true, "premise: the junction is a link"); return at; };

test("MR-476 trusted input (forced Windows): an open that fails with a raw UNKNOWN on a clear path is refused UNKNOWN (it cannot be examined), not UNREADABLE with the errno", (t) => {
  const { profile } = scratch(t);
  const file = join(profile, "trusted.json"); writeFileSync(file, "{}\n", { mode: 0o600 });
  const guard = redirectionGuard(t, { at: [file], only: ["openSync"] });
  let r;
  try { r = trusted.readTrustedInputSync(file, 1 << 20); } finally { guard.restore(); }
  assert.ok(guard.hits > 0, "premise: the open met the stand-in");
  assert.deepEqual(r, { refused: { reason: "UNKNOWN" } }, "a raw UNKNOWN on the open is the named UNKNOWN: " + JSON.stringify(r));
});

test("MR-476 trusted input (POSIX rule, Builder review): an open through an account's own folder link (which the POSIX rule allows) that fails with EPERM stays UNREADABLE with its errno: only the Windows rule blames a permission error on a link", { skip: process.platform === "win32" ? "POSIX rule (Windows: the forced-Windows arms)" : false }, (t) => {
  const { root } = scratch(t, { rule: false });
  const kept = join(root, "kept"); mkdirSync(kept, { mode: 0o700 });
  writeFileSync(join(kept, "trusted.json"), "{}\n", { mode: 0o600 });
  const link = junctionTo(kept, join(root, "kept-link"));
  const guard = redirectionGuard(t, { through: [link], code: "EPERM", only: ["openSync"] });
  let r;
  try { r = trusted.readTrustedInputSync(join(link, "trusted.json"), 1 << 20); } finally { guard.restore(); }
  assert.ok(guard.hits > 0, "premise: the open through the link met the stand-in");
  assert.deepEqual(r, { refused: { reason: "UNREADABLE" }, errno: "EPERM" }, "POSIX: EPERM through an allowed link is not blamed on the link: " + JSON.stringify(r));
});

test("MR-476 custody (forced Windows): the profile rule's own check of a key reference reached through the account's own junction says LINK (the folders above the one that cannot be examined are still examined), not 'could not be checked'", (t) => {
  const { profile } = scratch(t);
  const kept = join(profile, "kept"); mkdirSync(kept);
  const reference = join(kept, "h.jsonl.owner-key.json");
  writeFileSync(reference, "{}\n", { mode: 0o600 });
  const junction = junctionTo(kept, join(profile, "kept-junction"));
  const guard = redirectionGuard(t, { through: [junction] });
  let why;
  try { why = profileRule.profileRefusal(join(junction, "h.jsonl.owner-key.json")); } finally { guard.restore(); }
  assert.ok(guard.hits > 0, "premise: a call through the junction met the stand-in");
  assert.match(why ?? "accepted", LINKED, "named for the junction: " + why);
});

test("MR-476 custody (forced Windows): a tokenFile through the account's own junction (a raw UNKNOWN, or EPERM at the reparse point) is refused for the link, not as a file that cannot be read; nothing is sent", async (t) => {
  const { profile } = scratch(t);
  const vault = { requests: 0 };
  const server = createServer((req, res) => { vault.requests += 1; res.writeHead(404); res.end("{}"); });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => new Promise((done) => server.close(done)));
  const kept = join(profile, "kept"); mkdirSync(kept);
  writeFileSync(join(kept, "token"), "hvs.TOKEN\n", { mode: 0o600 });
  const junction = junctionTo(kept, join(profile, "kept-junction"));
  const spec = { kind: "vault-transit", address: "http://127.0.0.1:" + server.address().port, key: "owner", keyVersion: 1, tokenFile: join(junction, "token") };
  for (const code of ["UNKNOWN", "EPERM"]) {
    const guard = redirectionGuard(t, { through: [junction], code });
    let error;
    try { await custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: "0x" + "11".repeat(32), signer: spec })).signHash("0x" + "ab".repeat(32)); } catch (e) { error = e; } finally { guard.restore(); }
    assert.ok(guard.hits > 0, code + ": premise: a call through the junction met the stand-in");
    assert.equal(error?.code, "SIGNER_FAILED", code + ": refused: " + error?.message);
    assert.equal(error.detail?.reason, "OUTSIDE_PROFILE", code + ": refused under the profile rule for the junction, not NO_TOKEN (cannot be read): " + error.message);
    assert.match(error.message, LINKED, code + ": " + error.message);
  }
  assert.equal(vault.requests, 0, "nothing was sent");
});
