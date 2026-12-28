// MR-483 item 4 (the core premise re-check; BUILDER row signer.ts:136): hooks custody-paths.ts custodyOf read the retired owner key files
// with retiredOwnerKeyFilesFor, which answers [] when the history's folder cannot be listed; custody then declared nothing for the
// retired keys, and their signer paths (an ssh-agent socket, a Vault token) went unprotected. Now listed strictly: a folder that
// cannot be listed leaves custody unknown, so every custody rule applies. Red at a0ef71ee: no rule applied.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
const { tracked } = await import("./support/tmp.mjs");
const { custodyOf } = await import("../dist/protect.js");

function readdirFails(t, at, code) {
  const real = fs.readdirSync, state = { hits: 0 };
  fs.readdirSync = function (p, ...rest) { if (typeof p === "string" && resolve(p) === resolve(at)) { state.hits += 1; throw Object.assign(new Error(code + ": stand-in, scandir '" + p + "'"), { code, syscall: "scandir", path: p }); } return real.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.readdirSync = real; syncBuiltinESMExports(); });
  return state;
}
function folder(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483-custody-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
const ENV = (home) => ({ HOME: home, SSH_AUTH_SOCK: "/tmp/agent.sock" });

for (const code of ["EACCES", "EPERM", "EIO"]) {
  test(`MR-483 custodyOf, ${code}: a history folder that cannot be listed leaves the retired keys unknown: every custody rule applies`, (t) => {
    const dir = folder(t), history = join(dir, "h.jsonl");
    const st = readdirFails(t, dir, code);
    const c = custodyOf({ history }, ENV(dir));
    assert.ok(st.hits >= 1, "the stand-in was met");
    assert.equal(c.sshAgent, true, "the ssh-agent rule applies (a0ef71ee: no rule: the retired keys read as none)");
    assert.equal(c.vault, true, "the Vault rule applies");
    assert.ok(c.paths.includes("/tmp/agent.sock") && c.paths.includes(join(dir, ".vault-token")), JSON.stringify(c.paths));
  });
}

test("MR-483 custodyOf control: a history folder that lists, with no key files, declares nothing (as before)", (t) => {
  const dir = folder(t);
  const c = custodyOf({ history: join(dir, "h.jsonl") }, ENV(dir));
  assert.equal(c.sshAgent, false); assert.equal(c.vault, false); assert.deepEqual(c.paths, []);
});
