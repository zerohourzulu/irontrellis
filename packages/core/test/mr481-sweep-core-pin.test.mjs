// MR-481 item 6 (THE SWEEP, core), store.ts #carriedAttestation: a writer that cannot attest the new head itself (an
// agent session) rewrites the pin carrying the owner's last attestation over a prefix; a pin it could not read (any error)
// carried nothing, so the pin was replaced WITHOUT the owner's attestation. Red at 4206473b (the pin loses it); green with
// the strict read (a pin that cannot be read refuses, named, and is left as it is). Contrast: a readable pin is rewritten
// carrying the attestation. Temp folders only.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { createLocalDomain, createLocalOwner, openLocalRuntime } = await import("../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../src/crypto/suites.ts");
const HOUR = 3_600_000;

/** openSync of \`path\` for READING fails with \`code\` while armed (the pin's write goes through a temp file and a rename). */
function readStandIn(t, path, code) {
  const state = { hits: 0, armed: false };
  const real = fs.openSync;
  const readOnly = (flags) => flags === undefined || flags === "r" || (typeof flags === "number" && (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR)) === 0);
  fs.openSync = function (p, flags, ...rest) {
    if (state.armed && typeof p === "string" && resolve(p) === path && readOnly(flags)) { state.hits += 1; throw Object.assign(new Error(code + ": stand-in, open '" + p + "'"), { code, errno: -1, syscall: "open", path: p }); }
    return real.call(this, p, flags, ...rest);
  };
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; fs.openSync = real; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}
async function setup(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr481-pin-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const config = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() };
  const owner = await createLocalOwner(config);
  await owner.createAgent({ id: "bea" });
  const bea = generateKeyPair("ed25519", "key:bea");
  await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: bea.credential, expiresAt: Date.now() + HOUR });
  owner.close();
  const rt = openLocalRuntime({ ...config, session: "session:bea", signHash: signHashWith(bea), witness: false });
  return { h: config.historyFile, rt };
}
const refused = (n) => ({ request: { actorId: "bea", action: "read", resource: "nowhere:" + n, claimedAt: Date.now() } });

for (const code of ["EACCES", "EIO"]) {
  test("MR-481 store.ts #carriedAttestation, " + code + ": a pin that cannot be read is never rewritten without the owner's attestation", async (t) => {
    const { h, rt } = await setup(t);
    await rt.recordRefusal(refused(0)); // the session's store is open and has written once
    const head = h + ".head";
    const before = fs.readFileSync(head);
    assert.ok(JSON.parse(before.toString("utf8")).attestation !== undefined, "premise: the pin carries the owner's attestation");
    const st = readStandIn(t, head, code);
    st.armed = true;
    let result, refusal;
    try { result = await rt.recordRefusal(refused(1)); } catch (error) { refusal = error; }
    st.restore();
    assert.ok(st.hits > 0, "the pin read was refused by the stand-in");
    const after = JSON.parse(fs.readFileSync(head, "utf8"));
    assert.ok(after.attestation !== undefined, "the pin still carries the owner's attestation: 4206473b rewrote it without (" + JSON.stringify(Object.keys(after)) + ")");
    assert.deepEqual(fs.readFileSync(head), before, "the pin is left as it was");
    assert.equal(refusal?.code, "WRITE_UNCONFIRMED", "refused, named: " + String(refusal?.message ?? refusal) + " / result " + JSON.stringify(result));
    assert.equal(refusal.message, "the pinned head " + head + " cannot be read (" + code + "); it was left as it is, never rewritten without the owner attestation it carries (the events are recorded: irontrellis repin rewrites it)");
  });
}
test("MR-481 store.ts #carriedAttestation, contrast: a readable pin is rewritten to the new head carrying the owner's attestation", async (t) => {
  const { h, rt } = await setup(t);
  await rt.recordRefusal(refused(0));
  const before = JSON.parse(fs.readFileSync(h + ".head", "utf8"));
  const result = await rt.recordRefusal(refused(1));
  const after = JSON.parse(fs.readFileSync(h + ".head", "utf8"));
  assert.notEqual(result.recorded, false, "recorded: " + JSON.stringify(result));
  assert.ok(after.position > before.position, "the pin moved to the new head");
  assert.ok(after.attestation !== undefined, "and carries the owner's attestation");
});
