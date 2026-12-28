// MR-488 item 3 (Astra at 4a5722c1): doctor's custody checks. (a) A signer path that does not exist yet (an agent socket that is not
// running) is judged by the EXISTING folders above it: whoever can write the deepest one could create it. (b) A path that cannot be
// examined is UNCERTAIN, never fine. (c) The coverage of the hooks' protect list comes from the STRICT inventory; an incomplete one
// is named (HOOKS_PROTECT_INCOMPLETE) and no coverage is claimed. POSIX (owners and modes). Red at 4a5722c1.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
const doctor = await import("../dist/doctor.js");
const core = await import("@ramex-labs/irontrellis");
const POSIX = process.platform === "win32" && "POSIX owners and modes (Windows: later list)";
const ROOT = typeof process.getuid === "function" && process.getuid() === 0 && "root reads past modes";

function folder(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr488-doctor-")));
  t.after(() => { try { fs.chmodSync(dir, 0o700); } catch { /* gone */ } fs.rmSync(dir, { recursive: true, force: true }); });
  return dir;
}

test("MR-488 item 3 (a): a signer path that does not exist yet, under a folder others can write (not sticky): named, whoever can write it could create it", { skip: POSIX }, (t) => {
  const dir = folder(t), open = join(dir, "open");
  fs.mkdirSync(open); fs.chmodSync(open, 0o777);
  const why = doctor.custodyPathWeakness(join(open, "sockets", "agent.sock"));
  // MR-489 item 2 (an expectation change, named): the deepest existing folder's CREATE permission is checked explicitly.
  assert.match(why ?? "", new RegExp("does not exist yet, and " + open.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + " is writable by group or others \\(mode 0777\\), so another account could create it"), "4a5722c1: " + why);
});

test("MR-488 item 3 (b): a signer path that cannot be examined (EACCES) is UNCERTAIN, never fine", { skip: POSIX }, (t) => {
  const dir = folder(t), p = join(dir, "vault-token");
  fs.writeFileSync(p, "x\n", { mode: 0o600 });
  const real = fs.lstatSync;
  fs.lstatSync = function (q, ...rest) { if (typeof q === "string" && resolve(q) === resolve(p)) throw Object.assign(new Error("EACCES: stand-in, lstat"), { code: "EACCES" }); return real.call(this, q, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.lstatSync = real; syncBuiltinESMExports(); });
  assert.match(doctor.custodyPathWeakness(p) ?? "", /^its writability is uncertain: it cannot be examined \(EACCES\)$/);
});

test("MR-488 item 3 (c): the inventory comes from the STRICT enumerator: a history folder that cannot be listed, and a retired reference that cannot be read, are named incomplete", { skip: POSIX || ROOT }, (t) => {
  const dir = folder(t), history = join(dir, "h.jsonl");
  const socket = join(dir, "agent.sock");
  const reference = JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:0", scheme: "ed25519", publicKey: core.generateKeyPair("ed25519", "x").credential, signer: { kind: "ssh-agent", socket } }) + "\n";
  const retired = history + ".owner-key.owner-0.retired.json";
  fs.writeFileSync(retired, reference, { mode: 0o600 });
  const complete = doctor.hookCustodyInventory(history, {});
  assert.equal(complete.incomplete, undefined, String(complete.incomplete));
  assert.ok(complete.paths.includes(socket), "the retired reference's socket is in the inventory");
  fs.chmodSync(dir, 0o300); // search but not list: the strict enumerator refuses
  const unlisted = doctor.hookCustodyInventory(history, {});
  fs.chmodSync(dir, 0o700);
  assert.match(unlisted.incomplete ?? "", /cannot be listed|EACCES/, "a folder that cannot be listed is incomplete, named");
  fs.chmodSync(retired, 0o000);
  const unread = doctor.hookCustodyInventory(history, {});
  fs.chmodSync(retired, 0o600);
  assert.match(unread.incomplete ?? "", /cannot be read by this account/);
});
