// MR-485 item 1 (kept by MR-486): the custom signer paths an owner key reference names (programs, sockets, Vault token and CA files)
// must be changeable only by the owner or root. doctor, run as the owner, checks each one (POSIX): owned by the owner or root, not
// writable by group or others, every folder above it too (core posixFolderAuthority). New in batch 9: at 2112a0b5 nothing checked it.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const { custodyPathWeakness } = await import("../dist/doctor.js");
const POSIX = process.platform === "win32" && "POSIX owners and modes (Windows: later list)";

function folder(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr485-doctor-")));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("MR-485 doctor: a custom signer path writable by group or others is named", { skip: POSIX }, (t) => {
  const dir = folder(t), p = join(dir, "signer.sh");
  fs.writeFileSync(p, "#!/bin/sh\n"); fs.chmodSync(p, 0o666);
  assert.match(custodyPathWeakness(p) ?? "", /writable by group or others \(mode 0666\)/);
});

test("MR-485 doctor: a custom signer path under a folder writable by group or others (not sticky) is named, with the folder", { skip: POSIX }, (t) => {
  const dir = folder(t), open = join(dir, "open"), p = join(open, "vault-token");
  fs.mkdirSync(open); fs.chmodSync(open, 0o777);
  fs.writeFileSync(p, "token\n", { mode: 0o600 });
  assert.match(custodyPathWeakness(p) ?? "", new RegExp("the folder " + open.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + " is writable by group or others"));
});

test("MR-485 doctor controls: a private custom path in a private folder is fine; a path that is not there (an agent socket not running) is nothing to judge", { skip: POSIX }, (t) => {
  const dir = folder(t), p = join(dir, "agent.sock.file");
  fs.writeFileSync(p, "x\n", { mode: 0o600 });
  assert.equal(custodyPathWeakness(p), undefined);
  assert.equal(custodyPathWeakness(join(dir, "missing.sock")), undefined);
});
