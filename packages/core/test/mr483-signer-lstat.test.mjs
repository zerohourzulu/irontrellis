// MR-483 item 1 (Astra HIGH at a0ef71ee, named): core signer.ts readCheckedJson. Without O_NOFOLLOW (Windows) the lstat is the only
// look that settles a link; a0ef71ee discarded a failed lstat and opened the name, so a link in the key path was never settled. Now a
// failed lstat other than ENOENT refuses KEY_UNAVAILABLE before the open. Reached on every host by forcing win32 (process.platform),
// as dispositions.ts decides the branch; real Windows evidence comes from the r-runs on both accounts.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { tracked } from "./support/tmp.mjs";
const signerLib = await import("../src/signer.ts");

async function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** lstatSync at `at` throws `code` (an inconclusive look: what an ACL or a Redirection Guard can give); counts the opens of `at`. */
function lstatFails(t, at, code) {
  const realL = fs.lstatSync, realO = fs.openSync, state = { lstats: 0, opens: 0 };
  fs.lstatSync = function (p, ...rest) { if (typeof p === "string" && resolve(p) === resolve(at)) { state.lstats += 1; throw Object.assign(new Error(code + ": stand-in, lstat '" + p + "'"), { code, syscall: "lstat", path: p }); } return realL.call(this, p, ...rest); };
  fs.openSync = function (p, ...rest) { if (typeof p === "string" && resolve(p) === resolve(at)) state.opens += 1; return realO.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.lstatSync = realL; fs.openSync = realO; syncBuiltinESMExports(); });
  return state;
}
function keyDir(t) {
  const dir = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr483-signer-"))));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const key = join(dir, "owner.key.json");
  signerLib.createOwnerKeyFile(key);
  return { dir, key };
}

for (const code of ["EPERM", "EACCES", "EIO"]) {
  test(`MR-483 signer (Astra HIGH at a0ef71ee, named), forced win32, ${code}: a key file whose lstat is inconclusive refuses KEY_UNAVAILABLE BEFORE it is opened`, async (t) => {
    // Red at a0ef71ee: the failed lstat was discarded and the name opened (and on Windows, a link there followed).
    const { key } = keyDir(t);
    const st = lstatFails(t, key, code);
    let thrown, loaded;
    await asWin32(() => { try { loaded = signerLib.loadOwnerKeyFile(key); } catch (error) { thrown = error; } });
    assert.equal(loaded, undefined, "not loaded (a0ef71ee: loaded after the lstat failed)");
    assert.equal(thrown?.code, "KEY_UNAVAILABLE", String(thrown?.message ?? thrown));
    assert.match(thrown.message, new RegExp("cannot be examined \\(" + code + "\\), so whether it is a symbolic link cannot be settled; it was not opened"));
    assert.equal(st.opens, 0, "never opened");
  });
}

test("MR-485 item 2, forced win32: a swap between the look and the open (another file at the name by then) refuses KEY_UNAVAILABLE; nothing is loaded", async (t) => {
  // Red at 2112a0b5: the lstat was not bound to the descriptor, so the swapped-in key was loaded.
  const { dir, key } = keyDir(t);
  const other = join(dir, "other.key.json"); signerLib.createOwnerKeyFile(other, "owner:other");
  const realO = fs.openSync;
  fs.openSync = function (p, ...rest) { return realO.call(this, typeof p === "string" && resolve(p) === resolve(key) ? other : p, ...rest); }; // the swap, between the look and the open
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = realO; syncBuiltinESMExports(); });
  let thrown, loaded;
  await asWin32(() => { try { loaded = signerLib.loadOwnerKeyFile(key); } catch (error) { thrown = error; } });
  assert.equal(loaded, undefined, "not loaded (2112a0b5: the swapped key was loaded)");
  assert.equal(thrown?.code, "KEY_UNAVAILABLE", String(thrown?.message ?? thrown));
  assert.match(thrown.message, /changed between the look and the open/);
});

test("MR-485 item 2, forced win32: a missing key file is reported missing and NEVER opened", async (t) => {
  // Red at 2112a0b5: lstat's ENOENT let the open go ahead (the open then reported it).
  const { dir } = keyDir(t);
  const missing = join(dir, "missing.json");
  const realO = fs.openSync, state = { opens: 0 };
  fs.openSync = function (p, ...rest) { if (typeof p === "string" && resolve(p) === resolve(missing)) state.opens += 1; return realO.call(this, p, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = realO; syncBuiltinESMExports(); });
  await asWin32(() => { assert.throws(() => signerLib.loadOwnerKeyFile(missing), (e) => e.code === "KEY_UNAVAILABLE" && /unreadable/.test(e.message)); });
  assert.equal(state.opens, 0, "never opened");
});

test("MR-483 signer controls, forced win32: the direct key file loads as before; a real link is refused as a link; a missing file is the open's to report", async (t) => {
  const { dir, key } = keyDir(t);
  await asWin32(() => {
    assert.ok(signerLib.loadOwnerKeyFile(key), "a direct key file loads (unchanged)");
    const link = join(dir, "link.key.json");
    let made = true; try { fs.symlinkSync(key, link); } catch { made = false; }
    if (made) assert.throws(() => signerLib.loadOwnerKeyFile(link), (e) => e.code === "KEY_UNAVAILABLE" && /is a symbolic link/.test(e.message), "a real link: refused as a link");
    assert.throws(() => signerLib.loadOwnerKeyFile(join(dir, "missing.json")), (e) => e.code === "KEY_UNAVAILABLE" && /unreadable/.test(e.message), "missing: reported by the open, as before");
  });
});
