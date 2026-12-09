// MR-458 (c)5: a --trusted-history (cosign's independent base) that is a link is refused COSIGN_BASE_UNAVAILABLE ("Cannot verify the
// independent history at <file>. Select a stable regular file ..."), on Windows as on POSIX. POSIX refuses it at the open
// (O_NOFOLLOW). Windows has no O_NOFOLLOW and Node opens through a link there, so before MR-458 the link was opened, its target
// read, and the name check then refused it COSIGN_BASE_CHANGED ("... changed. Refresh your own trusted copy ..."), the wrong
// reason. The name is now looked at first where the open cannot refuse a link (cosign-base.ts snapshotSource).
// Forced arm (any host): process.platform reports "win32" and a stand-in for fs.openSync opens through a link, as Windows does
// (O_NOFOLLOW dropped). Real arm (this host): a real link, as this account can make one: a file symbolic link, or, where Windows
// refuses that to this account (EPERM: no symlink privilege), a junction; both are refused UNAVAILABLE with no stand-in.
// Red at 3e6e9f07: the forced arm gave COSIGN_BASE_CHANGED.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { syncBuiltinESMExports } from "node:module";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const { withIndependentHistory } = await import("../dist/cosign-base.js");
// MR-466 (b): the refusal now says it is the link (context.reason LINK, and the LINK sentence); before: the general sentence,
// "Cannot verify the independent history at <file>. Select a stable regular file obtained through your own trusted source."
const LINKED = (file) => "The independent history at " + file + " is reached through a link (the file itself or a folder above it). Give the file's own path, with no link on the way, from your own trusted source.";

function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** Windows' open, on any host: no O_NOFOLLOW, so a link is opened through. */
function windowsOpen(fn) {
  const open = fs.openSync, NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;
  fs.openSync = function (p, flags, ...rest) { return open.call(this, p, typeof flags === "number" ? flags & ~NOFOLLOW : flags, ...rest); };
  syncBuiltinESMExports();
  try { return fn(); } finally { fs.openSync = open; syncBuiltinESMExports(); }
}
/** The refusal for --trusted-history <file>: its code and message (the inspection itself is never reached). */
function refusal(file) {
  try { withIndependentHistory({ history: file }, () => { throw new Error("the base was accepted"); }); return { accepted: true }; }
  catch (error) { return { code: error?.code, reason: error?.context?.reason, message: error?.message }; }
}
function fixture() {
  const dir = tracked(fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "mr458-base-"))));
  const target = join(dir, "history.jsonl");
  fs.writeFileSync(target, "{\"not\":\"read\"}\n");
  return { dir, target };
}

test("MR-458 (c)5 (forced win32, any host): a --trusted-history that is a link is COSIGN_BASE_UNAVAILABLE, not COSIGN_BASE_CHANGED", (t) => {
  const { dir, target } = fixture();
  const link = join(dir, "link.jsonl");
  // The link itself: a file symbolic link where this account may make one, else (Windows without the privilege) a junction.
  let made = "symlink";
  try { fs.symlinkSync(target, link); } catch (error) { assert.equal(process.platform, "win32", "a symlink is refused only on Windows: " + error?.code); assert.equal(error?.code, "EPERM"); made = undefined; }
  if (made === undefined) { t.diagnostic("this Windows account cannot make a file symbolic link (EPERM): the forced arm uses a junction"); fs.mkdirSync(join(dir, "real")); fs.symlinkSync(join(dir, "real"), link, "junction"); }
  const got = asWin32(() => windowsOpen(() => refusal(link)));
  assert.deepEqual(got, { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK", message: LINKED(link) });
});

test("MR-458 (c)5 (real arm, this host, no stand-in): a linked --trusted-history is COSIGN_BASE_UNAVAILABLE", () => {
  const { dir, target } = fixture();
  const link = join(dir, "link.jsonl");
  let kind = "symlink";
  try { fs.symlinkSync(target, link); }
  catch (error) {
    // The premise of the standard-account arm: Windows refuses a file symbolic link to an account without the privilege.
    assert.equal(process.platform, "win32", "a symlink is refused only on Windows: " + error?.code); assert.equal(error?.code, "EPERM");
    kind = "junction"; fs.mkdirSync(join(dir, "real")); fs.symlinkSync(join(dir, "real"), link, "junction");
  }
  assert.ok(fs.lstatSync(link).isSymbolicLink(), "the premise: Node's lstat reports the " + kind + " as a link");
  assert.deepEqual(refusal(link), { code: "COSIGN_BASE_UNAVAILABLE", reason: "LINK", message: LINKED(link) }, kind);
});
