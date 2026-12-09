// MR-351 row 91: the gateway's two Windows callers of the private-file rules, against their POSIX contrasts: its connector
// key file (config.ts readKeyFile) and its rendered-request side log (records.ts appendSideLogLine, over Core's helper).
// On Windows the mode is synthetic (0666 for any writable file) and is not held against either file (its folder's ACL
// protects it, docs/PLATFORMS.md section 3); a second hard link still refuses both; and, Windows having no O_NOFOLLOW, a
// symbolic link at the key path is refused by name. The win32 arms run with process.platform reporting "win32"
// (natively on a Windows host); the symbolic-link arm runs on Windows only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readKeyFile } from "../dist/config.js";
import { appendSideLogLine } from "../dist/records.js";
import { GatewayError } from "../dist/data.js";
import { tracked } from "./support/tmp.mjs";

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const workspace = (t) => { const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-gateway-win32-"))); t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 })); return dir; };
const KEY = `0x${"11".repeat(32)}`;
const read = (path) => { try { return readKeyFile(path); } catch (error) { return error; } };
/** Whether this Windows host lets this account create a symbolic link (administrator rights or developer mode). */
function canSymlink() {
  if (process.platform !== "win32") return false;
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-gateway-symlink-probe-")));
  try { writeFileSync(join(dir, "target"), "x"); symlinkSync(join(dir, "target"), join(dir, "link"), "file"); return true; } catch { return false; } finally { rmSync(dir, { recursive: true, force: true }); }
}
const SYMLINK_SKIP = process.platform !== "win32" ? "Windows only: there the open has no O_NOFOLLOW, so the key path is checked by name"
  : canSymlink() ? false : "creating a symbolic link needs administrator rights or developer mode on this Windows host";

test("MR-351 row 91: the connector key file on win32: its synthetic mode is not held against it; a second hard link is", async (t) => {
  const dir = workspace(t), key = join(dir, "gateway.key");
  writeFileSync(key, `${KEY}\n`, { mode: 0o644 });
  chmodSync(key, 0o644);
  // Contrast: the POSIX rule refuses a group/other-readable key (on a Windows host: the 0666 it reports).
  const posix = await asPlatform("linux", () => read(key));
  assert.equal(posix.code, "KEY_UNAVAILABLE", String(posix));
  const win = await asPlatform("win32", () => read(key));
  assert.equal(win, KEY, `win32: the key is read (${win?.detail ?? win?.message ?? ""})`);
  linkSync(key, join(dir, "second-name.key"));
  const linked = await asPlatform("win32", () => read(key));
  assert.notEqual(linked, KEY, "a second hard link: the key is not read");
  assert.equal(linked.code, "KEY_UNAVAILABLE");
});

test("MR-351 row 91: the gateway's side log on win32: its synthetic mode is not held against it; a second hard link refuses it with the gateway's own SIDE_LOG_NOT_PRIVATE, nothing written", async (t) => {
  const dir = workspace(t), log = join(dir, "history.jsonl.refusals.rendered.log");
  writeFileSync(log, "", { mode: 0o644 });
  chmodSync(log, 0o644);
  const append = (value) => appendSideLogLine(log, value).then(() => "appended", (error) => error);
  const posix = await asPlatform("linux", () => append({ n: 0 }));
  assert.equal(readFileSync(log, "utf8"), "", "POSIX: refused, nothing written");
  assert.ok(posix instanceof GatewayError && posix.code === "SIDE_LOG_NOT_PRIVATE", String(posix));
  const win = await asPlatform("win32", () => append({ n: 1 }));
  assert.equal(readFileSync(log, "utf8"), '{"n":1}\n', `win32: the line is appended (${win?.detail ?? win})`);
  linkSync(log, join(dir, "second-name.log"));
  const linked = await asPlatform("win32", () => append({ n: 2 }));
  assert.equal(readFileSync(log, "utf8"), '{"n":1}\n', "a second hard link: nothing written");
  assert.ok(linked instanceof GatewayError, `the refusal is the gateway's own error: ${linked?.constructor?.name} ${String(linked)}`);
  assert.equal(linked.code, "SIDE_LOG_NOT_PRIVATE");
});

test("MR-351 row 91: on Windows a symbolic link at the connector key path is refused by name (no O_NOFOLLOW there), the target never read", { skip: SYMLINK_SKIP }, (t) => {
  const dir = workspace(t), target = join(dir, "real.key"), key = join(dir, "gateway.key");
  writeFileSync(target, `${KEY}\n`);
  symlinkSync(target, key, "file");
  assert.equal(read(target), KEY, "guard: the target itself is a readable key");
  const linked = read(key);
  assert.notEqual(linked, KEY, "the key is not read through the link");
  assert.equal(linked.code, "KEY_UNAVAILABLE");
});
