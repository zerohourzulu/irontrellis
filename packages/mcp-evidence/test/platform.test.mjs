// Windows readiness of the evidence bins (docs/PLATFORMS.md): the entry-point check that decides whether a compiled
// module runs its command line compares paths without case on win32, where npm's .cmd shim or a shell may spell the
// drive or a directory differently from the module URL; and the private configuration is not refused for its
// synthetic mode there.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { isEntryPoint } from "../dist/entry.js";
import { privateFile } from "../dist/config.js";
import { noteWindowsIdVerdict } from "@ramex-labs/irontrellis/platform";
import { tracked } from "./support/tmp.mjs";

async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}

test("isEntryPoint: the same file (through symlinks); case-insensitive on win32 only", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-evidence-platform-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const file = join(dir, "server.js");
  writeFileSync(file, "");
  const url = pathToFileURL(file).href;
  assert.equal(isEntryPoint(url, file), true);
  assert.equal(isEntryPoint(url, join(dir, "client.js")), false);
  assert.equal(isEntryPoint(url, undefined), false);
  assert.equal(isEntryPoint(url, file.toUpperCase(), "linux"), false);
  assert.equal(isEntryPoint(url, file.toUpperCase(), "win32"), true);
});

test("the private configuration file: refused for group/other bits on POSIX, not on win32 (the ACL protects it)", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-evidence-platform-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const file = join(dir, "gateway.json");
  writeFileSync(file, "{}");
  chmodSync(file, 0o644);
  if (process.platform !== "win32") assert.throws(() => privateFile(file, 1024), (e) => e.code === "CONFIG_UNAVAILABLE" && /owner-only/.test(e.detail));
  await asPlatform("win32", () => assert.equal(privateFile(file, 1024).toString(), "{}"));
});

// MR-351 row 82 (MR-389): on Windows the file read is the file opened only when its file id is exact (windowsInoExact on the held
// handle's id): an id the helper reported as not exactly identified is refused after the open, before any byte is returned. The
// verdict is planted for this very file (noteWindowsIdVerdict, as the f24 helper's read records it). On a POSIX host the win32
// branch runs with process.platform reporting "win32"; off Windows the verdict is never consulted.
test("MR-351 row 82: an opened file whose Windows id is not exact is refused; an exact one is read; off Windows the id verdict is not consulted", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-evidence-id-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const exact = join(dir, "exact.json"), inexact = join(dir, "inexact.json");
  for (const file of [exact, inexact]) { writeFileSync(file, "{}", { mode: 0o600 }); chmodSync(file, 0o600); }
  const id = statSync(inexact, { bigint: true });
  noteWindowsIdVerdict(String(id.dev), String(id.ino), { vol64: "", tagged: false, check: 3 });
  const onWindows = (fn) => (process.platform === "win32" ? fn() : asPlatform("win32", fn));
  await onWindows(() => {
    assert.equal(privateFile(exact, 1024).toString(), "{}", "win32: an exactly identified file is read");
    assert.throws(() => privateFile(inexact, 1024), (e) => e.code === "CONFIG_UNAVAILABLE" && e.detail === undefined, "win32: refused after the open (no bytes returned)");
  });
  if (process.platform !== "win32") assert.equal(privateFile(inexact, 1024).toString(), "{}", "POSIX: the same file is read");
});
