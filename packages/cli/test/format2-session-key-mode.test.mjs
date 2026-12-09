// MR-351 row 73 (MR-389): the format-2 session key file (format2.ts sessionSigner) is refused for group/other mode bits on POSIX and
// NOT on Windows, whose synthetic modes always show them (the file's ACL protects it there). Its other checks (a regular file of at
// most 4096 bytes holding the admitted session's key) hold on both. On Windows this runs natively; on a POSIX host the Windows half
// runs as a stand-in, the CLI with process.platform reporting win32 (support/as-win32.mjs). Build first: pnpm -r build.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { chmodSync, copyFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const here = fileURLToPath(new URL(".", import.meta.url));
const CLI = resolve(here, "../bin/irontrellis.mjs");
const AS_WIN32 = resolve(here, "support/as-win32.mjs");
assert.ok(existsSync(resolve(here, "../dist/format2.js")), "build first (pnpm -r build)");
const core = await import("@ramex-labs/irontrellis");
const ON_WINDOWS = process.platform === "win32";

/** The CLI with --json; asWindows: natively on Windows, else through the win32 stand-in. */
const run = (args, env, asWindows = false) => {
  const r = spawnSyncBounded(process.execPath, [...(asWindows && !ON_WINDOWS ? ["--import", pathToFileURL(AS_WIN32).href] : []), CLI, ...args, "--json"], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", ...env } }, 60_000);
  let json;
  try { json = JSON.parse(r.stdout); } catch { json = undefined; }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, json };
};

test("MR-351 row 73: --session-key with group/other mode bits is accepted on Windows and refused on POSIX; the file's other checks hold on both", (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-f2key-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "history.jsonl"), key = join(dir, "bot.key");
  // MR-467 item 5: on Windows a session key is used only from inside the profile folder. The Windows half stands that folder
  // here (the profile seam, live seams only), so it still tests the MODE BITS: the key and the history are inside it.
  const env = { IRONTRELLIS_HISTORY: history, IRONTRELLIS_HOME: join(dir, "home"), IRONTRELLIS_TEST_PROFILE_RULE_HOME: dir };
  for (const args of [["init"], ["agent", "create", "bot"], ["session", "admit", "s:bot", "--agent", "bot", "--epoch", "1", "--key", "k:bot", "--expires", "+1d", "--new-key", key]]) {
    const r = run(args, env);
    assert.equal(r.code, 0, `setup: ${args.join(" ")}\n${r.stdout}\n${r.stderr}`);
  }
  if (!ON_WINDOWS) chmodSync(key, 0o644);
  assert.notEqual(statSync(key).mode & 0o077, 0, `setup: the key file shows group/other bits (mode ${(statSync(key).mode & 0o777).toString(8)})`);
  // Each attempt asks for another resource: a repeated refusal of the same request is coalesced, not recorded again.
  const refusal = (file, resource) => ["authorize", "--actor", "bot", "--action", "read", "--resource", resource, "--record-refusal", "--session", "s:bot", "--session-key", file];
  const events = () => core.openHistoryStore(history).state().events;
  const before = events().length;
  // Windows: the key is used; the DENY is recorded as a refusal signed by the session.
  const win = run(refusal(key, "doc:windows"), env, true);
  assert.equal(win.json?.refusal?.recorded, true, `win32: the refusal is recorded\n${win.stdout}\n${win.stderr}`);
  const recorded = events();
  assert.equal(recorded.length, before + 1);
  assert.deepEqual([recorded.at(-1).type, recorded.at(-1).data.runtimeSessionId], ["REQUEST_REFUSED", "s:bot"]);
  // ...and the file's other checks still hold there: more than 4096 bytes is not a session key file; nothing is recorded.
  const big = join(dir, "big.key");
  writeFileSync(big, readFileSync(key, "utf8").trim() + " ".repeat(5000));
  const tooBig = run(refusal(big, "doc:too-big"), env, true);
  assert.equal(tooBig.json?.error?.code, "KEY_UNAVAILABLE", tooBig.stdout + tooBig.stderr);
  assert.equal(events().length, before + 1, "win32: nothing recorded with a file that is not a session key file");
  // ...and the profile rule (MR-467 item 5, the contrast): the same key outside the profile folder is refused, nothing recorded.
  const elsewhere = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-f2key-out-"))));
  t.after(() => rmSync(elsewhere, { recursive: true, force: true, maxRetries: 10 }));
  const outside = join(elsewhere, "bot.key"); copyFileSync(key, outside);
  const out = run(refusal(outside, "doc:outside-profile"), env, true);
  assert.deepEqual([out.json?.error?.code, out.json?.error?.context?.reason], ["KEY_UNAVAILABLE", "OUTSIDE_PROFILE"], out.stdout + out.stderr);
  assert.equal(events().length, before + 1, "win32: nothing recorded with a key outside the profile folder");
  if (ON_WINDOWS) return;
  // POSIX: the same file is refused for its mode and nothing is recorded; owner-only, it is used.
  const posix = run(refusal(key, "doc:posix-loose"), env);
  assert.equal(posix.json?.error?.code, "KEY_UNAVAILABLE", posix.stdout + posix.stderr);
  assert.equal(events().length, before + 1, "POSIX: nothing recorded with a group-readable key file");
  chmodSync(key, 0o600);
  const owner = run(refusal(key, "doc:posix-owner-only"), env);
  assert.equal(owner.json?.refusal?.recorded, true, owner.stdout + owner.stderr);
  assert.equal(events().length, before + 2);
});
