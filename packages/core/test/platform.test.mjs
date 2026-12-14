// Windows readiness (docs/PLATFORMS.md): the portable file-system helpers of src/platform.ts with the win32 branches
// driven through their `platform` option, and the engine paths that use them run with `process.platform` set to
// "win32" (the fs calls stay POSIX: this checks the branches, not NTFS). Also the line-ending rules of the store:
// a history converted to CRLF replays to the same state (the record hash covers the canonical encoding, not the
// bytes), a byte order mark is refused and named.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, constants as fsConstants, existsSync, linkSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
import { testHook } from "#test-seams";

const platform = await import("../src/platform.ts");
const { openHistoryStore } = await import("../src/store.ts");
const { createLocalDomain, createLocalOwner, openLocalOwner } = await import("../src/index.ts");
const { minimumWitnessPolicy, inspectMinimumPolicyMetadata, inspectMinimumPolicyPath, readWitnessState, updateWitnessState, WITNESS_POLICY_ENV } = await import("../src/witness-state.ts");
const { createOwnerKeyFile, loadOwnerKeyFile } = await import("../src/signer.ts");

const workspace = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-platform-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};
/** Assertions about the host's own POSIX behaviour (the win32 branches are driven explicitly either way). */
const POSIX = process.platform !== "win32";
const errno = (code) => Object.assign(new Error(`${code}: simulated`), { code });

/** Runs `fn` with `process.platform` reporting `value` (restored afterwards, also when `fn` rejects). */
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try {
    return await fn();
  } finally {
    Object.defineProperty(process, "platform", descriptor);
  }
}

// ---------------------------------------------------------------- replaceFileSync

test("replaceFileSync on win32: EPERM, EACCES and EBUSY are retried with a growing pause until the rename succeeds", () => {
  for (const code of ["EPERM", "EACCES", "EBUSY"]) {
    let calls = 0;
    const pauses = [];
    const attempts = platform.replaceFileSync("a", "b", {
      platform: "win32", sleep: (ms) => pauses.push(ms),
      rename: () => { calls += 1; if (calls < 4) throw errno(code); },
    });
    assert.equal(attempts, 4);
    assert.deepEqual(pauses, [5, 10, 20]);
  }
});

test("replaceFileSync on win32: the retries stop at the time budget and the last error is thrown", () => {
  const pauses = [];
  assert.throws(() => platform.replaceFileSync("a", "b", {
    platform: "win32", budgetMs: 100, sleep: (ms) => pauses.push(ms), rename: () => { throw errno("EBUSY"); },
  }), (e) => e.code === "EBUSY");
  assert.equal(pauses.reduce((a, b) => a + b, 0), 100, `paused ${pauses.join("+")}`);
  assert.deepEqual(pauses, [5, 10, 20, 40, 25]);
  // The default budget is bounded (seconds, not graceful-fs's minute).
  assert.equal(platform.REPLACE_RETRY_BUDGET_MS, 3000);
});

test("replaceFileSync: a non-transient error on win32, and every error elsewhere, is thrown at once", () => {
  for (const [os, code] of [["win32", "ENOENT"], ["win32", "EXDEV"], ["linux", "EPERM"], ["linux", "EACCES"], ["darwin", "EBUSY"]]) {
    let calls = 0;
    assert.throws(() => platform.replaceFileSync("a", "b", {
      platform: os, sleep: () => assert.fail("no pause"), rename: () => { calls += 1; throw errno(code); },
    }), (e) => e.code === code);
    assert.equal(calls, 1, `${os} ${code}`);
  }
});

test("replaceFileSync replaces an existing file (a real rename)", (t) => {
  const dir = workspace(t);
  writeFileSync(join(dir, "target"), "old");
  writeFileSync(join(dir, "temp"), "new");
  assert.equal(platform.replaceFileSync(join(dir, "temp"), join(dir, "target")), 1);
  assert.equal(readFileSync(join(dir, "target"), "utf8"), "new");
  assert.equal(existsSync(join(dir, "temp")), false);
});

test("isWindowsTransientError: only EPERM, EACCES and EBUSY, and only on win32", () => {
  for (const code of platform.WINDOWS_TRANSIENT_ERROR_CODES) {
    assert.equal(platform.isWindowsTransientError(errno(code), { platform: "win32" }), true);
    assert.equal(platform.isWindowsTransientError(errno(code), { platform: "linux" }), false);
  }
  assert.equal(platform.isWindowsTransientError(errno("EEXIST"), { platform: "win32" }), false);
  assert.equal(platform.isWindowsTransientError(new Error("no code"), { platform: "win32" }), false);
  assert.equal(platform.isWindowsTransientError(null, { platform: "win32" }), false);
});

// ---------------------------------------------------------------- syncDirectorySync

test("syncDirectorySync: skipped on win32 (never opens the directory); strict elsewhere unless best effort", (t) => {
  const dir = workspace(t);
  const missing = join(dir, "absent");
  assert.equal(platform.syncDirectorySync(missing, { platform: "win32" }), false, "win32 does not even look");
  assert.throws(() => platform.syncDirectorySync(missing, { platform: "linux" }), (e) => e.code === "ENOENT");
  assert.equal(platform.syncDirectorySync(missing, { platform: "linux", bestEffort: true }), false);
  // f21 (MR-191 item 4b): driven as "linux" on a Windows host, the POSIX branch really flushes a folder, which Windows refuses
  // with EPERM (probe P5); the product skips that call on win32, which the first assertion checks.
  if (process.platform === "win32") assert.throws(() => platform.syncDirectorySync(dir, { platform: "linux" }), (e) => e.code === "EPERM");
  else assert.equal(platform.syncDirectorySync(dir, { platform: "linux" }), true);
});

// ---------------------------------------------------------------- modes and paths

test("ownerOnlyModeEnforced: false on win32 only", () => {
  assert.equal(platform.ownerOnlyModeEnforced({ platform: "win32" }), false);
  for (const os of ["linux", "darwin", "freebsd"]) assert.equal(platform.ownerOnlyModeEnforced({ platform: os }), true);
});

test("isFullyQualifiedPath: a drive letter or UNC prefix on win32; path.posix.isAbsolute elsewhere", () => {
  const win = (p) => platform.isFullyQualifiedPath(p, { platform: "win32" });
  for (const p of ["C:\\policy.json", "c:/policy.json", "D:\\a\\b", "\\\\server\\share\\p.json", "//server/share/p.json", "\\\\?\\C:\\p.json"]) assert.equal(win(p), true, p);
  for (const p of ["\\policy.json", "/policy.json", "C:policy.json", "policy.json", ".\\p.json", "..\\p.json", "", "\\\\"]) assert.equal(win(p), false, p);
  const posix = (p) => platform.isFullyQualifiedPath(p, { platform: "linux" });
  for (const p of ["/etc/irontrellis-witness-policy.json", "/"]) assert.equal(posix(p), true, p);
  for (const p of ["relative/p.json", "C:\\p.json", ""]) assert.equal(posix(p), false, p);
});

// rc3-full-01 (Coordinator 20261127T063014Z): Ubuntu's default user umask (002) makes a new policy file 0664, which the
// engine refuses; the refusal names the file, its mode and the chmod that fixes it, on the store route and the inspect route.
test("a group- or other-writable minimum witness policy file is refused with its path, its mode and the chmod that fixes it", { skip: !POSIX }, (t) => {
  // MR-469 (an expectation change): the reader is the agent (undeclared), so the file must be owned by another account, as in a
  // real install (root or the operator): the reader's uid seam stands in for that. Before: the reader owned it and the
  // owner-only read passed; now that read would be READER_OWNED.
  const setReaderUid = testHook("setWitnessPolicyReaderUidForTests");
  setReaderUid(process.getuid() + 1);
  t.after(() => setReaderUid(undefined));
  const dir = workspace(t);
  const file = join(dir, "irontrellis-witness-policy.json");
  writeFileSync(file, JSON.stringify({ witnesses: [], quorum: 0 }), { mode: 0o600 });
  for (const mode of [0o664, 0o646, 0o666]) {
    chmodSync(file, mode);
    const want = `the witness policy file named by ${WITNESS_POLICY_ENV} (${file}) is writable by group or others (mode 0${mode.toString(8)}); it must be writable by its owner only: chmod 644 "${file}" (or tighter, such as 600)`;
    assert.throws(() => minimumWitnessPolicy({ [WITNESS_POLICY_ENV]: file }), (e) => e.code === "WITNESS_UNREADABLE" && e.message.startsWith(want), `store route, mode 0${mode.toString(8)}`);
    assert.throws(() => inspectMinimumPolicyMetadata(file, statSync(file)), (e) => e.code === "WITNESS_UNREADABLE" && e.message.startsWith(want), `inspect route, mode 0${mode.toString(8)}`);
  }
  // The fix the message names clears this refusal.
  chmodSync(file, 0o644);
  assert.doesNotThrow(() => inspectMinimumPolicyMetadata(file, statSync(file)));
  try { minimumWitnessPolicy({ [WITNESS_POLICY_ENV]: file }); } catch (e) { assert.doesNotMatch(String(e.message), /writable by group or others/); }
});

// ---------------------------------------------------------------- the engine under win32

test("win32: the minimum witness policy file needs a drive-letter or UNC path (a rooted \\x depends on the current drive)", async (t) => {
  const dir = workspace(t);
  const file = join(dir, "irontrellis-witness-policy.json");
  writeFileSync(file, JSON.stringify({ witnesses: [], quorum: 0 }), { mode: 0o666 });
  chmodSync(file, 0o666);
  if (POSIX) assert.throws(() => minimumWitnessPolicy({ [WITNESS_POLICY_ENV]: file }), (e) => e.code === "WITNESS_UNREADABLE" && /writable by group or others/.test(e.message));
  // (The mode check itself is `ownerOnlyModeEnforced()`, false on win32 above; a POSIX temporary path cannot pass the
  // win32 path check, so the two are not combined here.)
  await asPlatform("win32", () => {
    for (const path of ["\\irontrellis-witness-policy.json", "/etc/irontrellis-witness-policy.json", "C:irontrellis-witness-policy.json", "policy.json"]) {
      assert.throws(() => minimumWitnessPolicy({ [WITNESS_POLICY_ENV]: path }),
        (e) => e.code === "WITNESS_UNREADABLE" && /drive letter or a UNC prefix/.test(e.message), path);
    }
    // A fully qualified path passes the path check (and then fails to be read here, on a POSIX host).
    assert.throws(() => minimumWitnessPolicy({ [WITNESS_POLICY_ENV]: "C:\\ProgramData\\IronTrellis\\irontrellis-witness-policy.json" }),
      (e) => e.code === "WITNESS_UNREADABLE" && /cannot be read/.test(e.message));
  });
});

test("win32: an owner key file is not refused for its (synthetic) mode", async (t) => {
  const dir = workspace(t);
  const path = join(dir, "h.jsonl.owner-key.json");
  createOwnerKeyFile(path);
  chmodSync(path, 0o666);
  if (POSIX) assert.throws(() => loadOwnerKeyFile(path), (e) => e.code === "KEY_UNAVAILABLE");
  await asPlatform("win32", () => assert.equal(loadOwnerKeyFile(path).keyId, "owner:1"));
});

test("win32: a history is created, written, pinned and reopened without a directory fsync (the pin by replaceFileSync)", async (t) => {
  const dir = workspace(t);
  const historyFile = join(dir, "history.jsonl");
  await asPlatform("win32", async () => {
    const domain = createLocalDomain();
    const owner = await createLocalOwner({ historyFile, domain, owner: "operations", controller: "operator", now: () => 1_000 });
    await owner.createAgent({ id: "agent:win" });
    const head = owner.handover("agent:win").head;
    owner.close?.();
    const again = openLocalOwner({ historyFile, domain, owner: "operations", controller: "operator", now: () => 2_000 });
    await again.createAgent({ id: "agent:win2" });
    assert.equal(again.handover("agent:win2").head.position, head.position + 1);
    again.close?.();
  });
  const store = openHistoryStore(historyFile);
  assert.equal(store.verify().chain, "OK");
  assert.equal(store.verify().pinnedHeadStatus, "MATCHES");
});

// ---------------------------------------------------------------- line endings

test("a history converted to CRLF line endings replays to the same state; a byte order mark is refused and named", async (t) => {
  const dir = workspace(t);
  const historyFile = join(dir, "history.jsonl");
  const domain = createLocalDomain();
  const owner = await createLocalOwner({ historyFile, domain, owner: "operations", controller: "operator", now: () => 1_000 });
  await owner.createAgent({ id: "agent:é" });
  owner.close?.();
  const lf = readFileSync(historyFile);
  const expected = openHistoryStore(historyFile).state();

  // What an editor or git's autocrlf does: a CR before every LF. JSON whitespace outside the record, which the record
  // hash (over the canonical encoding) does not cover: the same events, the same heads, the same pin.
  const crlf = Buffer.from(lf.toString("utf8").replace(/\n/g, "\r\n"));
  writeFileSync(historyFile, crlf);
  const store = openHistoryStore(historyFile);
  assert.equal(store.state().head.hash, expected.head.hash);
  assert.deepEqual(store.state().eventHistoryHashes, expected.eventHistoryHashes);
  assert.equal(store.verify().chain, "OK");
  assert.equal(store.verify().pinnedHeadStatus, "MATCHES");

  // Anything that changes a value is still caught: a CR inside a string is a different event.
  writeFileSync(historyFile, Buffer.from(lf.toString("utf8").replace('"agent:é"', '"agent:é\\r"')));
  assert.throws(() => openHistoryStore(historyFile).state(), (e) => e.code === "INVALID_HISTORY" || /integrity/.test(e.message));

  // A UTF-8 byte order mark (Notepad before Windows 10 1903 added one) is refused, with a message that says so.
  writeFileSync(historyFile, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), lf]));
  assert.throws(() => openHistoryStore(historyFile).state(), (e) => /byte order mark/.test(e.message));
});

// ---------------------------------------------------------------- f21 (SPEC-F21-02 section 1, R15): the Windows work-file helpers
test("f21 P: retryTransientSync retries EPERM/EACCES/EBUSY on win32 only, on replaceFileSync's schedule", () => {
  const busy = () => Object.assign(new Error("busy"), { code: "EBUSY" });
  let calls = 0; const waits = [];
  const r = platform.retryTransientSync(() => { if (++calls < 4) throw busy(); return "done"; }, { platform: "win32", sleep: (ms) => waits.push(ms) });
  assert.deepEqual([r.value, r.attempts, waits], ["done", 4, [5, 10, 20]]);
  calls = 0;
  assert.throws(() => platform.retryTransientSync(() => { calls++; throw busy(); }, { platform: "linux", sleep: () => assert.fail("no wait off Windows") }), { code: "EBUSY" });
  assert.equal(calls, 1, "one attempt elsewhere");
  const spent = [];
  assert.throws(() => platform.retryTransientSync(() => { throw busy(); }, { platform: "win32", sleep: (ms) => spent.push(ms) }), { code: "EBUSY" });
  assert.equal(spent.reduce((a, b) => a + b, 0), platform.REPLACE_RETRY_BUDGET_MS, "3,000 ms in all");
  assert.throws(() => platform.retryTransientSync(() => { throw Object.assign(new Error("x"), { code: "ENOENT" }); }, { platform: "win32", sleep: () => assert.fail("ENOENT is not retried") }), { code: "ENOENT" });
});
test("f21 P: removeWithRetrySync turns an outlasting Windows hold into the EBUSY refusal; elsewhere the error is unchanged", () => {
  // MR-212 L4: the hold is a sharing violation (EBUSY); a lasting denial (EPERM) is the next test.
  const busy = () => { throw Object.assign(new Error("held"), { code: "EBUSY" }); };
  const e = (() => { try { platform.removeWithRetrySync(busy, { platform: "win32", sleep: () => {} }); } catch (error) { return error; } })();
  assert.ok(e instanceof platform.WindowsWorkRefusal);
  assert.deepEqual([e.code, { ...e.detail }, e.cause?.code], ["READ_UNAVAILABLE", { reason: "WORK_SPACE_UNAVAILABLE", token: "EBUSY" }, "EBUSY"]);
  assert.equal(platform.windowsWorkToken(e), "EBUSY");
  assert.throws(() => platform.removeWithRetrySync(busy, { platform: "linux" }), { code: "EBUSY" });
  assert.equal(platform.windowsWorkToken(new Error("x")), undefined);
});
test("f21 L4 (MR-212): a removal denied for the whole retry keeps its kind (EPERM), not \"busy\"", () => {
  const thrower = (codes) => { let i = 0; return () => { throw Object.assign(new Error("x"), { code: codes[Math.min(i++, codes.length - 1)] }); }; };
  const refusal = (codes) => { try { platform.removeWithRetrySync(thrower(codes), { platform: "win32", sleep: () => {} }); } catch (error) { return error; } return undefined; };
  for (const codes of [["EPERM"], ["EACCES"], ["EPERM", "EACCES"]]) {
    const e = refusal(codes);
    assert.ok(e instanceof platform.WindowsWorkRefusal, codes.join(","));
    assert.equal(platform.windowsWorkToken(e), "EPERM", codes.join(",") + ": a lasting denial is the EPERM refusal, not EBUSY's antivirus step");
    assert.equal(e.cause?.code, codes.at(-1));
  }
  // A sharing violation at the first attempt or the last stays "busy".
  for (const codes of [["EBUSY", "EPERM"], ["EPERM", "EBUSY"]]) assert.equal(platform.windowsWorkToken(refusal(codes)), "EBUSY", codes.join(","));
  // A denial that clears within the budget (a delete pending for a moment) is not an error at all.
  let n = 0;
  assert.equal(platform.removeWithRetrySync(() => { if (++n < 3) throw Object.assign(new Error("x"), { code: "EPERM" }); }, { platform: "win32", sleep: () => {} }), 3);
});
test("f21 L2 (MR-212): a UNC or device path never passes the Windows final-path check, even reported unchanged", () => {
  const native = realpathSync.native;
  realpathSync.native = (p) => String(p);
  try {
    assert.equal(platform.windowsFinalPathIs("C:\\Users\\me\\case"), true, "guard: a drive-letter path reported unchanged passes");
    for (const p of ["\\\\server\\share\\case", "\\\\?\\C:\\Users\\me\\case", "\\\\?\\UNC\\server\\share\\case", "\\\\.\\C:\\case"]) {
      assert.equal(platform.windowsFinalPathIs(p), false, p + " is refused");
    }
    assert.equal(platform.windowsFinalPathIs("C:\\case", "\\\\server\\share\\case"), false, "an expected UNC path is refused too");
  } finally { realpathSync.native = native; }
});
test("f21 P: the raw flags, the build test and the one switch", () => {
  assert.equal(platform.WINDOWS_O_TEMPORARY, 0x40);
  assert.equal(platform.WINDOWS_O_EXLOCK, 0x10000000);
  assert.equal(platform.windowsBuildTooOld("10.0.14393"), true);
  assert.equal(platform.windowsBuildTooOld("10.0.16299"), false);
  assert.equal(platform.windowsBuildTooOld("10.0.26200"), false);
  assert.equal(platform.windowsBuildTooOld("6.1.7601"), true);
  assert.equal(platform.windowsFileRules({ platform: "win32" }), true);
  for (const p of ["linux", "darwin", "freebsd"]) assert.equal(platform.windowsFileRules({ platform: p }), false);
  assert.equal(platform.windowsFileRules({ platform: "win32" }), !platform.ownerOnlyModeEnforced({ platform: "win32" }));
});

// ---------------------------------------------------------------- MR-351: Windows-only paths (rows 34, 36, 91)
// Each case drives the win32 branch with `process.platform` reporting "win32" and contrasts it with the POSIX branch on the
// same files; on a Windows host the win32 arm runs natively. A Windows failure (a sharing violation) is injected by
// replacing one node:fs function for the duration of the call (ESM named imports follow: syncBuiltinESMExports).
const fsMutable = createRequire(import.meta.url)("node:fs");
/** Runs `fn` with each named node:fs function replaced by `make(original)`; restored afterwards, also when `fn` throws. */
async function withFs(replacements, fn) {
  const saved = Object.fromEntries(Object.keys(replacements).map((name) => [name, fsMutable[name]]));
  for (const [name, make] of Object.entries(replacements)) fsMutable[name] = make(saved[name]);
  syncBuiltinESMExports();
  try { return await fn(); } finally { Object.assign(fsMutable, saved); syncBuiltinESMExports(); }
}
/** An openSync that fails the exclusive create of `path` with EPERM `times` times (a just-released lock still delete-pending). */
const failingCreate = (path, times, seen) => (real) => function (p, flags, ...rest) {
  if (p === path && flags === "wx" && seen.refused < times) { seen.refused += 1; throw errno("EPERM"); }
  return real.call(this, p, flags, ...rest);
};
const attempt = (fn) => { try { return { value: fn() }; } catch (error) { return { error }; } };

test("win32 (MR-351 row 34): the inspect route's witness policy path needs a drive letter or UNC prefix, its synthetic mode is not held against it, and the witness state lock waits through a transient EPERM", async (t) => {
  // (a) inspectMinimumPolicyPath (the inspect route; the store route is the test above): a rooted \x, a drive-relative C:x
  // and a POSIX path depend on the current drive or are not Windows paths at all, so they are refused, naming the path.
  await asPlatform("win32", () => {
    for (const path of ["\\irontrellis-witness-policy.json", "C:irontrellis-witness-policy.json", "/etc/irontrellis-witness-policy.json", "policy.json"]) {
      const r = attempt(() => inspectMinimumPolicyPath({ [WITNESS_POLICY_ENV]: path }));
      assert.equal(r.value, undefined, `${path}: no path is returned`);
      assert.equal(r.error?.code, "WITNESS_UNREADABLE", path);
      assert.deepEqual([r.error.detail.reason, r.error.detail.policyPath], ["WITNESS_POLICY_UNREADABLE", path], path);
    }
    for (const path of ["C:\\ProgramData\\IronTrellis\\irontrellis-witness-policy.json", "\\\\server\\share\\irontrellis-witness-policy.json"]) {
      assert.equal(inspectMinimumPolicyPath({ [WITNESS_POLICY_ENV]: path }), path, path);
    }
  });
  // Contrast: elsewhere a POSIX absolute path is the one accepted form.
  await asPlatform("linux", () => assert.equal(inspectMinimumPolicyPath({ [WITNESS_POLICY_ENV]: "/etc/irontrellis-witness-policy.json" }), "/etc/irontrellis-witness-policy.json"));
  // (b) inspectMinimumPolicyMetadata: Windows reports a synthetic mode (0666 for any writable file), which says nothing about
  // who may write it (the ACL does): not refused there; the same metadata is refused elsewhere.
  const info = { isFile: () => true, mode: 0o100666, size: 64 };
  // MR-467/MR-469 (an expectation change): the policy rule now walks the path on disk, so the win32 arm names a real file with no
  // link on its path (the workspace's real path; on macOS /var is a link). Before: the synthetic "C:\\p.json", which exists nowhere.
  const real = join(realpathSync(workspace(t)), "irontrellis-witness-policy.json");
  writeFileSync(real, JSON.stringify({ witnesses: [], quorum: 0 }));
  await asPlatform("win32", () => assert.equal(attempt(() => inspectMinimumPolicyMetadata(real, info)).error, undefined));
  await asPlatform("linux", () => assert.equal(attempt(() => inspectMinimumPolicyMetadata("/p.json", info)).error?.code, "WITNESS_UNREADABLE"));
  if (!POSIX) {
    // Native: a real file's own stat on this host is accepted, and it does carry the group/other write bits.
    const file = join(workspace(t), "irontrellis-witness-policy.json");
    writeFileSync(file, JSON.stringify({ witnesses: [], quorum: 0 }));
    const s = statSync(file);
    assert.notEqual(s.mode & 0o022, 0, "guard: this host reports a group/other-writable mode");
    assert.equal(attempt(() => inspectMinimumPolicyMetadata(file, s)).error, undefined);
  }
  // (c) The witness state's lock (witness-state-lock.ts; the W1 witness-state fix, WITNESS-STATE-FIX-DESIGN-02). Native only: the
  // Windows lock is created with no sharing and delete on close, which a forced platform on another host cannot reproduce (Astra:
  // forced win32 is not Windows evidence). Before the fix this part forced win32 on any host and failed only a "wx" create.
  const dir = workspace(t), path = join(dir, "history.jsonl.witness.json"), lock = `${path}.lock`;
  if (!POSIX) {
    // Windows: a just-released lock can still be delete-pending, so its exclusive create fails EPERM; that is waited for like a
    // held lock, and the update lands.
    const seen = { refused: 0 };
    const exclusive = (flags) => flags === "wx" || (typeof flags === "number" && (flags & fsConstants.O_EXCL) !== 0);
    const win = await withFs({ openSync: (real) => function (p, flags, ...rest) { if (p === lock && exclusive(flags) && seen.refused < 3) { seen.refused += 1; throw errno("EPERM"); } return real.call(this, p, flags, ...rest); } },
      () => attempt(() => updateWitnessState(path, undefined, (doc) => ({ ...doc }))));
    assert.equal(win.error, undefined, String(win.error?.message));
    assert.equal(seen.refused, 3, "guard: three creates of the lock failed EPERM");
    assert.equal(existsSync(path), true, "the update was written");
    assert.equal(readWitnessState(path).version, win.value.version);
    assert.equal(existsSync(lock), false, "the lock was released");
  } else {
    // Contrast, POSIX: the lock is linked into place from a temporary file, and EPERM there is a real failure: refused at once,
    // nothing written, and this process's own temporary file removed.
    const seen = { refused: 0 };
    const posix = await withFs({ linkSync: (real) => function (from, to) { if (to === lock) { seen.refused += 1; throw errno("EPERM"); } return real.call(this, from, to); } },
      () => attempt(() => updateWitnessState(path, undefined, (doc) => ({ ...doc }))));
    assert.equal(seen.refused, 1);
    assert.equal(posix.error?.code, "WITNESS_UNREADABLE");
    assert.equal(posix.error.detail.reason, "WITNESS_STATE_UNREADABLE");
    assert.equal(existsSync(path), false, "nothing written");
    assert.deepEqual(readdirSync(dir).filter((name) => name.startsWith("history.jsonl.witness.json")), [], "no lock and no temporary file left");
  }
});

test("win32 (MR-351 row 36): the writer lock waits through a transient EPERM at its create, and a reclaim whose renamed lock another process moved on competes for the lock again", async (t) => {
  // The store names its lock by the history's real path (macOS: /var is /private/var).
  const dir = realpathSync(workspace(t)), historyFile = join(dir, "history.jsonl"), lock = `${historyFile}.writer-lock`;
  const owner = await createLocalOwner({ historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: () => 1_000 });
  owner.close?.();
  const { LOCK_PID_NAMESPACE } = await import("../src/store.ts");
  const store = openHistoryStore(historyFile);
  t.after(() => store.close?.());
  const write = () => attempt(() => store.withExclusiveWriter(() => existsSync(lock)));
  // (a) store.ts #acquireLock: the create fails EPERM three times (a lock another process just released, still
  // delete-pending, or a scanner holding it): on Windows retried, and the writer runs holding the lock.
  const transient = (platformName) => { const seen = { refused: 0 }; return withFs({ openSync: failingCreate(lock, 3, seen) }, () => asPlatform(platformName, () => ({ ...write(), seen }))); };
  const win = await transient("win32");
  assert.equal(win.error, undefined, String(win.error?.message));
  assert.deepEqual([win.value, win.seen.refused], [true, 3], "the writer ran holding the lock, after three refused creates");
  assert.equal(existsSync(lock), false, "released");
  const posix = await transient("linux");
  assert.equal(posix.seen.refused, 1);
  assert.equal(posix.value, undefined, "elsewhere the writer never runs");
  assert.deepEqual([posix.error?.code, posix.error?.detail?.cause], ["READ_UNAVAILABLE", "EPERM"]);
  // (b) store.ts #reclaimLock (f21 round 4, U1): a stale lock (its writer is gone) is renamed aside to be judged; Windows
  // renames by handle, so a second reclaimer can move it on from that name before it is read. This process then holds
  // nothing: on Windows it competes for the fresh lock at once (and gets it); elsewhere that cannot happen, and the vanished
  // aside counts as a lock it could not judge (busy).
  const dead = Number(spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" }).stdout);
  const reclaim = async (platformName) => {
    writeFileSync(lock, JSON.stringify({ pid: dead, hostname: hostname(), createdAt: 1_000, pidNamespace: LOCK_PID_NAMESPACE }));
    let movedOn;
    const result = await withFs({ renameSync: (real) => function (from, to) {
      real.call(this, from, to);
      if (from === lock && movedOn === undefined) { movedOn = `${to}.moved-on`; real.call(this, to, movedOn); }
    } }, () => asPlatform(platformName, write));
    return { ...result, movedOn };
  };
  const w = await reclaim("win32");
  assert.ok(w.movedOn !== undefined && existsSync(w.movedOn), "guard: the stale lock was renamed aside, then moved on by the other reclaimer");
  assert.equal(w.error, undefined, String(w.error?.message));
  assert.equal(w.value, true, "the writer ran holding a fresh lock");
  assert.equal(existsSync(lock), false, "released");
  rmSync(w.movedOn);
  const p = await reclaim("linux");
  assert.ok(p.movedOn !== undefined, "guard: the same race elsewhere");
  assert.equal(p.value, undefined, "elsewhere the writer does not run");
  assert.equal(p.error?.code, "STORE_BUSY");
  rmSync(p.movedOn, { force: true });
});

test("win32 (MR-351 row 91): a side log's synthetic mode is not held against it there; a second hard link still refuses it, and nothing is written", async (t) => {
  const dir = workspace(t), log = join(dir, "history.jsonl.refusals.rendered.log");
  writeFileSync(log, "", { mode: 0o644 });
  chmodSync(log, 0o644);
  const refusedFor = (pattern) => (e) => e.code === platform.SIDE_LOG_NOT_PRIVATE && pattern.test(e.detail);
  // Contrast: the POSIX rule refuses a group/other-readable side log (on a Windows host: the mode Windows reports, 0666).
  await asPlatform("linux", () => assert.rejects(platform.appendSideLogLine(log, { n: 0 }), refusedFor(/has mode 06/)));
  assert.equal(readFileSync(log, "utf8"), "", "refused: nothing written");
  // win32: the directory's ACL is the side log's privacy (docs/PLATFORMS.md section 3); the mode is not checked.
  const outcome = await asPlatform("win32", () => platform.appendSideLogLine(log, { n: 1 }).then(() => "appended", (e) => `refused: ${e.detail ?? e.message}`));
  assert.equal(readFileSync(log, "utf8"), '{"n":1}\n', `win32: the line is appended (${outcome})`);
  assert.equal(outcome, "appended");
  // The single-link rule holds on Windows too: a second name for the file (a hard link) refuses it, nothing written.
  linkSync(log, join(dir, "second-name.log"));
  await asPlatform("win32", () => assert.rejects(platform.appendSideLogLine(log, { n: 2 }), refusedFor(/has 2 links/)));
  assert.equal(readFileSync(log, "utf8"), '{"n":1}\n', "a second link: nothing written");
});
