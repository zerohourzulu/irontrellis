/**
 * MR-560 (a): the rule and the file work of support/step1-real-install.mjs, with made-up accounts and folders of the test's own.
 * This test never starts the real-install mode: no install, no terminal, nothing read or written in any account's home.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HOST_SESSION_MARKERS, realInstall, realInstallRefusals, restoreTree, slotName, snapshotTree } from "./support/step1-real-install.mjs";
import { tracked } from "./support/tmp.mjs";

const POSIX = { skip: process.platform === "win32" ? "POSIX modes and inodes" : false };
const account = { homedir: "/home/itdisp", uid: 1001, realUid: 1001, effectiveUid: 1001, realHome: "/home/itdisp" };

test("real installs (MR-560 (a)): the rule: only the account's own home, named; never under /Users, never root, never another HOME, never inside a host session", () => {
  assert.deepEqual(realInstallRefusals("/home/itdisp", account, { HOME: "/home/itdisp" }, "linux"), [], "a disposable Linux account that names its own home");
  const refused = (want, acct, env, platform, pattern) => { const why = realInstallRefusals(want, acct, env, platform); assert.ok(why.some((w) => pattern.test(w)), JSON.stringify(why)); };
  refused("/Users/x", { ...account, homedir: "/Users/x", realHome: "/Users/x" }, { HOME: "/Users/x" }, "darwin", /never run in a Mac account/);
  refused("/home/other", account, { HOME: "/home/itdisp" }, "linux", /is not this account's home/);
  refused("/home/itdisp", account, { HOME: "/tmp/h" }, "linux", /HOME \(\/tmp\/h\) is not this account's own home/);
  refused("/root", { homedir: "/root", uid: 0, realUid: 0, effectiveUid: 0, realHome: "/root" }, { HOME: "/root" }, "linux", /root/);
  refused("/home/itdisp", { ...account, effectiveUid: 0 }, { HOME: "/home/itdisp" }, "linux", /real and effective users differ/);
  refused("/home/itdisp", { ...account, realHome: "/data/itdisp" }, { HOME: "/home/itdisp" }, "linux", /reached through a link/);
  refused("/home/itdisp", account, { HOME: "/home/itdisp" }, "win32", /not win32/);
  for (const marker of HOST_SESSION_MARKERS) refused("/home/itdisp", account, { HOME: "/home/itdisp", [marker]: "1" }, "linux", /host session/);
  assert.equal(realInstall({}), undefined, "off when STEP1_REAL_INSTALL_HOME is unset");
  assert.equal(realInstall({ STEP1_REAL_INSTALL_HOME: "" }), undefined, "off when it is empty");
  assert.throws(() => realInstall({ STEP1_REAL_INSTALL_HOME: "/nonexistent/not-this-home", HOME: "/nonexistent/not-this-home" }), /REFUSED; nothing was run or written/, "a home that is not this account's is refused before anything runs");
  assert.equal(slotName("claude-code", "write-file,run-shell"), "claude-code--run-shell+write-file");
});

test("real installs (MR-560 (a)): a slot is put back in place: the folder and the files of the copy keep their inodes, hold the copy's bytes and modes, and everything a case added is gone", POSIX, () => {
  const base = tracked(mkdtempSync(join(tmpdir(), "s1ri-")));
  const live = join(base, "live"), copy = join(base, "pristine");
  mkdirSync(join(live, "d", "e"), { recursive: true, mode: 0o700 });
  writeFileSync(join(live, "a.json"), "A", { mode: 0o600 });
  writeFileSync(join(live, "d", "e", "h.jsonl"), "H1\n", { mode: 0o600 });
  writeFileSync(join(live, "d", "x.sh"), "#!", { mode: 0o700 });
  snapshotTree(live, copy);
  const ino = (p) => statSync(p).ino;
  const before = { root: ino(live), a: ino(join(live, "a.json")), h: ino(join(live, "d", "e", "h.jsonl")) };
  // what a case does: the history grows, files and folders appear, one is removed, modes change
  appendFileSync(join(live, "d", "e", "h.jsonl"), "H2\n");
  writeFileSync(join(live, "new.txt"), "n");
  mkdirSync(join(live, "run", "workers", "r"), { recursive: true });
  writeFileSync(join(live, "run", "workers", "r", "slot-0.json"), "{}");
  chmodSync(join(live, "run", "workers"), 0o500);
  chmodSync(join(live, "a.json"), 0o400);
  rmSync(join(live, "d", "x.sh"));
  symlinkSync("a.json", join(live, "lnk"));
  restoreTree(copy, live);
  assert.deepEqual({ root: ino(live), a: ino(join(live, "a.json")), h: ino(join(live, "d", "e", "h.jsonl")) }, before, "the identities the account record may name are kept");
  assert.equal(readFileSync(join(live, "d", "e", "h.jsonl"), "utf8"), "H1\n", "the copy's bytes");
  assert.deepEqual([existsSync(join(live, "new.txt")), existsSync(join(live, "run")), existsSync(join(live, "lnk"))], [false, false, false], "what the case added is gone");
  assert.equal(statSync(join(live, "a.json")).mode & 0o7777, 0o600);
  assert.equal(statSync(join(live, "d", "x.sh")).mode & 0o7777, 0o700, "a removed file is back, with its mode");
  assert.equal(statSync(join(live, "a.json")).nlink, 1);
  assert.throws(() => restoreTree(copy, join(base, "absent")), /ENOENT/, "a slot that is not there is never made here");
});
