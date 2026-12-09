import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, chownSync, existsSync, lchownSync, mkdirSync, mkdtempSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { createLocalDomain, createLocalOwner, createNextOwnerKeyFile, createOwnerKeyFile } from "@ramex-labs/irontrellis";
import { checkAdoptedKeyParents } from "../../core/dist/signer.js";
import { tracked } from "./support/tmp.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)));
const run = (history) => {
  const result = spawnSyncBounded(process.execPath, [BIN, "--history", history, "init", "--reuse-existing-key", "--reason", "test: adopt the key placed by this test", "--json"], { encoding: "utf8" }, 60_000);
  return { status: result.status, value: JSON.parse(result.stdout) };
};
// MR-358: as root the foreign account defaults to nobody/nogroup (65534); IRONTRELLIS_TEST_FOREIGN_UID/GID may name another.
const asRoot = process.platform !== "win32" && process.getuid?.() === 0;
const foreignUid = Number(process.env.IRONTRELLIS_TEST_FOREIGN_UID ?? (asRoot ? 65534 : NaN));
const foreignGid = Number(process.env.IRONTRELLIS_TEST_FOREIGN_GID ?? (asRoot ? 65534 : NaN));
const rootControl = asRoot && Number.isInteger(foreignUid) && foreignUid > 0 && Number.isInteger(foreignGid);
const rootSkip = rootControl ? false : "needs root to give a file to another account: runs in the root VM job at the final head (skips-01 PLAN.md, run R, receipt root/pkg-cli-owner-reuse-uid.tap)";

for (const kind of ["owner", "next"]) {
  test(`owner init refuses foreign-owned reused ${kind} private key`, { skip: rootSkip }, () => {
    const dir = tracked(mkdtempSync(join(tmpdir(), "it-foreign-key-"))), history = join(dir, "h.jsonl");
    const key = `${history}.${kind === "owner" ? "owner-key" : "owner-next-key"}.json`;
    if (kind === "owner") createOwnerKeyFile(key); else createNextOwnerKeyFile(key);
    chownSync(key, foreignUid, foreignGid);
    const result = run(history);
    assert.equal(result.status, 1);
    assert.equal(result.value.error.code, "KEY_UNAVAILABLE");
    assert.equal(result.value.error.context.reason, "FOREIGN_OWNER");
    assert.equal(existsSync(history), false);
  });
}

test("owner init refuses a reused key under an untrusted-writable parent", { skip: process.platform === "win32" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-writable-key-parent-"))), history = join(dir, "h.jsonl");
  createOwnerKeyFile(`${history}.owner-key.json`);
  chmodSync(dir, 0o777);
  const result = run(history);
  assert.equal(result.status, 1);
  assert.equal(result.value.error.code, "KEY_UNAVAILABLE");
  assert.equal(existsSync(history), false);
});

test("owner init refuses a reused key under an untrusted-writable ancestor", { skip: process.platform === "win32" }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-writable-key-ancestor-"))), child = join(dir, "private"), history = join(child, "h.jsonl");
  mkdirSync(child, { mode: 0o700 }); createOwnerKeyFile(`${history}.owner-key.json`); chmodSync(dir, 0o777);
  const result = run(history);
  assert.equal(result.status, 1); assert.equal(result.value.error.code, "KEY_UNAVAILABLE");
  assert.equal(result.value.error.context.reason, "UNSAFE_PARENT"); assert.equal(existsSync(history), false);
});

test("owner init refuses a foreign-owned parent even if the key belongs to this user", { skip: rootSkip }, () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-foreign-key-parent-"))), history = join(dir, "h.jsonl");
  createOwnerKeyFile(`${history}.owner-key.json`); chownSync(dir, foreignUid, foreignGid);
  const result = run(history);
  assert.equal(result.status, 1); assert.equal(result.value.error.code, "KEY_UNAVAILABLE");
  assert.equal(result.value.error.context.reason, "UNSAFE_PARENT"); assert.equal(existsSync(history), false);
});

test("owner init refuses a trusted key reached through a loose symlink ancestor", { skip: process.platform === "win32" }, () => {
  const loose = tracked(mkdtempSync(join(tmpdir(), "it-loose-link-"))), target = tracked(mkdtempSync(join(tmpdir(), "it-key-target-")));
  const link = join(loose, "linked"), history = join(link, "h.jsonl");
  createOwnerKeyFile(join(target, "h.jsonl.owner-key.json")); symlinkSync(target, link); chmodSync(loose, 0o777);
  const result = run(history);
  assert.equal(result.status, 1); assert.equal(result.value.error.code, "KEY_UNAVAILABLE");
  assert.equal(result.value.error.context.reason, "UNSAFE_PARENT"); assert.equal(existsSync(history), false);
});

test("owner init refuses a symlink target reached through a loose intermediate directory", { skip: process.platform === "win32" }, () => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-indirect-link-")));
  const loose = join(root, "loose"), trusted = join(root, "trusted"), link = join(root, "link");
  mkdirSync(loose); mkdirSync(trusted);
  createOwnerKeyFile(join(trusted, "h.jsonl.owner-key.json"));
  symlinkSync(trusted, join(loose, "target")); symlinkSync(join(loose, "target"), link); chmodSync(loose, 0o777);
  const result = run(join(link, "h.jsonl"));
  assert.equal(result.status, 1); assert.equal(result.value.error.code, "KEY_UNAVAILABLE");
  assert.equal(result.value.error.context.reason, "UNSAFE_PARENT"); assert.equal(existsSync(join(trusted, "h.jsonl")), false);
});

test("owner init accepts a key through a trusted directory symlink", { skip: process.platform === "win32" }, () => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-trusted-link-"))), target = join(root, "target"), link = join(root, "link");
  mkdirSync(target, { mode: 0o700 }); chmodSync(target, 0o700); // owner-only whatever the umask (group-writable is refused as UNSAFE_PARENT)
  createOwnerKeyFile(join(target, "h.jsonl.owner-key.json")); symlinkSync(target, link);
  assert.equal(run(join(link, "h.jsonl")).status, 0);
});

test("parent checker refuses a foreign-owned symlink in a sticky shared directory", { skip: rootSkip }, () => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-shared-link-"))), shared = join(root, "shared"), target = join(root, "target"), link = join(shared, "link");
  mkdirSync(shared); mkdirSync(target); createOwnerKeyFile(join(target, "h.jsonl.owner-key.json"));
  symlinkSync(target, link); lchownSync(link, foreignUid, foreignGid); chmodSync(shared, 0o1777);
  assert.throws(() => checkAdoptedKeyParents(join(link, "h.jsonl.owner-key.json")),
    (error) => error.code === "KEY_UNAVAILABLE" && error.detail?.reason === "UNSAFE_PARENT");
});

test("owner API checks loose prefixes even when symlink and dot-dot remove them from the final path", { skip: process.platform === "win32" }, async () => {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-key-link-dotdot-"))), loose = join(root, "loose"), target = join(root, "target");
  mkdirSync(loose); mkdirSync(target); mkdirSync(join(target, "inner"));
  createOwnerKeyFile(join(target, "h.jsonl.owner-key.json")); symlinkSync(join(target, "inner"), join(loose, "link")); chmodSync(loose, 0o777);
  const history = `${loose}/link/../../target/h.jsonl`;
  await assert.rejects(createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "owner", controller: "owner", now: Date.now, reuseExistingKey: true }),
    (error) => error.code === "KEY_UNAVAILABLE" && error.detail?.reason === "UNSAFE_PARENT");
  assert.equal(existsSync(join(target, "h.jsonl")), false);
});

test("owner init still accepts a same-user key in a private parent", () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-own-key-"))), history = join(dir, "h.jsonl");
  createOwnerKeyFile(`${history}.owner-key.json`);
  assert.equal(run(history).status, 0);
  assert.equal(existsSync(history), true);
});
