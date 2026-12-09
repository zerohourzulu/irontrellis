// MR-477 item 1 (Astra HIGH at fc9d587a, named): writePrivateFile takes ONLY ENOENT from the destination's lstat as "absent". Any
// other lstat failure refuses, named, before the temporary file is created: the destination and the directory's contents are left
// as they were. At fc9d587a an lstat failure that rawErrnoRefusal did not map (POSIX EPERM/EACCES; Windows EPERM/EACCES with no
// link established) was taken as "absent" and the file was written. The failure is made by a metadata-error stand-in on node:fs
// (lstatSync of the destination only, synced into the ESM exports so the product's own import meets it); "forced win32" defines
// process.platform for the call (paths.ts reads it at call time). No product seam.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { writePrivateFile } = await import("../dist/paths.js");

function scratch(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-mr477-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "h.jsonl.handovers"); mkdirSync(dir, { mode: 0o700 });
  return { root, dir };
}
/** Runs `run` with lstatSync of `target` (exactly) throwing `code`, as the system does; on `platform` when given. The thrown error, or undefined. */
function withMetadataError(target, code, platform, run) {
  const real = fs.lstatSync, abs = resolve(target), state = { hits: 0 };
  fs.lstatSync = function (p, ...rest) {
    if (typeof p === "string" && resolve(p) === abs) { state.hits += 1; throw Object.assign(new Error(code + ": stand-in metadata error, lstat '" + abs + "'"), { code, errno: -1, syscall: "lstat", path: abs }); }
    return real.call(this, p, ...rest);
  };
  syncBuiltinESMExports();
  const saved = Object.getOwnPropertyDescriptor(process, "platform");
  if (platform !== undefined) Object.defineProperty(process, "platform", { ...saved, value: platform });
  let thrown;
  try { run(); } catch (error) { thrown = error; } finally {
    if (platform !== undefined) Object.defineProperty(process, "platform", saved);
    fs.lstatSync = real; syncBuiltinESMExports();
  }
  assert.ok(state.hits > 0, "premise: the destination's lstat met the stand-in (" + code + ")");
  return thrown;
}
const listing = (dir) => readdirSync(dir).sort();
const PLATFORMS = [["POSIX (this host)", undefined], ["forced win32", "win32"]];

for (const [label, platform] of PLATFORMS) {
  for (const code of ["EPERM", "EACCES"]) {
    test(`MR-477 ${label}: a private file whose lstat fails with ${code} is refused before anything is written; an existing file is kept`, { skip: process.platform === "win32" && platform === undefined ? "the Windows run covers this as forced win32 is the host" : false }, (t) => {
      const { dir } = scratch(t);
      const file = join(dir, "x.json"); writeFileSync(file, "kept\n", { mode: 0o600 });
      const before = listing(dir);
      const thrown = withMetadataError(file, code, platform, () => writePrivateFile(file, "new\n"));
      assert.equal(thrown?.code, "PRIVATE_FILE_REFUSED", "a named refusal, the file not written: " + (thrown?.code ?? "nothing thrown") + " " + thrown?.message);
      assert.match(thrown.message, /^a private file cannot be examined \(the system would not look at it\); refusing to write it$/);
      assert.equal(readFileSync(file, "utf8"), "kept\n", "the destination is unchanged");
      assert.deepEqual(listing(dir), before, "the directory's contents are unchanged (no temporary file left)");
    });
    test(`MR-477 ${label}: a private file that may not exist, whose lstat fails with ${code}, is refused; nothing is created`, { skip: process.platform === "win32" && platform === undefined ? "the Windows run covers this as forced win32 is the host" : false }, (t) => {
      const { dir } = scratch(t);
      const file = join(dir, "new.json");
      const thrown = withMetadataError(file, code, platform, () => writePrivateFile(file, "new\n"));
      assert.equal(thrown?.code, "PRIVATE_FILE_REFUSED", "a named refusal: " + (thrown?.code ?? "nothing thrown") + " " + thrown?.message);
      assert.match(thrown.message, /cannot be examined/);
      assert.deepEqual(listing(dir), [], "nothing was created in the directory");
    });
  }
}

test("MR-477 forced win32: EPERM on a private file below a link or junction on its path is refused as reached through one; POSIX does not blame the link", (t) => {
  // The link is ABOVE the private directory (a private directory that is itself a link is refused first, on every host).
  const { root, dir } = scratch(t);
  const via = join(root, "via"); symlinkSync(root, via, process.platform === "win32" ? "junction" : "dir");
  const file = join(via, "h.jsonl.handovers", "x.json"); writeFileSync(join(dir, "x.json"), "kept\n", { mode: 0o600 });
  // r11 itrunner at ee58edb3 (named, test-only): a standard Windows user does not follow a junction it made itself (Redirection
  // Guard), so the private DIRECTORY below it is refused first, as reached through a link or junction, before the file's own
  // lstat is reached (nothing is written either way). Premise: whether this account follows its own junction.
  let through = true; try { readdirSync(via); } catch (error) { through = error?.code ?? "error"; }
  if (through !== true) {
    assert.equal(process.platform, "win32", "premise: only Windows refuses to follow this account's own junction (" + through + ")");
    t.diagnostic("MR-477 link arm branch: directory-level (this account cannot follow its own junction: " + through + ")");
    let refused; try { writePrivateFile(file, "new\n"); } catch (error) { refused = error; }
    assert.equal(refused?.code, "PRIVATE_FILE_REFUSED", "refused: " + (refused?.message ?? "nothing thrown"));
    assert.match(refused.message, /^a private (directory|file) is reached through a symbolic link or junction; refusing to write/, refused.message);
    assert.equal(readFileSync(join(dir, "x.json"), "utf8"), "kept\n", "the destination is unchanged");
    assert.deepEqual(listing(dir), ["x.json"], "no temporary file left");
    return;
  }
  t.diagnostic("MR-477 link arm branch: file-level (this account follows its own junction; the destination's lstat fails with EPERM)");
  const win = withMetadataError(file, "EPERM", "win32", () => writePrivateFile(file, "new\n"));
  assert.match(win?.message ?? "", /^a private file is reached through a symbolic link or junction; refusing to write it$/, "forced win32: " + win?.message);
  if (process.platform !== "win32") {
    const posix = withMetadataError(file, "EPERM", undefined, () => writePrivateFile(file, "new\n"));
    assert.match(posix?.message ?? "", /^a private file cannot be examined/, "POSIX: " + posix?.message);
  }
  assert.equal(readFileSync(join(dir, "x.json"), "utf8"), "kept\n", "the destination is unchanged");
  assert.deepEqual(listing(dir), ["x.json"], "no temporary file left");
});

test("MR-477 item 4 (POSIX scope, all hosts): examine-before-mkdir: a regular file where a private directory belongs is refused as not a plain directory; the file is unchanged (before MR-476, mkdir's own EEXIST escaped raw)", (t) => {
  const { root } = scratch(t);
  const where = join(root, "h.jsonl.sessions"); writeFileSync(where, "not a folder\n");
  let thrown; try { writePrivateFile(join(where, "x.json"), "new\n"); } catch (error) { thrown = error; }
  assert.equal(thrown?.code, "PRIVATE_FILE_REFUSED", (thrown?.code ?? "nothing thrown") + " " + thrown?.message);
  assert.match(thrown.message, /^a private directory is not a plain directory \(symlink or file\); refusing to write into it$/);
  assert.equal(readFileSync(where, "utf8"), "not a folder\n");
});

test("MR-477 contrast: an absent private file (ENOENT) is written, as before", (t) => {
  const { dir } = scratch(t);
  const file = join(dir, "fresh.json");
  writePrivateFile(file, "new\n");
  assert.equal(readFileSync(file, "utf8"), "new\n");
});
