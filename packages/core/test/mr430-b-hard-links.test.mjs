// MR-430 group B (Fable review of 1183d385, L-5): the hard-link probe's wording and its leftovers.
//   ENOSYS ("not implemented") is also what a seccomp filter commonly answers for a link(2) it blocks, and no FAT32 or exFAT
//   driver gives it: a confirmed ENOSYS refusal gets the neutral text with its code, never the FAT32/exFAT remedy.
//   A probe scratch file that both removal attempts fail to remove is named in the refusal, not left silently.
// The disk is stood in for by the hard-link test hook (as in hard-links.test.mjs); a failing removal by node:fs's unlinkSync,
// replaced for the probe's own files only and pushed to the ES module bindings with syncBuiltinESMExports.
import test from "node:test";
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";
import { createNextOwnerKeyFile } from "../src/signer.ts";
import { noHardLinksText } from "../src/hard-links.ts";
import { tracked } from "./support/tmp.mjs";

const setHardLinkForTests = testHook("setHardLinkForTests");
const FAT = /FAT32|exFAT/;
const PROBE = ".irontrellis-link-probe-";
const dir = (t) => { const d = tracked(mkdtempSync(join(tmpdir(), "it-mr430b-hl-"))); t.after(() => { setHardLinkForTests(undefined); rmSync(d, { recursive: true, force: true }); }); return d; };
const fault = (code) => Object.assign(new Error(`${code}: stand-in`), { code });
const probeFiles = (d) => readdirSync(d).filter((n) => n.includes(PROBE)).sort();

test("MR-430 L-5: ENOSYS gets the neutral text with its code on every platform, never the FAT32/exFAT remedy (noHardLinksText)", () => {
  for (const [platform, type] of [["linux", undefined], ["linux", 0x4d44], ["linux", 0xef53], ["darwin", undefined], ["win32", undefined]]) {
    const text = noHardLinksText("ENOSYS", platform, type);
    assert.doesNotMatch(text, FAT, `ENOSYS on ${platform} (type ${type}): a seccomp filter answers it too, and no FAT32/exFAT driver gives it, so the disk is not shown to be one without hard links`);
    assert.ok(text.includes("(ENOSYS)"), `the neutral text names the code: ${text}`);
  }
  // Contrast: a "not supported" answer still names the disk, so the change is ENOSYS's alone.
  for (const code of ["ENOTSUP", "EOPNOTSUPP", "EISDIR"]) assert.match(noHardLinksText(code, "linux", undefined), FAT, `${code}: not supported, the disk is named`);
});

test("MR-430 L-5: a confirmed ENOSYS (the link and every probe link) is NO_HARD_LINKS with the neutral text; no probe file is left", (t) => {
  const d = dir(t), path = join(d, "history.jsonl.owner-next-key.json");
  const calls = [];
  setHardLinkForTests((from, to) => { calls.push(to); throw fault("ENOSYS"); });
  assert.throws(() => createNextOwnerKeyFile(path), (e) => {
    assert.equal(e.code, "KEY_UNAVAILABLE");
    assert.equal(e.detail?.reason, "NO_HARD_LINKS", JSON.stringify(e.detail));
    assert.equal(e.detail?.errno, "ENOSYS");
    assert.doesNotMatch(e.message, FAT, "ENOSYS is not shown to be a disk without hard links: no FAT32/exFAT remedy");
    assert.equal(e.message, `cannot create key file ${path}: ${noHardLinksText("ENOSYS", process.platform, undefined)}`);
    return true;
  });
  assert.equal(calls.length, 3, "setup: the site's link and two probe links");
  assert.deepEqual(probeFiles(d), [], "the probe leaves no file");
});

test("MR-430 L-5: a probe scratch file that both removal attempts fail to remove is named in the refusal, not left silently", (t) => {
  const d = dir(t), path = join(d, "k.json");
  setHardLinkForTests(() => { throw fault("ENOTSUP"); });
  const realUnlink = fs.unlinkSync, refused = [];
  // Only the probe's scratch file (not its ".b" link name, which never exists here) fails to be removed, every time.
  fs.unlinkSync = (p, ...rest) => { if (String(p).includes(PROBE) && !String(p).endsWith(".b")) { refused.push(String(p)); throw fault("EBUSY"); } return realUnlink(p, ...rest); };
  syncBuiltinESMExports();
  let error;
  try {
    assert.throws(() => createNextOwnerKeyFile(path), (e) => { error = e; return e.code === "KEY_UNAVAILABLE" && e.detail?.reason === "NO_HARD_LINKS"; });
  } finally { fs.unlinkSync = realUnlink; syncBuiltinESMExports(); }
  const left = probeFiles(d).map((n) => join(d, n));
  // MR-430 L-5 (detail): the refusal's detail names the same files (probeLeft), not only its message.
  assert.deepEqual([...(error.detail?.probeLeft ?? [])].sort(), [...left].sort(), "the refusal detail names every probe file left behind (probeLeft)");
  assert.equal(left.length, 2, `setup: each of the two probe pairs left its scratch file (${JSON.stringify(left)})`);
  assert.equal(refused.length, 4, "setup: two removal attempts per left file");
  for (const file of left) assert.ok(existsSync(file) && error.message.includes(file), `the refusal names the left probe file ${file}: ${error.message}`);
  const prefix = `cannot create key file ${path}: ${noHardLinksText("ENOTSUP", process.platform, undefined)}; the hard-link check could not remove its scratch files `;
  assert.ok(error.message.startsWith(prefix) && error.message.endsWith(": delete them by hand"), `the refusal's text, then the left files: ${error.message}`);
  assert.deepEqual(error.message.slice(prefix.length, -": delete them by hand".length).split(", ").sort(), left, "exactly the files left in the folder are named");
  assert.deepEqual({ ...error.detail, probeLeft: undefined }, { path, reason: "NO_HARD_LINKS", errno: "ENOTSUP", probeLeft: undefined }, "the detail's other fields are unchanged");
});
