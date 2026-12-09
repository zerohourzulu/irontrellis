// MR-426 group B (Fable review of ea859003, L7): a confirmed hard-link refusal names FAT32/exFAT only when the answer shows a file
// system without hard links ("not supported", or Linux EPERM from a vfat/exfat folder by statfs). A POSIX EPERM elsewhere is also
// a security policy that denies link(2), so it gets the neutral text with its code. The probe leaves no file on any path.
// The disk is stood in for by the hard-link test hook, as in hard-links.test.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import { linkSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";
import { createNextOwnerKeyFile } from "../src/signer.ts";
import { confirmedNoHardLinks, noHardLinksText } from "../src/hard-links.ts";
import { tracked } from "./support/tmp.mjs";

const setHardLinkForTests = testHook("setHardLinkForTests");
const WIN = process.platform === "win32";
const FAT = /FAT32|exFAT/;
const dir = (t) => { const d = tracked(mkdtempSync(join(tmpdir(), "it-mr426b-hl-"))); t.after(() => { setHardLinkForTests(undefined); rmSync(d, { recursive: true, force: true }); }); return d; };
const fault = (code) => Object.assign(new Error(`${code}: stand-in`), { code });
const probeFiles = (d) => readdirSync(d).filter((n) => n.includes(".irontrellis-link-probe-"));

test("MR-426 L7: a POSIX EPERM at the link and at every probe link is NO_HARD_LINKS with the neutral text and its code, never the FAT32 wording; no probe file is left",
  { skip: WIN ? "Windows EPERM is never probed (an ACL or a held file): the POSIX arm only" : false }, (t) => {
  const d = dir(t), path = join(d, "history.jsonl.owner-next-key.json");
  const calls = [];
  setHardLinkForTests((from, to) => { calls.push(to); throw fault("EPERM"); });
  assert.throws(() => createNextOwnerKeyFile(path), (e) => {
    assert.equal(e.code, "KEY_UNAVAILABLE");
    assert.equal(e.detail?.reason, "NO_HARD_LINKS", JSON.stringify(e.detail));
    assert.equal(e.detail?.errno, "EPERM");
    assert.doesNotMatch(e.message, FAT, "EPERM here is not shown to be a disk without hard links (a sandbox or LSM policy answers it too): no FAT32/exFAT remedy");
    assert.match(e.message, /this file system refused every hard link tried in this folder \(EPERM\)/, "the neutral text names the code");
    assert.equal(e.message, `cannot create key file ${path}: ${noHardLinksText("EPERM", process.platform, undefined)}`, "the caller's message carries the text for this failure");
    return true;
  });
  assert.equal(calls.length, 3, "setup: the site's link and two probe links");
  assert.deepEqual(probeFiles(d), [], "the probe leaves no file");
});

test("MR-426 L7 (contrast): a 'not supported' answer (ENOTSUP) at the link and every probe link still names a disk without hard links", (t) => {
  const d = dir(t), path = join(d, "k.json");
  setHardLinkForTests(() => { throw fault("ENOTSUP"); });
  assert.throws(() => createNextOwnerKeyFile(path), (e) => e.code === "KEY_UNAVAILABLE" && e.detail?.reason === "NO_HARD_LINKS" && FAT.test(e.message));
  assert.deepEqual(probeFiles(d), [], "the probe leaves no file");
});

test("MR-426 L7: the wording by answer and file system type (noHardLinksText)", async () => {
  const { noHardLinksText } = await import("../src/hard-links.ts");
  assert.equal(typeof noHardLinksText, "function", "noHardLinksText is exported");
  for (const [code, platform, type, named, why] of [
    ["EPERM", "linux", 0x4d44, true, "Linux vfat (MSDOS_SUPER_MAGIC) answers EPERM"],
    ["EPERM", "linux", 0x2011bab0, true, "Linux exfat (EXFAT_SUPER_MAGIC) answers EPERM"],
    ["EPERM", "linux", 0xef53, false, "ext4 has hard links: an EPERM there is a policy"],
    ["EPERM", "linux", undefined, false, "the type is unknown: not shown"],
    ["EPERM", "darwin", undefined, false, "macOS msdos/exfat answer ENOTSUP, so an EPERM is a policy"],
    ["ENOTSUP", "darwin", undefined, true, "not supported: the file system has no hard links"],
    ["EOPNOTSUPP", "linux", 0xef53, true, "not supported"],
    ["ENOSYS", "linux", undefined, false, "MR-430 L-5: not implemented is also what a seccomp filter answers: not shown to be the disk"],
    ["EISDIR", "win32", undefined, true, "Windows ERROR_INVALID_FUNCTION: the file system does not implement the call"],
  ]) {
    const text = noHardLinksText(code, platform, type);
    if (named) assert.match(text, FAT, `${code} on ${platform}: ${why}`);
    else { assert.doesNotMatch(text, FAT, `${code} on ${platform}: ${why}`); assert.ok(text.includes(`(${code})`), "the neutral text names the code"); }
  }
});

test("MR-426 L7: a probe link that leaves its name behind although it reports the failure leaves no probe file", { skip: WIN ? "Windows EPERM is never probed: the POSIX arm only" : false }, (t) => {
  const d = dir(t), target = join(d, "target");
  // Each link makes its name, then reports EPERM (as a file system that answers after the create could).
  setHardLinkForTests((from, to) => { linkSync(from, to); throw fault("EPERM"); });
  assert.equal(confirmedNoHardLinks(fault("EPERM"), target), true, "setup: every probe link answered EPERM");
  assert.deepEqual(probeFiles(d), [], "both probe names (the scratch file and its link) are removed whatever the link answered");
});
