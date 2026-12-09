// MR-411 (gate69, f24 test 30): a no-replace hard link that a disk cannot hold (FAT32, exFAT) is refused in plain words, and
// only after a probe beside the target confirms it; any other failure keeps its raw refusal. The disk is stood in for by the
// hard-link test hook (every covered site and the probe call it); f24 test 30 runs the real disks on Windows.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, linkSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { testHook } from "#test-seams";
import { createNextOwnerKeyFile } from "../src/signer.ts";
import { appendIntent, publishAtomic } from "../src/dispositions.ts";
import { confirmedNoHardLinks, noHardLinksText } from "../src/hard-links.ts";
import { tracked } from "./support/tmp.mjs";

/** hard-links.ts registers its setter under this name (TEST_HOOKS); undefined: the real link. */
const setHardLinkForTests = testHook("setHardLinkForTests");
const WIN = process.platform === "win32";
/** What a disk without hard links answers on this platform (Windows FAT32: EISDIR; Linux vfat: EPERM), and a second such code. */
const NO_LINKS = WIN ? "EISDIR" : "EPERM", NO_LINKS_2 = "ENOTSUP";
// The refusal text for NO_LINKS on this host (MR-426 L7: a POSIX EPERM gets the neutral text; the test folders are not vfat/exfat).
const NO_HARD_LINKS_TEXT = noHardLinksText(NO_LINKS, process.platform, undefined);
const dir = (t) => { const d = tracked(mkdtempSync(join(tmpdir(), "it-hl-"))); t.after(() => { setHardLinkForTests(undefined); rmSync(d, { recursive: true, force: true }); }); return d; };
const fail = (code) => (from, to) => { throw Object.assign(new Error(`${code}: stand-in, link '${from}' -> '${to}'`), { code }); };
/** The stand-in disk: answers[i] answers the (i+1)th link call (the last one repeats); calls counted. */
const disk = (...answers) => { const calls = []; setHardLinkForTests((from, to) => { calls.push(to); answers[Math.min(calls.length, answers.length) - 1](from, to); }); return calls; };
const real = (from, to) => linkSync(from, to);
const noProbeLeft = (d) => assert.deepEqual(readdirSync(d).filter((n) => n.includes(".irontrellis-link-probe-")), [], "the probe leaves no file");
const RAW = /EPERM|EISDIR|EACCES|EBUSY|ENOTSUP|stand-in|link '/;
const NOTICE_TEXT = "TEST NOTICE: hard links.";
const intent = { path: "verify --accept-missing-anchor-entries", readOnly: false, noticeId: "verify.accept-missing-anchor-entries/1", noticeText: NOTICE_TEXT,
  noticeSha256: "0x" + createHash("sha256").update(NOTICE_TEXT, "utf8").digest("hex"), reason: "hard-link stand-in test", args: [] };

for (const code of [NO_LINKS, NO_LINKS_2]) {
  test(`MR-411: a key file on a disk without hard links (${code} at the link and at every probe link) is KEY_UNAVAILABLE, NO_HARD_LINKS, in plain words`, (t) => {
    const d = dir(t), path = join(d, "history.jsonl.owner-next-key.json");
    const calls = disk(fail(code));
    assert.throws(() => createNextOwnerKeyFile(path), (e) => {
      assert.equal(e.code, "KEY_UNAVAILABLE");
      assert.equal(e.detail?.reason, "NO_HARD_LINKS", JSON.stringify(e.detail));
      assert.equal(e.detail?.errno, code, "the raw errno is kept in detail");
      assert.equal(e.message, `cannot create key file ${path}: ${noHardLinksText(code, process.platform, undefined)}`);
      // MR-426 L7: the neutral text (a POSIX EPERM not shown to be vfat/exfat) names the code as "(EPERM)"; nothing else raw.
      assert.doesNotMatch(e.message.replace(`(${code})`, ""), RAW, "no raw error text in the message besides the code the neutral text names");
      return true;
    });
    assert.equal(calls.length, 3, "the site's link and two probe links");
    assert.equal(existsSync(path), false); noProbeLeft(d);
  });
}

test("MR-411: a transient link failure (the probe's own links succeed) keeps the raw KEY_UNAVAILABLE, never NO_HARD_LINKS", (t) => {
  const d = dir(t), path = join(d, "k.json");
  const calls = disk(fail(NO_LINKS), real);
  assert.throws(() => createNextOwnerKeyFile(path), (e) => {
    assert.equal(e.code, "KEY_UNAVAILABLE");
    assert.equal(e.detail?.reason, undefined, "transient: never NO_HARD_LINKS");
    assert.match(e.message, new RegExp(NO_LINKS), "transient: the raw refusal");
    return true;
  });
  assert.equal(calls.length, 2, "one probe link, which worked"); noProbeLeft(d);
});

test("MR-411: a probe link that fails differently (EACCES), first or second, is not taken for a disk without hard links", (t) => {
  const d = dir(t), path = join(d, "k.json");
  disk(fail(NO_LINKS), fail("EACCES"));
  assert.throws(() => createNextOwnerKeyFile(path), (e) => { assert.equal(e.detail?.reason, undefined, "a different probe code: not NO_HARD_LINKS"); return e.code === "KEY_UNAVAILABLE"; });
  const calls = disk(fail(NO_LINKS), fail(NO_LINKS), fail("EACCES"));
  assert.throws(() => createNextOwnerKeyFile(path), (e) => { assert.equal(e.detail?.reason, undefined, "the second probe differs: not NO_HARD_LINKS"); return e.code === "KEY_UNAVAILABLE"; });
  assert.equal(calls.length, 3, "both probe pairs ran"); noProbeLeft(d);
});

for (const code of ["EBUSY", "ENOSPC", "ENOENT", "EACCES", "UNKNOWN", WIN ? "EPERM" : "EISDIR"]) {
  test(`MR-411: ${code} at the link is not an answer a disk without hard links gives here: no probe, the raw refusal`, (t) => {
    const d = dir(t), path = join(d, "k.json");
    const calls = disk(fail(code));
    assert.throws(() => createNextOwnerKeyFile(path), (e) => { assert.equal(e.detail?.reason, undefined, code + ": not NO_HARD_LINKS"); return e.code === "KEY_UNAVAILABLE"; });
    assert.equal(calls.length, 1, "no probe link"); noProbeLeft(d);
  });
}

test("MR-411: the codes by platform: Windows EPERM (an ACL or a held file) is never probed; Linux EPERM and Windows EISDIR are", (t) => {
  const d = dir(t), target = join(d, "target"), err = (code) => Object.assign(new Error(code), { code });
  const calls = disk(fail("EPERM"), fail("EISDIR"));
  assert.equal(confirmedNoHardLinks(err("EPERM"), target, "win32"), false); assert.equal(calls.length, 0, "win32 EPERM: no probe");
  assert.equal(confirmedNoHardLinks(err("EISDIR"), target, "linux"), false); assert.equal(calls.length, 0, "linux EISDIR: no probe");
  disk(fail("EPERM")); assert.equal(confirmedNoHardLinks(err("EPERM"), target, "linux"), true);
  disk(fail("EISDIR")); assert.equal(confirmedNoHardLinks(err("EISDIR"), target, "win32"), true);
  disk(fail("UNKNOWN")); assert.equal(confirmedNoHardLinks(err("UNKNOWN"), target, "win32"), false);
  noProbeLeft(d);
});

test("MR-411: a probe whose scratch file cannot be made says nothing (false)", (t) => {
  const d = dir(t), calls = disk(fail(NO_LINKS));
  assert.equal(confirmedNoHardLinks(Object.assign(new Error("x"), { code: NO_LINKS }), join(d, "no-such-folder", "target")), false);
  assert.equal(calls.length, 0, "no probe link without its scratch file");
});

test("MR-411: EEXIST stays KEY_EXISTS, with no probe", (t) => {
  const d = dir(t), path = join(d, "k.json");
  const calls = disk(fail("EEXIST"));
  assert.throws(() => createNextOwnerKeyFile(path), { code: "KEY_EXISTS" });
  assert.equal(calls.length, 1);
});

test("MR-411: the disposition log's lock on a disk without hard links is DISPOSITION_LOG_UNAVAILABLE, NO_HARD_LINKS; a transient one stays raw", (t) => {
  const d = dir(t), log = join(d, "history.jsonl.dispositions.jsonl");
  const calls = disk(fail(NO_LINKS));
  assert.throws(() => appendIntent(log, intent, { keyUnavailable: "test" }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_UNAVAILABLE");
    assert.equal(e.detail?.reason, "NO_HARD_LINKS"); assert.equal(e.detail?.errno, NO_LINKS); assert.equal(e.detail?.lockPath, log + ".lock");
    assert.equal(e.message, `cannot lock disposition log ${log}: ${NO_HARD_LINKS_TEXT}. Nothing was recorded`);
    assert.doesNotMatch(e.message.replace(`(${NO_LINKS})`, ""), RAW, "no raw error text besides the code the neutral text names (MR-426 L7)");
    return true;
  });
  assert.equal(calls.length, 3, "the lock's link and two probe links");
  noProbeLeft(d); assert.equal(existsSync(log), false, "nothing recorded");
  disk(fail(NO_LINKS), real);
  assert.throws(() => appendIntent(log, intent, { keyUnavailable: "test" }), (e) => { assert.equal(e.detail?.reason, undefined, "lock, transient: never NO_HARD_LINKS"); return e.code === "DISPOSITION_LOG_UNAVAILABLE" && new RegExp(NO_LINKS).test(e.message); });
  noProbeLeft(d);
  setHardLinkForTests(undefined);
  appendIntent(log, intent, { keyUnavailable: "test" }); // the success path: unchanged
  assert.equal(existsSync(log), true);
});

test("MR-411: a no-replace disposition file (publishAtomic) on a disk without hard links is DISPOSITION_LOG_UNAVAILABLE, NO_HARD_LINKS", (t) => {
  const d = dir(t), path = join(d, "loss.json");
  disk(fail(NO_LINKS));
  assert.throws(() => publishAtomic(path, Buffer.from("{}\n"), path), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_UNAVAILABLE"); assert.equal(e.detail?.reason, "NO_HARD_LINKS"); assert.equal(e.detail?.errno, NO_LINKS);
    assert.equal(e.message, `could not write ${path}: ${NO_HARD_LINKS_TEXT}; nothing was recorded or changed`);
    return true;
  });
  assert.equal(existsSync(path), false); noProbeLeft(d);
});

test("MR-411: a failure before the link with the very code a disk without hard links gives is not the link's: the raw refusal, no probe", (t) => {
  const d = dir(t), path = join(d, "loss.json");
  const calls = disk(fail(NO_LINKS));
  const writeFails = () => { throw Object.assign(new Error(NO_LINKS + ": stand-in write"), { code: NO_LINKS }); };
  assert.throws(() => publishAtomic(path, Buffer.from("{}\n"), path, { testWrite: writeFails }), (e) => {
    assert.equal(e.code, "DISPOSITION_LOG_UNAVAILABLE");
    assert.equal(e.detail?.reason, undefined, "a write failure is not the link's: not NO_HARD_LINKS");
    return true;
  });
  assert.equal(calls.length, 0, "the link was never reached, so no probe either"); noProbeLeft(d);
});

test("MR-411: confirmedNoHardLinks on a real folder of this machine (hard links work here) is false, and leaves nothing", (t) => {
  const d = dir(t);
  setHardLinkForTests(undefined);
  assert.equal(confirmedNoHardLinks(Object.assign(new Error("x"), { code: NO_LINKS }), join(d, "target")), false);
  assert.equal(confirmedNoHardLinks(new Error("no code"), join(d, "target")), false);
  noProbeLeft(d);
});
