// Item 13 compare, cross-version test helper (support for item13cmp-cross-version.cross.mjs; carried over from option A's): one side of a sealed rotation, run by the
// build in coreDir (its src through type stripping, or its dist). "prepare": a witnessed rotate-key --reset-policy that kills
// this process at rotation-publication-verified (the sealed record and the staged copy are written and verified; nothing is
// published). "resume": an owner open and flush, which publishes the prepared rotation. The seams module is the one the
// build's own "#test-seams" import resolves to (its package's test/support/seams-live.mjs), so the cut hook reaches it.
import { writeSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [coreDir, entry, mode, optionsJson] = process.argv.slice(2);
const options = JSON.parse(optionsJson);
const ownerModule = await import(pathToFileURL(join(coreDir, entry === "dist" ? "dist/owner.js" : "src/owner.ts")).href);
const seams = await import(pathToFileURL(join(coreDir, "test/support/seams-live.mjs")).href);
const disposition = { intentId: "f5".padEnd(32, "0"), path: "owner rotate-key --reset-policy", reason: "item 13 cross-version rotation",
  noticeId: "fixture/1", noticeSha256: "0x" + "a".repeat(64), intentAt: Date.now(), operator: { osUser: "ops", uid: 501, host: "fixture" } };
if (mode === "prepare") {
  seams.setStoreCutHookForTests((name) => {
    if (name === "rotation-publication-verified") { writeSync(1, "CUT " + name + "\n"); process.kill(process.pid, "SIGKILL"); }
  });
  const owner = ownerModule.openLocalOwner({ ...options, now: Date.now });
  try { await owner.flush(); await owner.withDisposition(disposition, () => owner.rotateOwnerKey({ resetPolicy: true })); }
  finally { owner.close(); }
  writeSync(1, "NOT CUT\n");
} else if (mode === "resume") {
  const owner = ownerModule.openLocalOwner({ ...options, now: Date.now });
  try { await owner.flush(); } finally { owner.close(); }
  writeSync(1, "RESUMED\n");
} else throw new Error("mode: prepare or resume");
