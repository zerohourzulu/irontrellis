// KNOWN-ISSUES 92: on Windows a directory cannot be opened for fsync. The recovery journal syncs its directories through the
// core's platform helper, which skips that on win32 (as the store, the hooks, the witness log and the gateway do). Simulated
// on POSIX: the process reports win32, and opening a directory throws EISDIR, as Windows refuses it. This checks the branch,
// not NTFS.
import test from "node:test";
import assert from "node:assert/strict";
import fs, { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { tracked } from "./support/tmp.mjs";

test("KI 92: the recovery journal creates its file and retains a source on win32 without opening a directory", async (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-journal-win32-"))));
  const realOpen = fs.openSync, realPlatform = Object.getOwnPropertyDescriptor(process, "platform");
  let directoryOpens = 0;
  fs.openSync = function (path, flags, ...rest) {
    if ((flags === "r" || flags === fs.constants.O_RDONLY) && fs.statSync(path).isDirectory()) {
      directoryOpens += 1;
      throw Object.assign(new Error(`EISDIR: illegal operation on a directory, open '${path}'`), { code: "EISDIR" });
    }
    return realOpen.call(this, path, flags, ...rest);
  };
  Object.defineProperty(process, "platform", { ...realPlatform, value: "win32" });
  syncBuiltinESMExports();
  t.after(() => { fs.openSync = realOpen; Object.defineProperty(process, "platform", realPlatform); syncBuiltinESMExports(); rmSync(dir, { recursive: true, force: true }); });
  const { RecoveryJournal } = await import("../dist/journal.js");
  const journal = new RecoveryJournal(join(dir, "recovery.json"), "binding-1", true);
  const bytes = Buffer.from("source bytes");
  journal.retainSource("0x" + createHash("sha256").update(bytes).digest("hex"), bytes);
  assert.equal(directoryOpens, 0, "no directory was opened for fsync on win32");
});
