// MR-308 (audit M5): an object the helper reported as NOT exactly identified (its 64-bit id is not the packing of its 128-bit
// id) must never compare equal in-process, whatever the volume's form or the id's tag says.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { noteWindowsIdVerdict, sameFileIdentity, windowsIdPackingCheck, windowsIdVerdict, windowsInoExact } from "../src/platform.ts";

test("MR-308 M5: a per-object inexact verdict makes sameFileIdentity refuse", () => {
  assert.equal(windowsIdPackingCheck(17n, 18n, 0n), 3);
  noteWindowsIdVerdict("5", "17", { vol64: "", tagged: false, check: 3 });
  assert.equal(windowsIdVerdict(5n, 17n).check, 3);
  assert.equal(windowsInoExact(5n, 17n, "win32"), false, "the verdict for this object says not exact");
  assert.equal(sameFileIdentity({ dev: 5n, ino: 17n }, { dev: 5n, ino: 17n }, "win32"), false);
  // An exact verdict for another object on the same volume is unaffected, and off Windows nothing changes.
  noteWindowsIdVerdict("5", "18", { vol64: "", tagged: false, check: 0 });
  assert.equal(sameFileIdentity({ dev: 5n, ino: 18n }, { dev: 5n, ino: 18n }, "win32"), true);
  assert.equal(sameFileIdentity({ dev: 5n, ino: 17n }, { dev: 5n, ino: 17n }, "linux"), true);
});
