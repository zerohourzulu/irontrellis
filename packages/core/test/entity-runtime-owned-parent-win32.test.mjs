// MR-351 row 56 (entity-runtime.ts releaseOwnedWorkParent): the work parent an entity runtime made for itself is removed at
// close only when the folder at its path is still exactly that folder; on Windows "exactly" includes an exact file id (an
// id the Windows helper reported as not the packing of its 128-bit id never compares equal, MR-308 M5). The real close
// method and the real folder removal run on a runtime whose components are doubles, as in
// entity-runtime-owned-parent-close.test.mjs (that file reads the built dist; this one the source, so it runs from src).
// The win32 arm runs with process.platform reporting "win32" (natively on a Windows host).
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const { EntityRuntime } = await import("../src/entity-runtime.ts");
const { noteWindowsIdVerdict } = await import("../src/platform.ts");

function owner(t) {
  const path = tracked(mkdtempSync(join(tmpdir(), "entity-win32-")));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  const st = lstatSync(path, { bigint: true }), value = Object.create(EntityRuntime.prototype);
  Object.assign(value, { closed: false, ownedWorkParent: { path, dev: st.dev, ino: st.ino }, workParent: path, keepMemoryLedgerOpen: false, clearReadPins() {} });
  for (const key of ["foreignIndex", "store", "anchorList", "packedItemGenerations", "dutySources", "obligationSources", "factFile", "factRows", "index",
    "undoRecords", "rootMemo", "eventPayloads", "projectionHashBacking", "frame", "five", "eventRecords", "selector", "ledger"]) value[key] = { close() {} };
  for (const key of ["dirty", "births", "actors", "pendingFacts"]) value[key] = new Map();
  return { value, path, st };
}
function asWin32(fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
const closing = (value) => { try { value.close(); return undefined; } catch (error) { return error; } };

test("MR-351 row 56: on Windows the runtime's own work parent is removed at close only when its id is exact; one the helper reported as not exact is left, and the close says so", (t) => {
  // Contrast first: an exact id (no verdict for this folder): the close removes the parent.
  const exact = owner(t);
  assert.equal(asWin32(() => closing(exact.value)), undefined);
  assert.equal(existsSync(exact.path), false, "an exact id: the owned parent is removed");
  // The same folder, its id reported as not exact: it cannot be proven to be the folder this runtime made.
  const inexact = owner(t);
  noteWindowsIdVerdict(String(inexact.st.dev), String(inexact.st.ino), { vol64: "", tagged: false, check: 3 });
  const error = asWin32(() => closing(inexact.value));
  assert.equal(existsSync(inexact.path), true, "an id that is not exact: the folder is left in place");
  assert.match(String(error?.message), /ENTITY_WORK_PARENT_CHANGED/, String(error?.stack ?? error));
});
