// L3 and L9 (FABLE-REVIEW-01, MR-212), Windows paths seen from any platform.
// L3: verify prints a snapshot finding's own site text only when it names no absolute path: a POSIX path (/x), a Windows
// drive path (C:\\x or C:/x) or a UNC path (\\\\server\\share) is never printed (the second guard; MR-185 moved paths to fields).
// L9: the file role of a raw file error is decided with the path functions, so a Windows path under the record or snapshot
// directory is recognised (fileRole with path.win32), and the POSIX behaviour is unchanged. Build first: pnpm -r build.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { posix, win32 } from "node:path";
import { GatewayError } from "../dist/data.js";
// Namespace imports: at 2c9f14e7 neither ABSOLUTE_PATH nor fileRole is exported, and each test then fails on its own assertion.
import * as snapshotPublic from "../dist/snapshot-public-error.js";
import * as complete from "../dist/refusal-complete.js";
const { publicRefusalDiagnostic } = snapshotPublic;

test("L3: verify never prints a site text that names a Windows drive or UNC path (nor a POSIX one); a relative name still prints", () => {
  const sites = ["C:\\Users\\op\\case\\history.jsonl does not match its manifest", "the file D:/cases/x/history.jsonl does not match",
    "\\\\server\\share\\case\\history.jsonl does not match", "the file (\\\\?\\C:\\case\\x) does not match", "/cases/x/history.jsonl does not match"];
  for (const site of sites) {
    const d = publicRefusalDiagnostic(new GatewayError("SNAPSHOT_INVALID", false, site, "EVIDENCE_INVALID"), "verify");
    assert.equal(d?.reason, "SNAPSHOT_INVALID", site);
    assert.doesNotMatch(d.detail, /[A-Za-z]:[\\/]|\\\\|\/cases\//, "no absolute path printed: " + d.detail);
    assert.match(d.detail, /^The snapshot does not verify \(EVIDENCE_INVALID\)\./, d.detail);
  }
  const named = publicRefusalDiagnostic(new GatewayError("SNAPSHOT_INVALID", false, "records/a.json does not match its manifest line", "EVIDENCE_INVALID"), "verify");
  assert.match(named.detail, /^The snapshot does not verify: records\/a\.json does not match its manifest line\./, named.detail);
});

test("L3: the absolute-path test itself (ABSOLUTE_PATH): drive, UNC and POSIX paths match; relative names and colons do not", () => {
  const { ABSOLUTE_PATH } = snapshotPublic;
  assert.ok(ABSOLUTE_PATH instanceof RegExp, "ABSOLUTE_PATH is exported");
  for (const s of ["C:\\x", "c:/x", "\\\\host\\share", "/x", "at C:\\x"]) assert.equal(ABSOLUTE_PATH.test(s), true, s);
  for (const s of ["records/a.json", "a:b", "ratio 3:4", "x\\y"]) assert.equal(ABSOLUTE_PATH.test(s), false, s);
});

test("L9: fileRole recognises a Windows path under the record, snapshot and history inputs (path.win32), and POSIX is unchanged", () => {
  const { fileRole } = complete;
  assert.equal(typeof fileRole, "function", "fileRole is exported with a path parameter");
  const w = { historyFile: "C:\\cases\\x\\history.jsonl", storage: "C:\\cases\\x\\records", directory: "D:\\snap\\one", config: "C:\\cases\\x\\gateway.json" };
  assert.equal(fileRole("C:\\cases\\x\\records\\attempts\\a.json", w, win32), "A file of the record directory");
  assert.equal(fileRole("c:\\Cases\\X\\Records\\a.json", w, win32), "A file of the record directory", "Windows paths compare without case");
  assert.equal(fileRole("C:\\cases\\x\\records", w, win32), "A file of the record directory");
  assert.equal(fileRole("D:\\snap\\one\\history.jsonl", w, win32), "A file of the snapshot directory");
  assert.equal(fileRole("C:\\cases\\x\\history.jsonl.head", w, win32), "The history's pinned head file");
  assert.equal(fileRole("C:\\cases\\x\\gateway.json", w, win32), "The gateway configuration (gateway.json)");
  assert.equal(fileRole("C:\\cases\\x\\records-old\\a.json", w, win32), "A file this command reads", "a sibling with the same prefix is not under it");
  assert.equal(fileRole("C:\\cases\\x\\other.json", w, win32), "A file this command reads");
  const p = { historyFile: "/cases/x/history.jsonl", storage: "/cases/x/records/", directory: "/snap/one" };
  assert.equal(fileRole("/cases/x/records/a.json", p, posix), "A file of the record directory");
  assert.equal(fileRole("/cases/x/records-old/a.json", p, posix), "A file this command reads");
  assert.equal(fileRole("/snap/one/x", p, posix), "A file of the snapshot directory");
  assert.equal(fileRole("/cases/x/history.jsonl", p), "The history file");
});
