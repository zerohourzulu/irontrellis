// MR-477 item 4 (named for Astra): the POSIX scope of MR-476 A, stated with a test. Under the POSIX rule a trusted input whose open
// fails with a raw UNKNOWN (an errno libuv could not map) is refused UNKNOWN, never UNREADABLE with the raw errno; a POSIX
// permission error stays UNREADABLE with its errno and is not blamed on a link. The errno is made by a stand-in on node:fs
// (openSync of the one file, synced into the ESM exports); no product seam.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { tracked } from "./support/tmp.mjs";

const trusted = await import("../src/trusted-input.ts");

function openFails(t, target, code) {
  const real = fs.openSync, abs = resolve(target), state = { hits: 0 };
  fs.openSync = function (p, ...rest) { if (typeof p === "string" && resolve(p) === abs) { state.hits += 1; throw Object.assign(new Error(code + ": stand-in, open '" + abs + "'"), { code, errno: code === "UNKNOWN" ? -4094 : -1, syscall: "open", path: abs }); } return real.call(this, p, ...rest); };
  syncBuiltinESMExports();
  const restore = () => { fs.openSync = real; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}

for (const [code, expected] of [["UNKNOWN", { refused: { reason: "UNKNOWN" } }], ["EACCES", { refused: { reason: "UNREADABLE" }, errno: "EACCES" }]]) {
  test(`MR-477 item 4 (POSIX rule): a trusted input whose open fails with a raw ${code} is ${expected.refused.reason}${expected.errno ? " with its errno, not blamed on a link" : ", never UNREADABLE with the raw errno"}`, { skip: process.platform === "win32" ? "the POSIX rule (Windows: the forced arms of mr476-raw-errno)" : false }, (t) => {
    const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-mr477p-"))));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const file = join(root, "trusted.json"); writeFileSync(file, "{}\n", { mode: 0o600 });
    const guard = openFails(t, file, code);
    let r;
    try { r = trusted.readTrustedInputSync(file, 1 << 20); } finally { guard.restore(); }
    assert.ok(guard.hits > 0, "premise: the open met the stand-in");
    assert.deepEqual(r, expected, JSON.stringify(r));
  });
}
