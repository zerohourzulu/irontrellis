// MR-481 item 6 (THE SWEEP, core), reader-pins-cosign.ts bindingOf: the before/after binding of an explicit cosign named
// the snapshot base file by its identity, and a stat of it that failed for any reason read as "absent", both times: the
// check could not see the base replaced between the computation and the signature. Red at 4206473b (the cosign signs);
// green with the strict look (only ENOENT and ENOTDIR are "absent"; anything else refuses, named, before the signer is
// called). Contrast: ENOENT still reads as "absent" and the cosign goes on. Temp folders only (the fixture's).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { resolve } from "node:path";
const { readerPinsPathFor, S, O2, twoReaders } = await import("./helpers/reader-pins-fixture.mjs");
const { cosignReaderPin } = await import("../src/reader-pins-cosign.ts");

/** The fs stand-in (as mr481-sweep-core.test.mjs): the named fs calls fail with \`code\` for the paths \`match\` accepts. */
function standIn(t, { match, code, ops }) {
  const state = { hits: 0 };
  const saved = {};
  const fail = (name, p) => Object.assign(new Error(code + ": stand-in for a name that cannot be examined, " + name + " '" + String(p) + "'"), { code, errno: -1, syscall: name.replace(/Sync$/, ""), path: String(p) });
  for (const name of ops) {
    const real = fs[name];
    saved[name] = real;
    fs[name] = function (p, ...rest) {
      if (typeof p === "string" && match(resolve(p), name)) { state.hits += 1; throw fail(name, p); }
      return real.call(this, p, ...rest);
    };
  }
  syncBuiltinESMExports();
  let restored = false;
  const restore = () => { if (restored) return; restored = true; for (const [name, r] of Object.entries(saved)) fs[name] = r; syncBuiltinESMExports(); };
  t.after(restore);
  return Object.assign(state, { restore });
}
/** S(O2) with a call counter. */
function counted(p) {
  const base = S(p); let calls = 0;
  return { signer: { keyId: base.keyId, scheme: base.scheme, credential: base.credential, signHash: async (hash) => { calls += 1; return base.signHash(hash); } }, calls: () => calls };
}
const pinsOf = (h) => { const p = readerPinsPathFor(h.historyFile); return fs.existsSync(p) ? fs.readFileSync(p) : null; };

for (const code of ["EACCES", "EPERM"]) {
  test("MR-481 reader-pins-cosign.ts bindingOf, " + code + ": a snapshot base that cannot be examined refuses before the signer is called", async (t) => {
    const h = await twoReaders(t);
    const baseFile = h.historyFile + ".state";
    assert.ok(fs.lstatSync(baseFile).isFile(), "premise: the snapshot base is there");
    const before = pinsOf(h);
    const { signer, calls } = counted(O2);
    const st = standIn(t, { match: (p) => p === baseFile, code, ops: ["statSync"] });
    let result, refusal;
    try { result = await cosignReaderPin({ historyFile: h.historyFile, signer }); } catch (error) { refusal = error; }
    st.restore();
    assert.ok(st.hits > 0, "the look at the base file was refused by the stand-in");
    assert.equal(result, undefined, "no cosign: 4206473b read the base as absent on both looks and cosigned");
    assert.equal(calls(), 0, "the signer was never called");
    assert.equal(refusal?.code, "READ_UNAVAILABLE", "refused, named: " + String(refusal?.message ?? refusal));
    assert.equal(refusal.message, "the snapshot base " + baseFile + " cannot be examined (" + code + "); nothing was written");
    assert.deepEqual(pinsOf(h), before, "the reader-pin cache is unchanged");
  });
}
test("MR-481 reader-pins-cosign.ts bindingOf, contrast: ENOENT on the base file's look still reads as absent, and the cosign goes on", async (t) => {
  const h = await twoReaders(t);
  const baseFile = h.historyFile + ".state";
  const { signer, calls } = counted(O2);
  const st = standIn(t, { match: (p) => p === baseFile, code: "ENOENT", ops: ["statSync"] });
  const result = await cosignReaderPin({ historyFile: h.historyFile, signer });
  st.restore();
  assert.ok(st.hits > 0, "the look at the base file answered ENOENT");
  assert.equal(calls(), 1, "signed once");
  assert.equal(result.keyId, "owner:2", "cosigned by owner:2");
});
