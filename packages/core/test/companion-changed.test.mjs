/** HISTORY_CONFLICT with the reason COMPANION_CHANGED_DURING_RUN: a file that is read beside the history (the anchor log, the
 * operator's minimum witness policy) changed while it was in use. Each way of changing is a row of its own, and each has the
 * unchanged file beside it as a control: a reader that refuses everything does not pass. */
import assert from "node:assert/strict";
import { appendFileSync, closeSync, mkdirSync, mkdtempSync, openSync, realpathSync, renameSync, truncateSync, utimesSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { streamBorrowedCompanion } from "../src/history-facts-companion-stream.ts";
import { openFactsMinimumPolicy } from "../src/history-facts-minimum-policy.ts";
import { setWitnessPolicyReader } from "../src/trusted-input.ts";
import { WITNESS_POLICY_ENV } from "../src/witness-state.ts";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

// An agent's process refuses a policy that its own account owns, and the files here belong to the account that runs the test.
// So this process says that it is the operator's, as the operator's own commands do.
setWitnessPolicyReader("operator");

const folder = () => tracked(mkdtempSync(join(realpathSync(tmpdir()), "companion-changed-")));
const refusal = (message, source) => (error) => {
  assert.equal(error.name, "EngineError");
  assert.equal(error.code, "HISTORY_CONFLICT");
  assert.equal(error.message, message);
  assert.deepEqual({ ...error.detail }, { reason: "COMPANION_CHANGED_DURING_RUN", ...(source === undefined ? {} : { source }) });
  return true;
};
const TEXT = "one\ntwo\nthree\n";
/** A later time for a file whose bytes and length stay the same, so the row does not depend on the clock's resolution. */
const touch = (path) => utimesSync(path, new Date(2_000_000_000_000), new Date(2_000_000_000_000));

function read(t, { size = Buffer.byteLength(TEXT), during = () => {}, source } = {}) {
  const path = join(folder(), "log");
  writeFileSync(path, TEXT, { mode: 0o600 });
  const fd = openSync(path, "r");
  t.after(() => closeSync(fd));
  const chunks = [];
  let calls = 0;
  const result = streamBorrowedCompanion({ fd, size }, (chunk) => { chunks.push(Buffer.from(chunk)); if (calls++ === 0) during(path); }, 4, undefined, source);
  return { result, text: Buffer.concat(chunks).toString("utf8") };
}

test("a companion that does not change is read whole, with its length and hash", (t) => {
  assert.deepEqual(read(t), { text: TEXT, result: { bytes: TEXT.length, sha256: createHash("sha256").update(TEXT).digest("hex") } });
});

for (const [name, options] of [
  ["is not as long as it was when it was opened", { size: TEXT.length - 1 }],
  ["grows while it is read", { during: (path) => appendFileSync(path, "four\n") }],
  ["is cut short while it is read", { during: (path) => truncateSync(path, 5) }],
  ["is written again with the same length while it is read", { during: (path) => { writeFileSync(path, TEXT.toUpperCase()); touch(path); } }],
]) {
  test("a companion that " + name + " is refused", (t) => {
    assert.throws(() => read(t, options), refusal("history companion changed during run"));
    assert.throws(() => read(t, { ...options, source: "anchors" }), refusal("history companion changed during run", "anchors"));
  });
}

/** Sets the policy's variable for one test and puts back what was there. */
function setPolicy(t, value) {
  const saved = process.env[WITNESS_POLICY_ENV];
  t.after(() => { if (saved === undefined) delete process.env[WITNESS_POLICY_ENV]; else process.env[WITNESS_POLICY_ENV] = saved; });
  if (value === undefined) delete process.env[WITNESS_POLICY_ENV]; else process.env[WITNESS_POLICY_ENV] = value;
}
const POLICY_CHANGED = "minimum witness policy changed during facts lifetime";

test("the minimum witness policy: naming one after the facts were opened without one is refused", (t) => {
  setPolicy(t, undefined);
  const policy = openFactsMinimumPolicy();
  t.after(() => policy.close());
  policy.guard();
  process.env[WITNESS_POLICY_ENV] = join(folder(), "policy.json");
  assert.throws(() => policy.guard(), refusal(POLICY_CHANGED));
});

test("the minimum witness policy: another name, another file or folder under the name, or a new text is refused", async (t) => {
  const witness = await startFakeWitness({ name: "companion-changed", seed: 733 });
  t.after(() => witness.close());
  const text = JSON.stringify({ witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], mode: "sync" });
  setPolicy(t, undefined);
  const changes = {
    "another name": (path) => { const other = path + ".other"; writeFileSync(other, text, { mode: 0o600 }); process.env[WITNESS_POLICY_ENV] = other; },
    "another file under the name": (path) => { const next = path + ".next"; writeFileSync(next, text, { mode: 0o600 }); renameSync(next, path); },
    // The file that is held open does not change here at all. Only a look at the name shows that another one is in its place.
    "another folder under the name": (path) => { renameSync(dirname(path), dirname(path) + ".old"); mkdirSync(dirname(path), { mode: 0o700 }); writeFileSync(path, text, { mode: 0o600 }); },
    "a new text": (path) => { writeFileSync(path, text + "\n"); touch(path); },
  };
  for (const [name, change] of Object.entries(changes)) {
    const path = join(folder(), "policies", "policy.json");
    mkdirSync(dirname(path), { mode: 0o700 });
    writeFileSync(path, text, { mode: 0o600 });
    process.env[WITNESS_POLICY_ENV] = path;
    const policy = openFactsMinimumPolicy();
    try {
      policy.guard();
      assert.equal(policy.document.mode, "sync", name);
      // Windows does not let a file, or the folder above it, be replaced while the file is held open. There the change itself fails.
      if (process.platform === "win32" && /^another (?:file|folder)/.test(name)) continue;
      change(path);
      assert.throws(() => policy.guard(), refusal(POLICY_CHANGED), name);
    } finally { policy.close(); }
  }
});
