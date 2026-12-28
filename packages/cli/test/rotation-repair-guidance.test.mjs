import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { encodedHistoryBytes } from "../../core/dist/store.js";
import { setRotationFaultForTests } from "@ramex-labs/irontrellis/test-seams";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { approveHelperForTest, helperApprovedEnv } from "./support/windows-helper.mjs";

// MR-302 (3): a fault or cut armed by a test is cleared after it, even when the test fails or is refused before the fault fires,
// so it cannot fire in a later test.
import * as nodeTestHooks from "node:test";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();
nodeTestHooks.afterEach(() => { setRotationFaultForTests(undefined); });

test("successful CLI repair directs the operator to a separate verified backup and leaves the history quarantined", async t => {
  const dir = mkdtempSync(join(tmpdir(), "n9-cli-repair-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const witness = await startFakeWitness({ name: "n9-repair", seed: 815 });
  t.after(() => witness.close());
  approveHelperForTest(t); // MR-464: on Windows the rotation publishes through the f24 helper, approved for the test
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops",
    now: Date.now, nextKey: false, witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } });
  try {
    await owner.flush();
    setRotationFaultForTests("after-delivery");
    const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
      noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64), intentAt: Date.now(), operator: { osUser: "ops", uid: 501, host: "fixture" } };
    await assert.rejects(owner.withDisposition(disposition, () => owner.commitNextKey({ resetPolicy: true })), /after-delivery/);
  } finally { owner.close(); }
  const marker = core.quarantineRotationBatch(history);
  const fence = readFileSync(marker), original = readFileSync(history);
  const repaired = spawnSyncBounded(process.execPath, [fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), "repair", "rotation-batch", "--history", history], { encoding: "utf8", env: { ...process.env, ...helperApprovedEnv() } }, 60_000);
  assert.equal(repaired.status, 0, repaired.stdout + repaired.stderr);
  assert.match(repaired.stdout, /private rotation copy verified/i);
  assert.match(repaired.stdout, /history stays quarantined/i);
  assert.match(repaired.stdout, /restore a complete backup to a separate location and verify it against your trusted head/i);
  const guide = readFileSync(new URL("../../../docs/reference/witness-operations.md", import.meta.url), "utf8");
  assert.match(guide, /restore a complete backup at a separate location/i);
  assert.match(guide, /verify its history identity, position and hash/i);
  assert.deepEqual(readFileSync(marker), fence);
  assert.deepEqual(readFileSync(history), original);
});

test("quarantine rotation-batch refuses a history that nothing suggests is damaged, before and after a key change, with and without a witness; it stays open", async t => {
  const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), env = { ...process.env, ...helperApprovedEnv() };
  approveHelperForTest(t);
  for (const bound of [false, true]) {
    const dir = mkdtempSync(join(tmpdir(), "sr8-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const history = join(dir, "history.jsonl"), witness = bound ? await startFakeWitness({ name: "sr8", seed: 816 }) : undefined;
    if (witness) t.after(() => witness.close());
    const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now,
      ...(witness ? { witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } } : {}) });
    const cli = (...args) => spawnSyncBounded(process.execPath, [BIN, ...args, "--history", history], { encoding: "utf8", env }, 60_000);
    const refused = () => {
      const bytes = readFileSync(history), r = cli("quarantine", "rotation-batch");
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.match(r.stderr, /TRANSITION_REJECTED.*Nothing suggests an unfinished key change.*no irontrellis command opens a quarantined history again\. Nothing was changed\./s);
      assert.match(r.stderr, /Next: Check the history with irontrellis verify and irontrellis owner status/);
      assert.ok(!existsSync(history + ".rotation.incomplete"));
      assert.deepEqual(readFileSync(history), bytes);
      core.openHistoryStore(history, { inspect: true, witness: false }).close();
    };
    try {
      await owner.flush();
      refused();
      await owner.rotateOwnerKey({});
      await owner.flush();
      refused();
    } finally { owner.close(); }
    // A record beside the history: marked as before, and the output says before and after that it is final.
    writeFileSync(history + ".rotation.pending.json", "{}", { mode: 0o600 });
    const marked = cli("quarantine", "rotation-batch");
    assert.equal(marked.status, 0, marked.stdout + marked.stderr);
    assert.match(marked.stderr, /^If quarantine succeeds, future reads and writes will be refused\. No irontrellis command opens a quarantined history again\.$/m);
    assert.match(marked.stdout, /History quarantined\..*No irontrellis command opens a quarantined history again/s);
  }
});

test("quarantine rotation-batch still marks a key change after the pinned head whose record is lost, and a history that does not verify", async t => {
  const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), env = { ...process.env, ...helperApprovedEnv() };
  for (const damage of ["pin behind the key change", "a line cut off"]) {
    const dir = mkdtempSync(join(tmpdir(), "sr8-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const history = join(dir, "history.jsonl");
    const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now });
    const pin = readFileSync(history + ".head");
    try { await owner.rotateOwnerKey({}); } finally { owner.close(); }
    const whole = readFileSync(history);
    if (damage === "a line cut off") writeFileSync(history, whole.subarray(0, -9)); else writeFileSync(history + ".head", pin);
    const r = spawnSyncBounded(process.execPath, [BIN, "quarantine", "rotation-batch", "--history", history], { encoding: "utf8", env }, 60_000);
    assert.equal(r.status, 0, damage + "\n" + r.stdout + r.stderr);
    assert.ok(existsSync(history + ".rotation.incomplete"), damage);
    if (damage === "a line cut off") {
      assert.match(r.stderr, /^No unfinished key change was found\. Verification failed: INVALID_HISTORY \[INCOMPLETE_RECORD\]\. Quarantine closes this history for good, also after a backup is restored at this path\. If you only want to examine the damage, stop here: keep the original and consult the maintainers\.$/m);
      writeFileSync(history, whole); // the backup, with its pin, at the same path
      const again = spawnSyncBounded(process.execPath, [BIN, "agent", "create", "bea", "--history", history], { encoding: "utf8", env }, 60_000);
      assert.equal(again.status, 1, again.stdout + again.stderr); assert.match(again.stderr, /ROTATION_BATCH_INCOMPLETE/);
      rmSync(history + ".rotation.incomplete"); // the control: without the marker the same files open
      core.openHistoryStore(history, { witness: false }).close();
    } else assert.match(r.stderr, /^If quarantine succeeds/m);
  }
});

test("quarantine rotation-batch marks nothing when only the pin disagrees or the file cannot be read", async t => {
  const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), env = { ...process.env, ...helperApprovedEnv() };
  const dir = mkdtempSync(join(tmpdir(), "sr8-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now });
  let first, rotated;
  try { await owner.rotateOwnerKey({}); rotated = readFileSync(history + ".head"); first = readFileSync(history); await owner.createAgent({ id: "bea" }); } finally { owner.close(); }
  const whole = readFileSync(history), pin = readFileSync(history + ".head"), refused = (what, expected) => {
    const r = spawnSyncBounded(process.execPath, [BIN, "quarantine", "rotation-batch", "--history", history], { encoding: "utf8", env }, 60_000);
    assert.equal(r.status, 1, what + "\n" + r.stdout + r.stderr); assert.match(r.stderr, expected, what);
    assert.doesNotMatch(r.stderr, /quarantine succeeds|closes this history/, what);
    assert.ok(!existsSync(history + ".rotation.incomplete"), what);
  };
  writeFileSync(history + ".head", rotated); refused("the pin is behind, no key change after it", /NO_KEY_CHANGE_SUSPECTED/);
  rmSync(history + ".head"); refused("no pin", /NO_KEY_CHANGE_SUSPECTED|PIN_MISSING/);
  writeFileSync(history + ".head", pin, { mode: 0o600 }); writeFileSync(history, first); refused("the file is behind its pin", /NO_KEY_CHANGE_SUSPECTED|ROLLBACK/);
  writeFileSync(history, whole);
  if (process.platform !== "win32" && process.getuid() !== 0) { chmodSync(history, 0); refused("not readable", /EACCES|READ_UNAVAILABLE|FILE_UNAVAILABLE/); chmodSync(history, 0o600); }
});

test("quarantine rotation-batch without a sign of a key change marks damaged content only: not a newer version, not on a computer that cannot check the signatures", async t => {
  const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), env = { ...process.env, ...helperApprovedEnv() };
  const dir = mkdtempSync(join(tmpdir(), "sr8-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl"), marker = history + ".rotation.incomplete", witness = await startFakeWitness({ name: "sr8-damage", seed: 817 });
  t.after(() => witness.close());
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "ops", controller: "ops", now: Date.now,
    witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } });
  try { for (const id of ["bea", "cal", "dee"]) await owner.createAgent({ id }); await owner.flush(); } finally { owner.close(); }
  const whole = readFileSync(history, "utf8"), lines = whole.trimEnd().split("\n"), text = (parts) => parts.join("\n") + "\n", cut = (all) => all.slice(0, -9);
  const events = lines.map((line) => JSON.parse(line).event), encoded = (list) => encodedHistoryBytes("irontrellis-event/2", list).toString("utf8");
  assert.equal(encoded(events), whole, "the control: the encoder writes this history byte for byte");
  // The history as a later release might write it: a line format, or a version in its genesis, that this release does not know.
  const [genesis, ...rest] = events, versions = { ...genesis.data.versions, eventSchemaVersion: "irontrellis-event/9" };
  const format9 = lines.map((line) => JSON.stringify({ ...JSON.parse(line), version: "irontrellis-event/9" })).join("\n") + "\n", genesis9 = encoded([{ ...genesis, data: { ...genesis.data, versions } }, ...rest]);
  const noEd25519 = join(dir, "no-ed25519.cjs");
  writeFileSync(noEd25519, 'const c = require("node:crypto"), real = c.createPublicKey;\nc.createPublicKey = (...a) => { const key = real(...a); if (key.asymmetricKeyType === "ed25519") throw new Error("unsupported"); return key; };\nrequire("node:module").syncBuiltinESMExports();\n');
  const at = lines.findIndex((line) => line.includes('"cal"')), changed = lines[at].replace('"cal"', '"cat"'), unchained = JSON.stringify({ ...JSON.parse(lines[at]), previousHash: "0x" + "0".repeat(64) });
  assert.ok(at > 0 && changed !== lines[at]);
  const cases = [
    ["a newer format", format9, /UNKNOWN_FORMAT/],
    ["a newer format, cut off", cut(format9), /UNKNOWN_FORMAT/],
    ["a newer version in the genesis", genesis9, /HISTORY_REJECTED \(UNSUPPORTED_EVENT_SCHEMA\)/],
    ["a newer version in the genesis, cut off", cut(genesis9), /HISTORY_REJECTED \(UNSUPPORTED_EVENT_SCHEMA\)/],
    ["no signature method", whole, /HISTORY_REJECTED/, noEd25519],
    ["no signature method, cut off", cut(whole), /HISTORY_REJECTED/, noEd25519],
    ["no complete line", lines[0].slice(0, 40), /INCOMPLETE_RECORD/],
    ["a first line that is no record", text(["not a history", ...lines.slice(1)]), /UNPARSABLE/],
    ["a record's content changed", text(lines.with(at, changed)), "RECORD_INTEGRITY"],
    ["a record that does not follow", text(lines.with(at, unchained)), "HASH_CHAIN"],
    ["a line overwritten", text(lines.with(at, lines[at].slice(0, 30))), "UNPARSABLE"],
    ["the last line cut off", cut(whole), "INCOMPLETE_RECORD"],
  ];
  for (const [what, bytes, expected, preload] of cases) {
    writeFileSync(history, bytes);
    const r = spawnSyncBounded(process.execPath, [...(preload === undefined ? [] : ["--require", preload]), BIN, "quarantine", "rotation-batch", "--history", history], { encoding: "utf8", env }, 60_000), shown = what + "\n" + r.stdout + r.stderr;
    if (typeof expected === "string") {
      assert.equal(r.status, 0, shown); assert.ok(existsSync(marker), shown);
      assert.ok(r.stderr.includes("No unfinished key change was found. Verification failed: INVALID_HISTORY [" + expected + "]. Quarantine closes this history for good"), shown);
      rmSync(marker);
    } else {
      assert.equal(r.status, 1, shown); assert.ok(!existsSync(marker), shown); assert.match(r.stderr, expected, shown);
      assert.match(r.stderr, /TRANSITION_REJECTED \[DAMAGE_NOT_CONFIRMED\] — Could not confirm an unfinished key change or damaged content: .*so it was not quarantined\. Nothing was changed\.\n {2}Next: Keep the original and consult the maintainers\./, shown); assert.doesNotMatch(r.stderr, /Quarantine closes|quarantine succeeds/, shown);
    }
    assert.equal(readFileSync(history, "utf8"), bytes, what);
  }
});

/** A sound history of four lines, and the command run on it with a preload that stands in for the moment under test. */
async function soundHistory(t, name) {
  const dir = mkdtempSync(join(tmpdir(), name)), history = join(dir, "history.jsonl"), preload = join(dir, "preload.cjs"), domain = core.createLocalDomain();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const owner = await core.createLocalOwner({ historyFile: history, domain, owner: "ops", controller: "ops", now: Date.now });
  try { for (const id of ["bea", "cal"]) await owner.createAgent({ id }); } finally { owner.close(); }
  const quarantine = (code) => {
    writeFileSync(preload, code);
    return spawnSyncBounded(process.execPath, ["--require", preload, fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), "quarantine", "rotation-batch", "--history", history], { encoding: "utf8", env: { ...process.env, ...helperApprovedEnv(), SR8_HISTORY: history } }, 60_000);
  };
  const notConfirmed = (r, cause) => {
    assert.equal(r.status, 1, r.stdout + r.stderr); assert.ok(!existsSync(history + ".rotation.incomplete"));
    assert.match(r.stderr, new RegExp("TRANSITION_REJECTED \\[DAMAGE_NOT_CONFIRMED\\] — .*stopped with " + cause + "\\. .*Nothing was changed\\."));
  };
  return { history, domain, quarantine, notConfirmed };
}

test("quarantine rotation-batch: a parser that fails on a sound line is no damaged content", async t => {
  const { history, quarantine, notConfirmed } = await soundHistory(t, "sr8-reader-"), whole = readFileSync(history);
  // The parser stops on one line for a reason of its own (no memory, no stack); the reader calls that UNPARSABLE as well.
  notConfirmed(quarantine('const real = JSON.parse; JSON.parse = (text, ...rest) => { if (typeof text === "string" && text.startsWith(\'{"version":"irontrellis-portable-file-store/2"\') && text.includes(\'"cal"\')) throw new RangeError("Maximum call stack size exceeded"); return real(text, ...rest); };\n'), "UNPARSABLE");
  assert.deepEqual(readFileSync(history), whole);
});

test("quarantine rotation-batch: a last line that another program finishes between the two readings is no cut", async t => {
  const { history, quarantine, notConfirmed } = await soundHistory(t, "sr8-writer-"), whole = readFileSync(history);
  writeFileSync(history, whole.subarray(0, -9));
  // Verification finds the line cut off; the other program writes the rest of it just before damageShown reads the file again.
  notConfirmed(quarantine(`const fs = require("node:fs"), real = fs.readFileSync, rest = Buffer.from("${whole.subarray(-9).toString("base64")}", "base64"); let done = false; Error.stackTraceLimit = 50;
fs.readFileSync = (file, ...options) => { if (!done && new Error().stack.includes("damageShown")) { done = true; fs.appendFileSync(process.env.SR8_HISTORY, rest); } return real(file, ...options); };
require("node:module").syncBuiltinESMExports();
`), "INCOMPLETE_RECORD");
  assert.deepEqual(readFileSync(history), whole, "the control: the line was finished while the command ran");
});

test("quarantine rotation-batch: a last line that is finished before the command has the writer lock is no cut", async t => {
  const { history, domain, quarantine, notConfirmed } = await soundHistory(t, "sr8-lock-"), whole = readFileSync(history);
  writeFileSync(history, whole.subarray(0, -9));
  // The words before writing stand between the judgement and the lock: the other program writes the rest of its line there.
  const r = quarantine(`const fs = require("node:fs"), real = process.stderr.write, rest = Buffer.from("${whole.subarray(-9).toString("base64")}", "base64");
process.stderr.write = function (text, ...more) { if (String(text).startsWith("No unfinished key change was found.")) { if (fs.existsSync(process.env.SR8_HISTORY + ".writer-lock")) throw new Error("the lock is held too early"); fs.appendFileSync(process.env.SR8_HISTORY, rest); } return real.call(this, text, ...more); };
`);
  assert.deepEqual(readFileSync(history), whole, "the control: the line was finished while the command ran");
  notConfirmed(r, "INVALID_HISTORY \\[INCOMPLETE_RECORD\\]");
  // The lock is free again and the history goes on.
  assert.ok(!existsSync(history + ".writer-lock"));
  const owner = core.openLocalOwner({ historyFile: history, domain, owner: "ops", controller: "ops", now: Date.now });
  try { await owner.createAgent({ id: "dee" }); } finally { owner.close(); }
});
