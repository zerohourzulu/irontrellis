/**
 * Tests of the old-history gate (../run.mjs), its corpus wiring and the Continuity 0.3 directory reader.
 *
 *   node --test conformance/history-corpus/test/     (needs a build: pnpm build)
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { HERE, ROOT, expectationsOf, judge, loadAccepted, loadEntries, loadExpected, runGate } from "../run.mjs";

const core = await import(pathToFileURL(join(ROOT, "packages/core/dist/index.js")).href);
const reader = await import(pathToFileURL(join(ROOT, "scripts/read-continuity-directory-history.mjs")).href);
const CLI = join(ROOT, "packages/cli/bin/irontrellis.mjs");
const C03 = join(HERE, "corpus/continuity-0.3.0-preview.10.2");
const temp = (t) => { const d = mkdtempSync(join(tmpdir(), "history-corpus-test-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const entries = loadEntries();
const expectations = expectationsOf(loadExpected());

// ---------------------------------------------------------------- the corpus and its records

test("ENTRIES.json is what generate/entries.mjs writes", () => {
  const r = spawnSync(process.execPath, [join(HERE, "generate/entries.mjs"), "--check"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("every entry names files that exist, and ids are unique", () => {
  assert.equal(new Set(entries.map((e) => e.id)).size, entries.length);
  for (const e of entries) {
    for (const f of e.files ?? []) assert.ok(existsSync(join(ROOT, f)), `${e.id}: ${f}`);
    if (e.dir !== undefined) assert.ok(existsSync(join(ROOT, e.dir, e.history ?? "")), `${e.id}: ${e.dir}`);
    assert.ok(e.checks.length > 0, e.id);
  }
});

test("every entry and check has a recorded verdict, and every recorded entry is still in the corpus", () => {
  for (const e of entries) assert.ok(expectations[e.id] !== undefined, `${e.id} has no recorded verdict`);
  for (const id of Object.keys(expectations)) assert.ok(entries.some((e) => e.id === id), `${id} was recorded but is no longer an entry`);
});

test("the old-history gate covers the complete release writer list", () => {
  const portable = ["legacy/core02-packet-r1", "continuity-0.3/e6/portable", "format-1/authority-v1-original", "format-1/authority-v1"];
  const pins = ["v1.0.0-rc.2", "v1.0.0-rc.2.1", "v1.0.0-rc.2.2", "v1.0.0-rc.2.3", "50bc50e3", "7d11d0c1", "11fd74c0", "b35b184c"];
  for (const id of portable) assert.ok(entries.find(e => e.id === id)?.checks.includes("portable-writer-head"), id);
  for (const ref of pins) assert.ok(entries.find(e => e.id === `writers/${ref}`)?.checks.includes("writer-verify"), ref);
  for (const id of ["continuity-0.3/e6/directory-store", "continuity-0.3/npm-preview.10/directory-store"]) {
    assert.ok(entries.find(e => e.id === id)?.checks.includes("directory-reader"), id);
  }
});

test("frozen source identities bind the exact input files and writer results", () => {
  const folder = join(HERE, "corpus/release-writers");
  const read = name => JSON.parse(readFileSync(join(folder, name)));
  const hash = file => createHash("sha256").update(readFileSync(file)).digest("hex");
  for (const row of read("portable-provenance.json")) {
    assert.equal(hash(join(ROOT, row.file)), row.sha256, row.file);
    const entry = entries.find(e => e.checks.includes("portable-writer-head") && e.files?.includes(row.file));
    assert.ok(entry, row.file);
    assert.deepEqual(expectations[entry.id]["portable-writer-head"].observation.head, row.head, row.file);
  }
  assert.equal(hash(join(folder, "writer-results.json")), read("capture.json").writerResultsSha256);
  for (const row of read("writers.json")) {
    const file = join(folder, row.ref, "history.jsonl");
    assert.equal(hash(file), row.historySha256);
    assert.equal(hash(file + ".head"), row.pinSha256);
    const pin = JSON.parse(readFileSync(file + ".head"));
    const expected = expectations["writers/" + row.ref]["writer-verify"].observation;
    assert.equal(expected.head, pin.hash);
    assert.equal(expected.stateRoot, pin.attestation.stateRoot);
  }
});

test("one changed record-hash byte is refused in each portable history format", async t => {
  const cases = ["legacy/core02-packet-r1", "format-1/authority-v1-original", "writers/v1.0.0-rc.2"];
  for (const id of cases) await t.test(id, async t => {
    const entry = entries.find(e => e.id === id);
    const source = join(ROOT, entry.files?.[0] ?? join(entry.dir, entry.history));
    const original = readFileSync(source);
    const changed = Buffer.from(original);
    const field = Buffer.from('"recordHash":"0x');
    const start = changed.indexOf(field);
    assert.ok(start >= 0 && start < changed.indexOf(10));
    const offset = start + field.length;
    changed[offset] = changed[offset] === 48 ? 49 : 48;
    const path = join(temp(t), "history.jsonl");
    writeFileSync(path, changed);
    if (existsSync(source + ".head")) cpSync(source + ".head", path + ".head");
    let store;
    try {
      assert.throws(() => {
        store = core.openHistoryStore(path, { inspect: true, witness: false });
        store.verify();
      }, error => error.code === "INVALID_HISTORY" && /record integrity check failed/.test(error.message));
    } finally {
      await store?.close();
    }
    assert.deepEqual(readFileSync(source), original);
  });
});

test("the corpus covers every history format and side file the audit inventoried", () => {
  const formats = new Set(entries.map((e) => e.format));
  for (const f of ["continuity-event/0.2", "continuity-directory-history/1", "irontrellis-event/1", "irontrellis-event/2", "irontrellis-export/2"]) assert.ok(formats.has(f), f);
  const files = readFileSync(join(HERE, "FROZEN.sha256"), "utf8");
  for (const side of [".head", ".anchors", ".state", ".state.journal", ".witness.json", ".migrated", ".migration-plan.json", ".bundle.json", "manifest.json", "source-original.bin"]) {
    assert.ok(files.includes(side), `no corpus file ends ${side}`);
  }
  // No private key material in the corpus: reading needs none.
  assert.doesNotMatch(files, /owner-key\.json|owner-next-key|session-key|retired\.json/);
});

test("the corpus files are in conformance/history-corpus/FROZEN.sha256 and the frozen check passes", () => {
  const r = spawnSync(process.execPath, [join(ROOT, "scripts/check-frozen-vectors.mjs")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /conformance\/history-corpus\/FROZEN\.sha256 \d+ files/);
});

test("every accepted change names a recorded entry and check, a release and a reason", () => {
  for (const c of loadAccepted()) {
    assert.ok(expectations[c.entry]?.[c.check] !== undefined, `${c.entry} ${c.check}`);
    assert.match(c.since, /^\d+\.\d+\.\d+/);
    assert.ok(c.reason.length > 20 && c.accepted !== null && typeof c.accepted === "object");
  }
});

// ---------------------------------------------------------------- judging

test("judge: equal is MATCH; a changed note is informational only", () => {
  const exp = { observation: { exit: 0, ok: true, failures: [], notes: ["A"] }, recordedWith: "r" };
  assert.equal(judge("e", "verify", { exit: 0, ok: true, failures: [], notes: ["A"] }, exp, []).status, "MATCH");
  const noted = judge("e", "verify", { exit: 0, ok: true, failures: [], notes: ["A", "B"] }, exp, []);
  assert.equal(noted.status, "MATCH");
  assert.deepEqual(noted.informational, ["notes"]);
});

test("judge: a changed verdict is a REGRESSION unless ACCEPTED-CHANGES.json lists exactly that observation", () => {
  const exp = { observation: { exit: 0, ok: true, failures: [] }, recordedWith: "r" };
  const now = { exit: 1, ok: false, failures: ["X"] };
  assert.equal(judge("e", "verify", now, exp, []).status, "REGRESSION");
  const accepted = [{ entry: "e", check: "verify", since: "9.9.9", reason: "because", accepted: now }];
  assert.equal(judge("e", "verify", now, exp, accepted).status, "ACCEPTED_CHANGE");
  // Another entry's or check's acceptance does not cover it, and a further change after the accepted one fails again.
  assert.equal(judge("e", "status", now, exp, accepted).status, "REGRESSION");
  assert.equal(judge("f", "verify", now, exp, accepted).status, "REGRESSION");
  const further = judge("e", "verify", { exit: 1, ok: false, failures: ["Y"] }, exp, accepted);
  assert.equal(further.status, "REGRESSION");
  assert.deepEqual(further.acceptedButDifferent, now);
  assert.equal(judge("e", "verify", now, undefined, []).status, "NEW");
});

test("expectationsOf keeps the oldest release's verdict for each check", () => {
  const files = [
    { recordedWith: "old", order: 0, observations: { e: { verify: { ok: true } } } },
    { recordedWith: "new", order: 1, observations: { e: { verify: { ok: false }, status: { ok: true } }, f: { verify: { ok: true } } } },
  ];
  const x = expectationsOf(files);
  assert.deepEqual(x.e.verify, { observation: { ok: true }, recordedWith: "old" });
  assert.deepEqual(x.e.status, { observation: { ok: true }, recordedWith: "new" });
  assert.equal(x.f.verify.recordedWith, "new");
});

// ---------------------------------------------------------------- the gate, end to end

test("the gate passes on this build: every old history reads as its release recorded", { timeout: 600_000 }, async () => {
  const report = await runGate();
  const bad = report.rows.filter((r) => r.status === "REGRESSION" || r.status === "NEW");
  assert.deepEqual(bad.map((r) => `${r.entry} ${r.check}: ${JSON.stringify(r.observed)}`), []);
  assert.equal(report.entries, entries.length);
  assert.equal(report.summary.ACCEPTED_CHANGE, loadAccepted().length);
});

/** A copy of the gate's directory and the files a filtered set of entries reads, in a scratch repository root. */
function scratchRoot(t, filter) {
  const root = temp(t);
  const gate = join(root, "conformance/history-corpus");
  cpSync(HERE, gate, { recursive: true });
  for (const e of entries.filter((x) => x.id.includes(filter))) {
    for (const f of e.files ?? []) { mkdirSync(dirname(join(root, f)), { recursive: true }); cpSync(join(ROOT, f), join(root, f)); }
  }
  return { root, gate };
}

test("the gate fails when an old history no longer reads the same (a changed record in a corpus copy)", { timeout: 120_000 }, async (t) => {
  const { root, gate } = scratchRoot(t, "rc.2/native");
  const h = join(gate, "corpus/irontrellis-1.0.0-rc.2/native/h.jsonl");
  const lines = readFileSync(h, "utf8").split("\n");
  lines[3] = lines[3].replace("agent:bob", "agent:eve");
  writeFileSync(h, lines.join("\n"));
  const report = await runGate({ dir: gate, root, filter: "rc.2/native" });
  const failed = report.rows.filter((r) => r.status === "REGRESSION").map((r) => `${r.entry} ${r.check}`);
  assert.ok(failed.includes("rc.2/native verify"), failed.join("\n"));
  assert.ok(failed.includes("rc.2/native status"), failed.join("\n"));
});

test("the gate fails when a recorded entry or check disappears", { timeout: 120_000 }, async (t) => {
  const { root, gate } = scratchRoot(t, "rc.2/native/view-full");
  const spec = JSON.parse(readFileSync(join(gate, "ENTRIES.json"), "utf8"));
  spec.entries = spec.entries.filter((e) => e.id === "rc.2/native/view-full");
  writeFileSync(join(gate, "ENTRIES.json"), JSON.stringify(spec));
  const recorded = JSON.parse(readFileSync(join(HERE, "expected/irontrellis-1.0.0-rc.2.json"), "utf8"));
  const view = recorded.observations["rc.2/native/view-full"];
  rmSync(join(gate, "expected"), { recursive: true });
  mkdirSync(join(gate, "expected"));
  writeFileSync(join(gate, "expected/x.json"), JSON.stringify({ recordedWith: "x", order: 0, observations: {
    "rc.2/native/view-full": { ...view, "a-retired-check": { exit: 0 } },
    "an/entry/that/was/removed": { verify: { exit: 0 } },
  } }));
  const report = await runGate({ dir: gate, root });
  const byKey = Object.fromEntries(report.rows.map((r) => [`${r.entry} ${r.check}`, r]));
  assert.equal(byKey["rc.2/native/view-full export-verify"].status, "MATCH");
  assert.equal(byKey["rc.2/native/view-full a-retired-check"].status, "REGRESSION");
  assert.equal(byKey["an/entry/that/was/removed *"].status, "REGRESSION");
  assert.equal(report.summary.REGRESSION, 2);
});

test("the gate invoked through a symbolic link runs the selected checks", t => {
  const link = join(temp(t), "history-gate.mjs");
  symlinkSync(join(HERE, "run.mjs"), link);
  const result = spawnSync(process.execPath, [link, "--filter", "writers/v1.0.0-rc.2.3", "--json"], {encoding:"utf8"});
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.entries, 1);
  assert.equal(report.summary.MATCH, 1);
  assert.equal(report.rows[0].check, "writer-verify");
});

test("the command fails on an entry no release has recorded, unless --allow-new", { timeout: 120_000 }, (t) => {
  const { root, gate } = scratchRoot(t, "rc.2/native/view-full");
  const spec = JSON.parse(readFileSync(join(gate, "ENTRIES.json"), "utf8"));
  const view = spec.entries.find((e) => e.id === "rc.2/native/view-full");
  spec.entries.push({ ...view, id: "rc.2/native/view-full:unrecorded" });
  writeFileSync(join(gate, "ENTRIES.json"), JSON.stringify(spec));
  // The command runs from the copy, so it reads the copy's ENTRIES.json; the CLI and core are this build's.
  const args = [join(gate, "run.mjs"), "--filter", "view-full:unrecorded", "--cli", CLI, "--core", join(ROOT, "packages/core/dist/index.js")];
  const strict = spawnSync(process.execPath, args, { encoding: "utf8", cwd: root });
  assert.equal(strict.status, 1, strict.stdout + strict.stderr);
  assert.match(strict.stdout, /1 new/);
  const lenient = spawnSync(process.execPath, [...args, "--allow-new"], { encoding: "utf8", cwd: root });
  assert.equal(lenient.status, 0, lenient.stdout + lenient.stderr);
  // The same exit rule in --json mode: an unrecorded check fails unless --allow-new.
  const strictJson = spawnSync(process.execPath, [...args, "--json"], { encoding: "utf8", cwd: root });
  assert.equal(strictJson.status, 1, strictJson.stdout.slice(-400) + strictJson.stderr);
  assert.equal(JSON.parse(strictJson.stdout).summary.NEW > 0, true);
  const lenientJson = spawnSync(process.execPath, [...args, "--json", "--allow-new"], { encoding: "utf8", cwd: root });
  assert.equal(lenientJson.status, 0, lenientJson.stdout.slice(-400) + lenientJson.stderr);
});

test("--record never overwrites a release's recorded verdicts", () => {
  const r = spawnSync(process.execPath, [join(HERE, "run.mjs"), "--record", "irontrellis-1.0.0-rc.2", "--filter", "nothing"], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /never overwritten/);
});

// ---------------------------------------------------------------- the Continuity 0.3 directory reader

for (const name of ["simulated", "e6"]) {
  test(`directory reader: Continuity 0.3 ${name} store replays to the head its manifest records`, (t) => {
    const manifest = JSON.parse(readFileSync(join(C03, name, "store/manifest.json"), "utf8"));
    const viaDir = reader.readDirectoryHistory(join(C03, name, "store"), core);
    const viaMarker = reader.readDirectoryHistory(join(C03, name, "history.jsonl"), core);
    for (const r of [viaDir, viaMarker]) {
      assert.equal(r.ok, true);
      assert.equal(r.replay.status, "ACCEPTED");
      assert.deepEqual(r.replay.head, manifest.head);
      assert.equal(r.events.length, manifest.head.position + 1);
    }
    assert.equal(viaMarker.marker.version, "continuity-migrated-file/1");
    // The same events as the portable file Continuity wrote before migrating, and as the backup the migration kept.
    const portable = core.replay(fileEvents(t, join(C03, name, "portable.jsonl")));
    assert.deepEqual(portable.head, viaDir.replay.head);
  });

  test(`directory reader: the converted ${name} file is a legacy history every read command opens (read only)`, (t) => {
    const out = join(temp(t), "converted.jsonl");
    const r = spawnSync(process.execPath, [join(ROOT, "scripts/read-continuity-directory-history.mjs"), join(C03, name, "history.jsonl"), "--out", out, "--json"], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const v = spawnSync(process.execPath, [CLI, "--history", out, "verify", "--json"], { encoding: "utf8" });
    assert.equal(v.status, 0, v.stdout);
    const s = JSON.parse(spawnSync(process.execPath, [CLI, "--history", out, "status", "--json"], { encoding: "utf8" }).stdout);
    assert.equal(s.readOnly, "LEGACY");
    assert.deepEqual(s.head, JSON.parse(r.stdout).head);
    // It never overwrites.
    assert.equal(spawnSync(process.execPath, [join(ROOT, "scripts/read-continuity-directory-history.mjs"), join(C03, name, "store"), "--out", out], { encoding: "utf8" }).status, 1);
  });
}

/** Events of a continuity-portable-file-store/0.2 file, exported by the CLI from a copy (bigint markers revived). */
function fileEvents(t, path) {
  const copy = join(temp(t), "copy.jsonl");
  cpSync(path, copy);
  const revive = (v) => {
    if (v === null || typeof v !== "object") return v;
    if (Object.hasOwn(v, "$continuity.bigint")) return BigInt(v["$continuity.bigint"]);
    if (Array.isArray(v)) return v.map(revive);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, revive(x)]));
  };
  return revive(JSON.parse(spawnSync(process.execPath, [CLI, "--history", copy, "export", "--json"], { encoding: "utf8" }).stdout));
}

test("directory reader: a changed segment, manifest or marker is refused with its code", (t) => {
  const dir = temp(t);
  cpSync(join(C03, "simulated"), join(dir, "s"), { recursive: true });
  const store = join(dir, "s/store");
  const manifest = JSON.parse(readFileSync(join(store, "manifest.json"), "utf8"));
  const segment = join(store, "segments", `${manifest.segments[0].digest}.jsonl`);
  const original = readFileSync(segment);
  writeFileSync(segment, original.toString("utf8").replace("worker", "wurker"));
  assert.throws(() => reader.readDirectoryHistory(store, core), (e) => e.code === "SEGMENT_CORRUPT");
  writeFileSync(segment, original);
  writeFileSync(join(store, "manifest.json"), `${JSON.stringify({ ...manifest, head: { ...manifest.head, position: manifest.head.position + 1 } })}\n`);
  assert.throws(() => reader.readDirectoryHistory(store, core), (e) => e.code === "MANIFEST_INVALID");
  writeFileSync(join(store, "manifest.json"), `${JSON.stringify({ ...manifest, head: { ...manifest.head, hash: `0x${"0".repeat(64)}` } })}\n`);
  assert.throws(() => reader.readDirectoryHistory(store, core), (e) => e.code === "HEAD_MISMATCH");
  writeFileSync(join(store, "manifest.json"), `${JSON.stringify(manifest, null, 1)}\n`);
  assert.throws(() => reader.readDirectoryHistory(store, core), (e) => e.code === "ENCODING_INVALID");
  writeFileSync(join(dir, "not-a-marker.json"), `${JSON.stringify({ version: "something-else/1" })}\n`);
  assert.throws(() => reader.readDirectoryHistory(join(dir, "not-a-marker.json"), core), (e) => e.code === "NOT_A_DIRECTORY_HISTORY");
});

test("the CLI reads the Continuity 0.3 migration marker itself, read only, at the manifest head, and says so", (t) => {
  const dir = temp(t);
  cpSync(join(C03, "simulated"), dir, { recursive: true });
  const manifest = JSON.parse(readFileSync(join(dir, "store/manifest.json"), "utf8"));
  const r = spawnSync(process.execPath, [CLI, "--history", join(dir, "history.jsonl"), "status", "--json"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const s = JSON.parse(r.stdout);
  assert.deepEqual(s.head, manifest.head);
  assert.ok(s.readNotes.some((n) => /Continuity 0\.3 directory store/.test(n)));
});

test("published SDK directory and marker verify at the writer head; damaged segments name the store and recovery step", t => {
  const folder = temp(t);
  cpSync(join(HERE, "corpus/continuity-0.3.0-preview.10/npm-e6"), folder, {recursive: true});
  const writer = JSON.parse(readFileSync(join(folder, "writer.json")));
  const {files, writer: captured} = JSON.parse(readFileSync(join(HERE, "corpus/continuity-0.3.0-preview.10/capture-receipt.json")));
  assert.deepEqual(captured, writer);
  const verify = (target, ...flags) => {
    const run = spawnSync(process.execPath, [CLI, "--history", target, "verify", ...flags, "--json"], {encoding:"utf8"});
    return {exit:run.status, value:JSON.parse(run.stdout)};
  };
  for (const target of ["store", "history.jsonl"]) {
    const result = verify(join(folder, target));
    assert.equal(result.exit, 0);
    assert.deepEqual(result.value.report.head, writer.head);
    assert.ok(result.value.readNotes.some(note => note.includes("migration prefix")));
    assert.ok(result.value.readNotes.some(note => note.includes("remote witness")));
  }
  const marker = join(folder, "history.jsonl");
  const log = join(temp(t), "dispositions.jsonl");
  const relaxed = verify(marker, "--no-remote", "--reason", "offline corpus check", "--disposition-log", log);
  assert.equal(relaxed.exit, 0);
  assert.deepEqual(relaxed.value.report.head, writer.head);
  assert.equal(relaxed.value.readNotes.filter(note => note.includes("migration prefix")).length, 1);
  const [intent, outcome] = readFileSync(log, "utf8").trim().split("\n").map(line => JSON.parse(line));
  assert.equal(intent.history.path, realpathSync(marker));
  assert.equal(intent.history.head.hash, writer.head.hash);
  assert.equal(outcome.result, "done");
  assert.notEqual(verify(marker, "--report-lines").exit, 0);
  assert.notEqual(verify(marker, "--expect-history-id", "0x" + "00".repeat(32)).exit, 0);
  assert.notEqual(verify(marker, "--accept-rollback").exit, 0);
  for (const [file, digest] of Object.entries(files)) {
    assert.equal(createHash("sha256").update(readFileSync(join(folder,file))).digest("hex"), digest, file);
  }
  const segment = Object.keys(files).find(name => name.startsWith("store/segments/"));
  const bytes = readFileSync(join(folder, segment));
  bytes[0] ^= 1;
  writeFileSync(join(folder, segment), bytes);
  const damaged = verify(marker);
  assert.notEqual(damaged.exit, 0);
  // The refusal code is INVALID_HISTORY, with the cause as its reason (cd2d9e7d, the ruled code); the sentence names the store.
  assert.equal(damaged.value.error.code, "INVALID_HISTORY");
  assert.equal(damaged.value.error.context?.reason, "CONTINUITY_DIRECTORY_INVALID");
  assert.match(damaged.value.error.message, /Continuity 0.3 directory store.*backup/s);
  unlinkSync(join(folder, "store/manifest.json"));
  for (const target of [marker, join(folder, "store")]) {
    const missing = verify(target);
    assert.notEqual(missing.exit, 0);
    assert.equal(missing.value.error.code, "INVALID_HISTORY");
    assert.equal(missing.value.error.context?.reason, "CONTINUITY_DIRECTORY_INVALID");
    assert.match(missing.value.error.message, /manifest.*backup/s);
  }
});
