// The Continuity 0.3 directory-store reader (src/continuity-directory.ts) makes the frozen reference reader's checks: each
// corruption below, applied to a copy of a corpus store, is refused by both (the reference is the oracle), and the
// valid stores read at exactly the manifest head. Reads are bounded and never block on a FIFO.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, lstatSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_ORACLE03 = process.platform === "win32" && "the frozen Continuity 0.3 reference (packages/reference-0.3), the oracle here, cannot write or read a history on Windows";

const reader = await import("../src/continuity-directory.ts");
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const CORPUS = join(ROOT, "conformance/history-corpus/corpus/continuity-0.3.0-preview.10.2");
const reference = await import(pathToFileURL(join(ROOT, "packages/reference-0.3/sdk/continuation-release/core/dist/core-0.3/src/history-store/store.js")).href);
const POSIX = process.platform !== "win32";

/**
 * Owner-only modes (directories 0700, files 0600). The reference reader refuses a group- or other-writable store
 * (files.js), and a checkout keeps the umask's modes (0775/0664 under umask 002), so every store it reads is a copy
 * made private this way; otherwise it would refuse every store for its modes, and "the reference refuses it too"
 * would hold for the wrong reason.
 */
const privateModes = (path) => {
  const info = lstatSync(path);
  if (info.isSymbolicLink()) return;
  chmodSync(path, info.isDirectory() ? 0o700 : 0o600);
  if (info.isDirectory()) for (const name of readdirSync(path)) privateModes(join(path, name));
};
const copy = (t, name = "e6") => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-c03-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(join(CORPUS, name), dir, { recursive: true });
  privateModes(dir);
  return { dir, store: join(dir, "store"), marker: join(dir, "history.jsonl") };
};
const manifestPath = (store) => join(store, "manifest.json");
const readManifest = (store) => JSON.parse(readFileSync(manifestPath(store), "utf8"));
/** Rewrites the manifest in the writer's exact encoding (so only the changed values are wrong). */
const writeManifest = (store, m) => writeFileSync(manifestPath(store), `${JSON.stringify(m)}\n`);
const refused = (path, reason) => {
  assert.throws(() => reader.readContinuityDirectoryHistory(path), (e) => e.code === "INVALID_HISTORY" && e.detail?.reason === reason, reason);
};
/** The reference refuses the store for its content, not for its modes or ownership (PATH_INVALID / FILE_INVALID). */
// f22 step 6 (INVENTORY §5 #20, LAYER-DESIGN-02 §8.5): a positive assertion: the refusal this case must give, not "anything but X".
// The reference reader's content codes (packages/reference-0.3), never its mode or ownership codes (PATH_INVALID, FILE_INVALID).
const REFERENCE_CONTENT_CODES = new Set(["ENCODING_INVALID", "FORMAT_INVALID", "HEAD_MISMATCH", "MANIFEST_INVALID", "SEGMENT_CORRUPT", "SOURCE_PREFIX_MISMATCH"]);
const referenceRefuses = (store) => assert.throws(() => reference.readSnapshot(store, true),
  (e) => REFERENCE_CONTENT_CODES.has(e.code), "the reference reader refuses it too, for its content");

// f21 round 3: the corpus stores were migrated on Linux, so their manifests name a POSIX source path; Core reads them on
// every platform (on Windows too, where that path form is not absolute by Windows rules). Against the manifest itself, no
// oracle; the test below also compares with the reference reader where it runs.
test("the corpus stores read at exactly their manifest head through the directory and the marker (no oracle; every platform)", () => {
  for (const name of readdirSync(CORPUS)) {
    const manifest = JSON.parse(readFileSync(join(CORPUS, name, "store", "manifest.json"), "utf8"));
    assert.match(manifest.migration?.source ?? "", /^\//, `${name}: a store migrated on a POSIX host`);
    for (const path of [join(CORPUS, name, "store"), join(CORPUS, name, "history.jsonl")]) {
      const r = reader.readContinuityDirectoryHistory(path);
      assert.deepEqual([r.head, r.events.length, r.phase, r.migrated], [manifest.head, manifest.head.position + 1, manifest.phase, true], `${name} ${path}`);
    }
  }
});

test("the corpus stores read at exactly the manifest head, through the directory and through the marker, as the reference reads them", { skip: WIN_SKIP_ORACLE03 }, (t) => {
  for (const name of readdirSync(CORPUS)) {
    const store = join(CORPUS, name, "store");
    // Core reads the checkout as it is; the reference reads a private copy of the same bytes (its mode rule).
    const ref = reference.readSnapshot(copy(t, name).store, true);
    for (const path of [store, join(CORPUS, name, "history.jsonl")]) {
      const r = reader.readContinuityDirectoryHistory(path);
      assert.deepEqual([r.head, r.events.length, r.phase, r.migrated], [{ ...ref.manifest.head }, ref.manifest.head.position + 1, ref.manifest.phase, true], `${name} ${path}`);
    }
    assert.equal(reader.isContinuityDirectoryHistory(store), true);
    assert.equal(reader.isContinuityDirectoryHistory(join(CORPUS, name, "history.jsonl")), true);
  }
  assert.equal(reader.isContinuityDirectoryHistory(join(ROOT, "conformance/v1/histories/handover-v1.jsonl")), false, "an ordinary history file is not one");
});

test("false canonicalBytes or nodes, top level and in the descriptor together (the sums still agree), are refused", { skip: WIN_SKIP_ORACLE03 }, (t) => {
  for (const field of ["canonicalBytes", "nodes"]) {
    const c = copy(t);
    const m = readManifest(c.store);
    m[field] += 1; m.segments[0][field] += 1;
    writeManifest(c.store, m);
    refused(c.store, "SEGMENT_CORRUPT");
    referenceRefuses(c.store);
  }
});

test("instance, generation, phase, genesis hash and metadata types are checked", { skip: WIN_SKIP_ORACLE03 }, (t) => {
  for (const [label, change, reason] of [
    ["instance not a UUIDv4", (m) => { m.instance = "not-a-uuid"; }, "MANIFEST_INVALID"],
    ["generation over 4096", (m) => { m.generation = 5000; }, "MANIFEST_INVALID"],
    ["phase unknown", (m) => { m.phase = "ARCHIVED"; }, "MANIFEST_INVALID"],
    ["canonicalBytes a string", (m) => { m.canonicalBytes = String(m.canonicalBytes); }, "MANIFEST_INVALID"],
    ["a descriptor's encodedBytes zero", (m) => { m.encodedBytes -= m.segments[0].encodedBytes; m.segments[0].encodedBytes = 0; }, "MANIFEST_INVALID"],
    ["an extra manifest key", (m) => { m.extra = 1; }, "FORMAT_INVALID"],
    ["the genesis hash", (m) => { m.genesisHash = `0x${"00".repeat(32)}`; }, "MANIFEST_INVALID"],
  ]) {
    const c = copy(t);
    const m = readManifest(c.store);
    change(m);
    writeManifest(c.store, m);
    refused(c.store, reason);
    referenceRefuses(c.store);
    void label;
  }
});

test("a segment named twice, segments out of order, and totals that do not add up are refused", { skip: WIN_SKIP_ORACLE03 }, (t) => {
  const twice = copy(t, "simulated");
  const m = readManifest(twice.store);
  assert.ok(m.segments.length >= 1);
  const first = m.segments[0];
  m.segments = [first, { ...first, start: first.count }];
  m.canonicalBytes = first.canonicalBytes * 2; m.nodes = first.nodes * 2; m.encodedBytes = first.encodedBytes * 2;
  m.head = { ...m.head, position: first.count * 2 - 1 };
  writeManifest(twice.store, m);
  refused(twice.store, "MANIFEST_INVALID");
  referenceRefuses(twice.store);
  const total = copy(t);
  const m2 = readManifest(total.store);
  m2.encodedBytes += 1;
  writeManifest(total.store, m2);
  refused(total.store, "MANIFEST_INVALID");
  referenceRefuses(total.store);
});

test("the migration source head must be a prefix of the history; the marker must describe the manifest's migration", { skip: WIN_SKIP_ORACLE03 }, (t) => {
  const c = copy(t);
  const m = readManifest(c.store);
  m.migration.sourceHead = { ...m.migration.sourceHead, hash: `0x${"11".repeat(32)}` };
  writeManifest(c.store, m);
  refused(c.store, "SOURCE_PREFIX_MISMATCH");
  referenceRefuses(c.store);
  // Through the marker: the marker no longer agrees with the manifest (the reference checks this through its binding).
  refused(c.marker, "MIGRATION_MARKER_MISMATCH");
});

test("a changed segment byte, and a head that is not the replayed head, are refused", { skip: WIN_SKIP_ORACLE03 }, (t) => {
  const c = copy(t);
  const m = readManifest(c.store);
  const seg = join(c.store, "segments", `${m.segments[0].digest}.jsonl`);
  const bytes = readFileSync(seg); bytes[10] ^= 1; writeFileSync(seg, bytes);
  refused(c.store, "SEGMENT_CORRUPT");
  referenceRefuses(c.store);
  const h = copy(t);
  const m2 = readManifest(h.store);
  m2.head = { ...m2.head, canonicalTime: m2.head.canonicalTime + 1 };
  writeManifest(h.store, m2);
  refused(h.store, "HEAD_MISMATCH");
  referenceRefuses(h.store);
});

test("an event that is not canonically tagged is refused even with a matching digest (the segment rewritten, the manifest updated)", { skip: WIN_SKIP_ORACLE03 }, (t) => {
  const c = copy(t);
  const m = readManifest(c.store);
  const d = m.segments[0];
  const old = join(c.store, "segments", `${d.digest}.jsonl`);
  const lines = readFileSync(old, "utf8").split("\n");
  // The first event with a space inside its JSON: the same values, not the writer's exact encoding. (Key order is not a
  // defect: the tagged encoding keeps it, so reordered keys are another, canonical event.)
  lines[0] = lines[0].replace("[", "[ ");
  const bytes = Buffer.from(lines.join("\n"));
  const digest = createHash("sha256").update(bytes).digest("hex");
  // Owner-only, like the copy around it (under umask 002 the default would be 0664, which the reference refuses).
  writeFileSync(join(c.store, "segments", `${digest}.jsonl`), bytes, { mode: 0o600 });
  m.segments[0] = { ...d, digest, encodedBytes: bytes.length };
  m.encodedBytes += bytes.length - d.encodedBytes;
  writeManifest(c.store, m);
  refused(c.store, "ENCODING_INVALID");
  referenceRefuses(c.store);
});

test("reads are bounded and refuse special files: an oversized manifest, a symlinked manifest, a FIFO in place of the manifest", { skip: !POSIX && "POSIX" }, (t) => {
  const big = copy(t);
  writeFileSync(manifestPath(big.store), `${" ".repeat(1024 * 1024 + 1)}\n`);
  refused(big.store, "MANIFEST_LIMIT");
  const linked = copy(t);
  renameSync(manifestPath(linked.store), join(linked.dir, "elsewhere.json"));
  symlinkSync(join(linked.dir, "elsewhere.json"), manifestPath(linked.store));
  refused(linked.store, "FILE_INVALID");
  const fifo = copy(t);
  rmSync(manifestPath(fifo.store));
  assert.equal(spawnSync("mkfifo", [manifestPath(fifo.store)]).status, 0);
  const src = fileURLToPath(new URL("../src/continuity-directory.ts", import.meta.url));
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e",
    `const m = await import(${JSON.stringify(pathToFileURL(src).href)}); try { m.readContinuityDirectoryHistory(process.argv[1]); console.log("read"); } catch (e) { console.log(e.detail?.reason); }`, "--", fifo.store], { encoding: "utf8", timeout: 20_000 });
  assert.equal(r.signal, null, "a FIFO must not block the reader");
  assert.equal(r.stdout.trim(), "FILE_INVALID");
});

test("a store other users could change is read, never refused, and named in `exposed` (the reference refuses it)", { skip: !POSIX && "POSIX modes" }, (t) => {
  const c = copy(t);
  const clean = reader.readContinuityDirectoryHistory(c.store);
  assert.deepEqual(clean.exposed, [], "an owner-only store is not exposed");
  chmodSync(manifestPath(c.store), 0o664);
  chmodSync(join(c.store, "segments"), 0o777);
  const r = reader.readContinuityDirectoryHistory(c.marker);
  assert.deepEqual([r.head, r.events.length], [clean.head, clean.events.length], "the same history, read in full");
  assert.ok(r.exposed.some((p) => p.startsWith(manifestPath(c.store)) && p.endsWith("(group-writable)")), JSON.stringify(r.exposed));
  assert.ok(r.exposed.some((p) => p.startsWith(join(c.store, "segments")) && p.endsWith("(writable by other users)")), JSON.stringify(r.exposed));
  assert.equal(reader.CONTINUITY_EXPOSED_WARNING, "can be changed by other users on this machine; content checks passed; protect the files");
  assert.throws(() => reference.readSnapshot(c.store, true), (e) => e.code === "PATH_INVALID" || e.code === "FILE_INVALID", "the reference refuses it");
});

// MR-351 row 41 (continuity-directory.ts): two Windows differences of the reader, each against its own contrast. The
// win32 arm runs with process.platform reporting "win32" (natively on a Windows host); the POSIX arm with "linux".
async function asPlatform(value, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value });
  try { return await fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
test("MR-351 row 41: on Windows a POSIX migration source is still an absolute path, and no store path is reported exposed for its (synthetic) mode or a POSIX owner", async (t) => {
  const c = copy(t);
  const read = (platformName) => asPlatform(platformName, () => { try { return reader.readContinuityDirectoryHistory(c.store); } catch (error) { return error; } });
  // (a) The corpus stores were migrated on Linux: their manifest names a POSIX source. On Windows that path is not
  // absolute by Windows path rules (path.resolve gives it a drive), and the reader accepts the POSIX form too.
  const m = readManifest(c.store);
  assert.match(m.migration.source, /^\//, "guard: a POSIX source path");
  if (!POSIX) assert.notEqual((await import("node:path")).resolve(m.migration.source), m.migration.source, "guard: not absolute by Windows rules");
  const migrated = await read("win32");
  assert.equal(migrated.migrated, true, `win32: the store migrated on a POSIX host is read (${migrated.detail?.reason ?? "read"})`);
  // A relative source is refused everywhere (the check is live).
  writeManifest(c.store, { ...m, migration: { ...m.migration, source: "relative/store" } });
  assert.equal((await read("win32")).detail?.reason, "MANIFEST_INVALID");
  writeManifest(c.store, m);
  // (b) Group- and other-writable on a POSIX host; on a Windows host every writable file already reports 0666.
  chmodSync(manifestPath(c.store), 0o666);
  // On a Windows host node:path stays win32 whatever process.platform says, so the POSIX arm is given the migration's paths (its
  // source and configuration files) in the host's absolute form (its own absolute checks then pass) and the manifest is restored
  // for the win32 arm.
  if (!POSIX) { const { resolve } = await import("node:path"); writeManifest(c.store, { ...m, migration: { ...m.migration, source: resolve(m.migration.source), configurationFiles: m.migration.configurationFiles.map((f) => resolve(f)) } }); }
  const posix = await read("linux");
  if (!POSIX) writeManifest(c.store, m);
  assert.ok(posix.exposed?.some((p) => p.startsWith(manifestPath(c.store))), `contrast: the POSIX rule names the manifest: ${JSON.stringify(posix.exposed ?? posix.message)}`);
  const win = await read("win32");
  assert.deepEqual(win.exposed, [], "win32: nothing is exposed by its mode or owner (the ACL protects it)");
  assert.deepEqual([win.head, win.events.length], [posix.head, posix.events.length], "the same history, read in full");
});
