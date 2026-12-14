/**
 * The format-release table (src/format-releases.ts, docs/reference/format-releases.md): every label a reader checks has
 * an entry, generated from the code so a new label without one fails here; refusals name the label and the release
 * that reads it, or say the label is unknown; codes and verdicts are unchanged.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync, copyFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const fr = await import("../src/format-releases.ts");
const events = await import("../src/events.ts");
const store = await import("../src/store.ts");
const index = await import("../src/index.ts");

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const V1_HISTORY = join(ROOT, "conformance/v1/histories/handover-v1.jsonl");
const V2_HISTORY = join(ROOT, "conformance/v2/histories/budget-v2.json");
const FIRST = "1.0.0-rc.2 (first public release)";
const tableLabels = new Set(fr.FORMAT_RELEASES.map((e) => e.label));
const notRead = new Set(Object.keys(fr.FORMAT_LABELS_NOT_READ));

function* sourceFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) { if (!["node_modules", "dist", "test", "tests"].includes(entry.name)) yield* sourceFiles(path); }
    else if (/\.(ts|mjs)$/.test(entry.name) && !/\.d\.(ts|mts)$/.test(entry.name) && !/\.test\./.test(entry.name)) yield path;
  }
}
/** Every package that reads format labels: their sources, TypeScript and plain ES modules. */
const READER_ROOTS = ["packages/core/src", "packages/cli/src", "packages/witness/src", "packages/hooks/src", "packages/managed-agents/src", "packages/remote", "packages/remote-tools"];
const SOURCES = READER_ROOTS.flatMap((dir) => [...sourceFiles(join(ROOT, dir))]);
/** Every quoted `name/version` literal in the reader packages (a lower-case name, a slash, a version that starts with a digit). */
const LITERAL = /["'`]([a-z][a-z0-9-]*\/[0-9][0-9a-z.-]*)["'`]/g;
const literalsInCode = () => {
  const found = new Map();
  for (const file of SOURCES) {
    if (file.endsWith("format-releases.ts")) continue;
    for (const m of readFileSync(file, "utf8").matchAll(LITERAL)) if (!found.has(m[1])) found.set(m[1], file.slice(ROOT.length));
  }
  return found;
};

test("the table names this release and the first public one; every entry is well formed and listed once", () => {
  const core = JSON.parse(readFileSync(join(ROOT, "packages/core/package.json"), "utf8"));
  assert.equal(fr.IRONTRELLIS_RELEASE, core.version, "IRONTRELLIS_RELEASE follows packages/core/package.json");
  assert.equal(fr.FIRST_PUBLIC_RELEASE, "1.0.0-rc.2");
  assert.equal(tableLabels.size, fr.FORMAT_RELEASES.length, "a label is listed once");
  for (const e of fr.FORMAT_RELEASES) {
    assert.ok(e.readAs.length > 0 && e.firstRelease.length > 0, e.label);
    assert.equal(e.predatesPublicHistory, e.firstRelease === fr.FIRST_PUBLIC_RELEASE, e.label);
    assert.ok(!notRead.has(e.label), `${e.label} is both read and not read`);
  }
  // Every label here was already read by the first public commit (git log -S on this repository: commit 336bcd1), except
  // those below, which 1.0.0-rc.3 was the first to read (the version bump to 1.0.0-rc.3.1 wrote that release's version into
  // their entries; no label is new in 1.0.0-rc.3.1): the two renamed literals of version set 2.1 (SPEC §5.1.1), the
  // Continuity 0.3 directory store and its marker, and the Rekor v2 anchor receipt.
  // The witness recovery signer's version-2 witness entry is new in the release being prepared too.
  // So are the 2.3 override labels: the disposition event, the disposition log line and the log binding.
  // And the two 2.4 labels: the storage-generation event and the record-retention policy.
  // And the per-reader checkpoint pin cache (CHECKPOINT-READER-PINS-DESIGN-01).
  // Relay r4 section3.2/3.5 introduces these two exact labels in this release.
  // Experimental ordinary-memory report validation also checks its label in this release.
  // And the hooks' shared refusal bucket (the Coordinator's ruling 20261122T092627Z item 6: <history>.refusals.bucket).
  const NEW = new Set(["irontrellis-anchor-disclosure/1", "irontrellis-anchor-disclosure-entry/1", "irontrellis-anchor-receipt/1", "irontrellis-anchor-disclosure-superseded/1", "irontrellis-witness-disclosure/1", "irontrellis-witness-disclosure-entry/1", "irontrellis-pending-rotation/3", "irontrellis-pending-rotation/2", "irontrellis-memory/1", "irontrellis-witness-entry/2", "irontrellis-query-envelope/2", "irontrellis-remote-service-report-ack/1", "continuity-directory-history/1", "continuity-migrated-file/1", "irontrellis-rekor-v2-receipt/1", "irontrellis-cosign-prepared/1", "irontrellis-cosign-entry/1", "irontrellis-cosign-prepared/2", "irontrellis-cosign-entry/2", "irontrellis-refusal-accounting/1", "irontrellis-rate-count-pending/1", "irontrellis-override-disposition/1", "irontrellis-disposition-log/1", "irontrellis-disposition-binding/1", "irontrellis-storage-generation-event/1", "irontrellis-record-retention/1", "irontrellis-reader-pins/1", "irontrellis-relay-authorization/1", "irontrellis-relay-command/1", "irontrellis-refusal-bucket/1", "irontrellis-operator-record/1", "irontrellis-operator-state/1", "irontrellis-known-issues/1"]);
  // The witness side-file fix (WITNESS-STATE-FIX-DESIGN-02) adds the lock record and the recovery claim, first read by the release that
  // carries it, 1.0.0-rc.3.2 (the version bump itself is the release step's).
  const NEW_IN_RC32 = new Set(["irontrellis-witness-lock/2", "irontrellis-witness-recovery-claim/1"]);
  for (const e of fr.FORMAT_RELEASES) assert.equal(fr.releaseText(e), NEW_IN_RC32.has(e.label) ? "1.0.0-rc.3.2" : NEW.has(e.label) ? "1.0.0-rc.3" : FIRST, e.label);
  assert.equal(index.FORMAT_RELEASES, fr.FORMAT_RELEASES, "exported by the package entry point");
});

test("every genesis versions literal, signature scheme and store line format has an entry (generated from the code)", () => {
  const missing = [];
  const need = (label, where) => { if (!tableLabels.has(label)) missing.push(`${label} (${where})`); };
  for (const [name, table] of [["LEGACY_VERSIONS", events.LEGACY_VERSIONS], ["TRELLIS_VERSIONS", events.TRELLIS_VERSIONS], ["FORMAT2_VERSIONS", events.FORMAT2_VERSIONS], ["FORMAT2_4_VERSIONS", events.FORMAT2_4_VERSIONS]]) {
    for (const [key, label] of Object.entries(table)) need(label, `${name}.${key}`);
  }
  for (const scheme of events.SIGNATURE_SCHEMES) need(scheme, "SIGNATURE_SCHEMES");
  for (const format of [events.LEGACY_FORMAT, events.TRELLIS_FORMAT, events.TRELLIS2_FORMAT]) need(format, "history format");
  need(events.ROOT_RECOGNITION_POLICY, "ROOT_RECOGNITION_POLICY");
  for (const [format, label] of Object.entries(store.STORE_LINE_VERSIONS)) need(label, `STORE_LINE_VERSIONS[${format}]`);
  assert.deepEqual(missing, [], "labels a reader checks without a table entry");
});

test("every side-file label constant has an entry", async () => {
  const constants = {
    PINNED_HEAD_VERSION: store.PINNED_HEAD_VERSION, MIGRATED_MARKER_VERSION: store.MIGRATED_MARKER_VERSION,
    ...(await import("../src/signer.ts")), ...(await import("../src/snapshot.ts")), ...(await import("../src/witness-state.ts")),
    ...(await import("../src/migrate.ts")), ...(await import("../src/export-view.ts")), ...(await import("../src/adapter-storage.ts")),
    ...(await import("../src/rotation-pending.ts")), ...(await import("../src/refusal-spool.ts")), ...(await import("../src/custody/reference.ts")),
    ...(await import("../src/transparency/index.ts")),
  };
  const wanted = ["PINNED_HEAD_VERSION", "HEAD_ATTESTATION_VERSION", "HEAD_ATTESTATION_VERSION_2", "SNAPSHOT_VERSION", "WITNESS_STATE_VERSION", "MIGRATED_MARKER_VERSION",
    "MIGRATION_PLAN_VERSION", "EXPORT_VERSION", "TRANSFER_VERSION", "KEY_EVENT_BUNDLE_VERSION", "PENDING_ROTATION_VERSION", "REFUSAL_SPOOL_VERSION",
    "OWNER_KEY_VERSION", "OWNER_NEXT_KEY_VERSION", "OWNER_KEY_REF_VERSION", "OWNER_NEXT_KEY_REF_VERSION",
    "HEAD_STATEMENT_VERSION", "WITNESS_ENTRY_VERSION", "WITNESS_RECEIPT_VERSION", "LATEST_NOTE_VERSION"];
  for (const name of wanted) {
    assert.equal(typeof constants[name], "string", `${name} is exported`);
    assert.ok(tableLabels.has(constants[name]), `${name} (${constants[name]}) has a table entry`);
    assert.equal(fr.formatReleaseOf(constants[name]).kind === "side-file" || fr.formatReleaseOf(constants[name]).kind === "artifact", true, name);
  }
});

test("every label literal in the reader packages is in the table or listed as not read; neither list names a label the code lacks", () => {
  assert.ok(SOURCES.some((f) => f.split(sep).join("/").includes("packages/witness/src/")) && SOURCES.some((f) => f.endsWith(".mjs")), "the scan covers the witness and the .mjs packages");
  const found = literalsInCode();
  const unclassified = [...found].filter(([label]) => !tableLabels.has(label) && !notRead.has(label)).map(([label, file]) => `${label} (${file})`);
  assert.deepEqual(unclassified, [], "add each to FORMAT_RELEASES (a reader checks it) or FORMAT_LABELS_NOT_READ (with the reason)");
  const code = SOURCES.filter((f) => !f.endsWith("format-releases.ts")).map((f) => readFileSync(f, "utf8")).join("\n");
  // A label built through knownFormatLabel occurs as its name followed by a template part (`name/${…}`).
  const stale = [...tableLabels, ...notRead].filter((label) => !found.has(label) && !code.includes(`"${label}"`) && !code.includes(`${label.split("/")[0]}/\${`));
  assert.deepEqual(stale, [], "entries that no longer appear in the code");
  // The scan does catch a new label: a source with one more literal yields one unclassified label.
  const probe = `export const NEW_VERSION = "irontrellis-something-new/1";`;
  assert.deepEqual([...probe.matchAll(LITERAL)].map((m) => m[1]).filter((l) => !tableLabels.has(l) && !notRead.has(l)), ["irontrellis-something-new/1"]);
});

/**
 * Labels built from parts: a template literal whose text starts like a label and holds a `${…}` and a `/`, or a quoted
 * fragment (`"irontrellis-x"`, `"/9"`) joined with `+`, on a single line. Each must be the direct argument of
 * knownFormatLabel( or start with a template listed in FORMAT_LABELS_CONSTRUCTED. Comment lines are skipped. These are
 * the forms format-releases.ts and docs/reference/format-releases.md describe, and no more.
 */
const TEMPLATE = /`((?:irontrellis|continuity)-[^`\n]*\$\{[^`\n]*)`/g;
const CONCAT = /["'](?:irontrellis|continuity)-[a-z0-9-]*\/?["']\s*\+|\+\s*["']\/[0-9][^"']*["']/g;
const constructedIn = (text, file) => {
  const out = [];
  text.split("\n").forEach((line, n) => {
    if (/^\s*(\/\/|\*)/.test(line)) return;
    // Only the direct argument of knownFormatLabel is exempt, not the rest of its line.
    const checked = (m) => /knownFormatLabel\(\s*$/.test(line.slice(0, m.index));
    for (const m of line.matchAll(TEMPLATE)) if (m[1].includes("/") && !checked(m) && !Object.keys(fr.FORMAT_LABELS_CONSTRUCTED).some((t) => m[1].startsWith(t))) out.push(`${file}:${n + 1}: \`${m[1]}\``);
    for (const m of line.matchAll(CONCAT)) if (!checked(m)) out.push(`${file}:${n + 1}: ${m[0]}`);
  });
  return out;
};

test("every label built from parts in the reader packages goes through knownFormatLabel or is listed with its reason", () => {
  const found = SOURCES.filter((f) => !f.endsWith("format-releases.ts")).flatMap((f) => constructedIn(readFileSync(f, "utf8"), f.slice(ROOT.length)));
  assert.deepEqual(found, [], "define a built label a reader compares through knownFormatLabel (it needs a table entry), or list it in FORMAT_LABELS_CONSTRUCTED");
  // Every listed template still occurs in the code.
  const code = SOURCES.map((f) => readFileSync(f, "utf8")).join("\n");
  for (const template of Object.keys(fr.FORMAT_LABELS_CONSTRUCTED)) assert.ok(code.includes(`\`${template}`), `${template} no longer occurs`);
  // The detector catches the forms the scan of literals cannot: a template and a concatenation, in a witness file too.
  assert.equal(constructedIn('const V = `irontrellis-constructed/${n}`;', "probe").length, 1);
  assert.ok(constructedIn('const V = "irontrellis-constructed" + "/9";', "probe").length >= 1);
  assert.equal(constructedIn('const V = knownFormatLabel(`irontrellis-constructed/${n}`);', "probe").length, 0);
  assert.equal(constructedIn('const V = knownFormatLabel("irontrellis-constructed/" + n);', "probe").length, 0);
  // A second built label on a knownFormatLabel line is still found (an earlier edition skipped the whole line).
  assert.equal(constructedIn('const V = knownFormatLabel(`irontrellis-a/${n}`), W = `irontrellis-b/${n}`;', "probe").length, 1);
  // Outside the scan, as the module and the page say: a template over several lines, a prefix held in a variable.
  assert.equal(constructedIn('const V = `irontrellis-split\n/${n}`;', "probe").length, 0);
  assert.equal(constructedIn('const V = `${prefix}-event/${n}`;', "probe").length, 0);
  // The literal scan catches a quoted label in a witness source (an earlier edition scanned Core and the CLI only).
  assert.deepEqual([...'export const W = "irontrellis-witness-missing/9";'.matchAll(LITERAL)].map((m) => m[1]), ["irontrellis-witness-missing/9"]);
});

test("knownFormatLabel returns a label the table has and throws for one it lacks; formatLabelNote refuses an expected label it lacks", () => {
  assert.equal(fr.knownFormatLabel("irontrellis-event/2"), "irontrellis-event/2");
  assert.throws(() => fr.knownFormatLabel("irontrellis-constructed/9"), /has no entry in FORMAT_RELEASES/);
  assert.throws(() => fr.formatLabelNote("irontrellis-event/1", "irontrellis-constructed/9"), /expected label "irontrellis-constructed\/9" has no entry/);
  assert.equal(index.knownFormatLabel, fr.knownFormatLabel, "exported by the package entry point");
});

test("a label is echoed only when it fits the bounded grammar; anything else keeps the generic refusal with no formatLabel", () => {
  const expected = "irontrellis-portable-file-store/1";
  for (const bad of ["x".repeat(97), `irontrellis-${"a".repeat(84)}/1`, "irontrellis-event/1\u0007", "irontrellis-event/1\nforged line", "Irontrellis-Event/1", "irontrellis event/1", "irontrellis-event/1 ", "", "ìrontrellis-event/1"]) {
    assert.equal(fr.isEchoableFormatLabel(bad), false, JSON.stringify(bad));
    assert.equal(fr.formatLabelNote(bad, expected), undefined, JSON.stringify(bad));
    assert.equal(fr.formatLabelMessage(bad, expected), undefined, JSON.stringify(bad));
  }
  // At the limit, and unknown but well formed: echoed, as not known to this release.
  const long = `irontrellis-${"a".repeat(82)}/1`;
  assert.equal(Buffer.byteLength(long), 96);
  assert.equal(fr.formatLabelNote(long, expected).known, false);
  const wellFormed = fr.formatLabelNote("irontrellis-portable-file-store/3", expected);
  assert.deepEqual([wellFormed.label, wellFormed.known], ["irontrellis-portable-file-store/3", false]);
  // End to end: a store line whose version has a control character is refused as before, with no formatLabel detail.
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-format-label-bound-")));
  try {
    const lines = readFileSync(V1_HISTORY, "utf8").split("\n");
    const path = join(dir, "h.jsonl");
    writeFileSync(path, [lines[0].replace('"irontrellis-portable-file-store/1"', JSON.stringify("irontrellis-portable-file-store/1\u001b[2J")), ...lines.slice(1)].join("\n"));
    const error = refused(() => store.openHistoryStore(path, { acceptRollback: true }).state(), "INVALID_HISTORY");
    assert.equal(error.detail?.formatLabel, undefined, "nothing from the file in detail.formatLabel");
    assert.ok(!error.message.includes("needs IronTrellis") && !error.message.includes("not known to this release"), error.message);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("the message: a known label names the release that reads it; an unknown label may come from a newer release", () => {
  assert.equal(fr.formatLabelNote("irontrellis-event/1", "irontrellis-event/1"), undefined, "the expected label is not refused");
  assert.equal(fr.formatLabelNote(undefined, "irontrellis-event/1"), undefined, "a missing label is not a label problem");
  const known = fr.formatLabelNote("continuity-portable-file-store/0.2", "irontrellis-portable-file-store/1");
  assert.deepEqual({ ...known }, {
    label: "continuity-portable-file-store/0.2", expected: ["irontrellis-portable-file-store/1"], known: true, firstRelease: "1.0.0-rc.2", predatesPublicHistory: true,
    readAs: "the record version of a legacy history file's lines",
  });
  assert.equal(fr.formatLabelSentence(known), `format label "continuity-portable-file-store/0.2": this history needs IronTrellis ${FIRST} or later, which reads it as the record version of a legacy history file's lines; it is not accepted here (expected "irontrellis-portable-file-store/1")`);
  const both = ["irontrellis-portable-file-store/1", "irontrellis-portable-file-store/2"];
  const unknown = fr.formatLabelNote("irontrellis-portable-file-store/3", both);
  assert.deepEqual({ ...unknown }, { label: "irontrellis-portable-file-store/3", expected: both, known: false });
  assert.equal(fr.formatLabelSentence(unknown), `format label "irontrellis-portable-file-store/3" is not known to this release (IronTrellis ${fr.IRONTRELLIS_RELEASE}); it may come from a newer IronTrellis (expected "irontrellis-portable-file-store/1" or "irontrellis-portable-file-store/2")`);
});

const v1Genesis = () => JSON.parse(readFileSync(V1_HISTORY, "utf8").split("\n")[0]).event;
const withVersions = (patch) => { const g = v1Genesis(); g.data.versions = { ...g.data.versions, ...patch }; return g; };

test("genesis: a known-old (legacy) label in a format-1 genesis keeps UNSUPPORTED_VERSION and names the release that reads it", () => {
  assert.equal(events.validateEvent(v1Genesis(), events.TRELLIS_FORMAT, 0).ok, true, "the fixture genesis is valid");
  const result = events.validateEvent(withVersions({ receiptSchemaVersion: "continuity-receipt/0.2" }), events.TRELLIS_FORMAT, 0);
  assert.equal(result.code, "UNSUPPORTED_VERSION");
  assert.match(result.reason, /^\$\.data\.versions\.receiptSchemaVersion: continuity-receipt\/0\.2; /, "the path and value come first, as before");
  assert.ok(result.reason.includes(`this history needs IronTrellis ${FIRST} or later, which reads it as versions.receiptSchemaVersion of a legacy genesis`), result.reason);
  assert.ok(result.reason.endsWith(`(expected "irontrellis-receipt/1")`), result.reason);
});

test("genesis: a format-2 label from the table in a format-1 genesis, and a signature scheme", () => {
  const result = events.validateEvent(withVersions({ runtimeAuthorizationVersion: "irontrellis-runtime-authorization/2" }), events.TRELLIS_FORMAT, 0);
  assert.equal(result.code, "UNSUPPORTED_VERSION");
  assert.ok(result.reason.includes(`"irontrellis-runtime-authorization/2": this history needs IronTrellis ${FIRST} or later, which reads it as versions.runtimeAuthorizationVersion of a format-2 genesis`), result.reason);
  const scheme = events.validateEvent(withVersions({ signatureScheme: "rsa-pss" }), events.TRELLIS_FORMAT, 0);
  assert.equal(scheme.code, "UNSUPPORTED_VERSION");
  assert.ok(scheme.reason.includes(`"rsa-pss" is not known to this release (IronTrellis ${fr.IRONTRELLIS_RELEASE}); it may come from a newer IronTrellis (expected "eip191-personal-sign-keccak256" or "ed25519")`), scheme.reason);
});

test("genesis: an unknown event format keeps its code (UNSUPPORTED_VERSION in formats 1 and legacy, UNSUPPORTED_EVENT_SCHEMA in format 2) and may come from a newer release", () => {
  const genesis = JSON.parse(readFileSync(V2_HISTORY, "utf8"))[0];
  assert.equal(events.validateEvent(genesis, events.TRELLIS2_FORMAT, 0).ok, true, "the fixture genesis is valid");
  genesis.data.versions.eventSchemaVersion = "irontrellis-event/3";
  for (const [format, code] of [[events.TRELLIS_FORMAT, "UNSUPPORTED_VERSION"], [events.LEGACY_FORMAT, "UNSUPPORTED_VERSION"], [events.TRELLIS2_FORMAT, "UNSUPPORTED_EVENT_SCHEMA"]]) {
    const result = events.validateEvent(genesis, format, 0);
    assert.equal(result.code, code, format);
    assert.match(result.reason, /^\$\.data\.versions\.eventSchemaVersion: irontrellis-event\/3/);
    assert.ok(result.reason.includes(`format label "irontrellis-event/3" is not known to this release (IronTrellis ${fr.IRONTRELLIS_RELEASE}); it may come from a newer IronTrellis`), `${format}: ${result.reason}`);
  }
});

const scratch = () => realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-format-releases-"))));
const refused = (fn, code) => {
  try { fn(); } catch (error) { assert.equal(error.code, code, error.message); return error; }
  assert.fail(`expected ${code}`);
};

test("store lines: an unknown store format and a known label on a later line keep INVALID_HISTORY, with detail.formatLabel", () => {
  const dir = scratch();
  try {
    const lines = readFileSync(V1_HISTORY, "utf8").split("\n");
    const path = join(dir, "h.jsonl");
    writeFileSync(path, [lines[0].replace('"irontrellis-portable-file-store/1"', '"irontrellis-portable-file-store/3"'), ...lines.slice(1)].join("\n"));
    const unknown = refused(() => store.openHistoryStore(path, { acceptRollback: true }).state(), "INVALID_HISTORY");
    assert.ok(unknown.message.startsWith("unknown store format irontrellis-portable-file-store/3: "), unknown.message);
    assert.ok(unknown.message.includes(`is not known to this release (IronTrellis ${fr.IRONTRELLIS_RELEASE}); it may come from a newer IronTrellis`), unknown.message);
    assert.equal(unknown.detail.formatLabel.known, false);
    // A legacy (known-old) line version on line 2 of a format-1 file.
    writeFileSync(path, [lines[0], lines[1].replace('"irontrellis-portable-file-store/1"', '"continuity-portable-file-store/0.2"'), ...lines.slice(2)].join("\n"));
    const old = refused(() => store.openHistoryStore(path, { acceptRollback: true }).state(), "INVALID_HISTORY");
    assert.ok(old.message.includes("unexpected record version continuity-portable-file-store/0.2: "), old.message);
    assert.ok(old.message.includes(`this history needs IronTrellis ${FIRST} or later`), old.message);
    assert.equal(old.detail.position, 1, "the position stays in the detail");
    assert.equal(old.detail.formatLabel.firstRelease, "1.0.0-rc.2");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("side files: pin, witness state, migration marker, export view, key-event bundle and key reference name the label; codes stay", async () => {
  const dir = scratch();
  try {
    const path = join(dir, "h.jsonl");
    copyFileSync(V1_HISTORY, path);
    // The pin: a label from the table (the snapshot's), then an unknown one; both stay ROLLBACK_DETECTED / PIN_MALFORMED.
    writeFileSync(`${path}.head`, `${JSON.stringify({ version: "irontrellis-snapshot/2", hash: `0x${"00".repeat(32)}`, position: 0, canonicalTime: 0, recordHash: `0x${"00".repeat(32)}`, pinnedAt: 0 })}\n`);
    const pin = refused(() => store.openHistoryStore(path), "ROLLBACK_DETECTED");
    assert.equal(pin.detail.reason, "PIN_MALFORMED");
    assert.match(pin.message, /^pinned head file is malformed: /);
    assert.ok(pin.message.includes(`"irontrellis-snapshot/2": this history needs IronTrellis ${FIRST} or later, which reads it as the format-2 state snapshot`), pin.message);
    assert.equal(pin.detail.formatLabel.known, true);
    writeFileSync(`${path}.head`, "{not json");
    const garbled = refused(() => store.openHistoryStore(path), "ROLLBACK_DETECTED");
    assert.equal(garbled.message, `pinned head file is malformed: ${path}.head`, "a pin that is not a record keeps its message");
    assert.equal(garbled.detail.formatLabel, undefined);
    rmSync(`${path}.head`);

    const { readWitnessState } = await import("../src/witness-state.ts");
    writeFileSync(join(dir, "w.json"), JSON.stringify({ version: "irontrellis-witness-state/2", witnesses: {}, pending: [] }));
    const witness = refused(() => readWitnessState(join(dir, "w.json")), "WITNESS_UNREADABLE");
    assert.ok(witness.message.includes(`unknown version: format label "irontrellis-witness-state/2" is not known to this release`), witness.message);

    writeFileSync(store.migratedMarkerPathFor(path), JSON.stringify({ version: "irontrellis-migrated/2" }));
    const marker = refused(() => store.readMigratedMarker(path), "MIGRATION_MARKER_INVALID");
    assert.ok(marker.message.includes("may come from a newer IronTrellis"), marker.message);
    assert.equal(marker.detail.formatLabel.label, "irontrellis-migrated/2");

    const { verifyExportView } = await import("../src/export-view.ts");
    const view = verifyExportView({ version: "irontrellis-export/3" });
    assert.equal(view.ok ?? view.verified ?? false, false);
    assert.ok(JSON.stringify(view).includes("may come from a newer IronTrellis"), JSON.stringify(view));

    const { validateKeyEventBundle } = await import("../src/transparency/bundle.ts");
    assert.ok(validateKeyEventBundle({ version: "irontrellis-pending-rotation/1" }).includes(`this bundle needs IronTrellis ${FIRST} or later, which reads it as the pending owner-key rotation record`));

    const { parseKeyReference } = await import("../src/custody/reference.ts");
    const reference = refused(() => parseKeyReference({ version: "irontrellis-owner-key-ref/9" }), "KEY_UNAVAILABLE");
    assert.equal(reference.detail.reason, "REFERENCE_INVALID");
    assert.ok(reference.message.includes("may come from a newer IronTrellis"), reference.message);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("docs/reference/format-releases.md is the table, generated (node scripts/generate-format-releases.mjs)", async () => {
  const { render, PAGE } = await import("../../../scripts/generate-format-releases.mjs");
  assert.ok(statSync(PAGE).isFile());
  assert.equal(readFileSync(PAGE, "utf8"), render(fr), "the page differs from the table: run node scripts/generate-format-releases.mjs");
  for (const label of [...tableLabels, ...notRead]) assert.ok(readFileSync(PAGE, "utf8").includes(`\`${label}\``), label);
});
