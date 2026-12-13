// f25 (SPEC-F25-02 section 14, test 55): the known-issues list as data. packages/cli/known-issues.json is generated from
// docs/records/KNOWN-ISSUES-r3.md by scripts/generate-known-issues.mjs; its ids, titles and statuses must equal the document's
// (read here by a second, independent reading), every status is one of the four, `irontrellis brief --known-issues` lists the
// open ones, and after an acknowledgement a list with one more entry shows that entry as new.
// CONTRAST (the spec's): a scratch document with one added entry makes the parity check fail, naming the entry; a scratch
// document with an entry whose status does not read as one of the four makes the generator refuse, naming it.
// Every CLI run here has IRONTRELLIS_HOME in a temporary folder. Build first (pnpm -r build).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const ROOT = resolve(here, "../../..");
const BIN = resolve(here, "../bin/irontrellis.mjs");
const KI_HOOK = resolve(here, "support/f25-ki-hook.mjs");
const DOC = join(ROOT, "docs/records/KNOWN-ISSUES-r3.md");
const JSON_FILE = resolve(here, "../known-issues.json");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const gen = await import(pathToFileURL(join(ROOT, "scripts/generate-known-issues.mjs")).href);
const STATUSES = ["open", "by-design", "partly-resolved", "resolved"];

/** The document's entries, read independently of the generator: id -> {title, status} (status null when it does not read). */
function documentEntries(text) {
  const out = new Map();
  let id, section = "";
  for (const line of text.split("\n")) {
    if (/^#{1,6} /.test(line)) { section = line; id = undefined; continue; }
    const m = /^(\d+)\. \*\*(.+?)\*\*/.exec(line);
    if (m !== null && section !== "## Changes since the previous list") {
      id = Number(m[1]);
      assert.ok(!out.has(id), "entry " + id + " is numbered twice in the document");
      out.set(id, { title: m[2], text: line });
      continue;
    }
    if (id !== undefined) out.get(id).text += "\n" + line;
  }
  const words = [["partly resolved", "partly-resolved"], ["by design", "by-design"], ["resolved", "resolved"], ["open", "open"]];
  for (const e of out.values()) {
    const parts = e.text.split("Status: ");
    const last = parts.length > 1 ? parts.at(-1).toLowerCase() : "";
    e.status = words.find(([w]) => last.startsWith(w) && !/[a-z]/.test(last.charAt(w.length)))?.[1] ?? null;
    delete e.text;
  }
  return out;
}

/** Every difference between a known-issues.json text and a document's text (empty when they agree). */
function parity(jsonText, docText) {
  const data = JSON.parse(jsonText), doc = documentEntries(docText), diffs = [];
  if (data.version !== "irontrellis-known-issues/1") diffs.push("version " + data.version);
  const release = /^# Known issues: IronTrellis (\S+)/.exec(docText)?.[1];
  if (data.release !== release) diffs.push("release " + data.release + " != " + release);
  const sha = createHash("sha256").update(docText, "utf8").digest("hex");
  if (data.source?.sha256 !== sha) diffs.push("source.sha256 is not the document's");
  const inJson = new Map(data.entries.map((e) => [e.id, e]));
  for (const [id, e] of doc) {
    const j = inJson.get(id);
    if (j === undefined) { diffs.push("entry " + id + " is in the document, not in the file"); continue; }
    if (j.title !== e.title) diffs.push("entry " + id + " title differs");
    if (j.status !== e.status) diffs.push("entry " + id + " status " + j.status + " != " + e.status);
  }
  for (const id of inJson.keys()) if (!doc.has(id)) diffs.push("entry " + id + " is in the file, not in the document");
  for (const e of data.entries) if (!STATUSES.includes(e.status)) diffs.push("entry " + e.id + " status " + e.status + " is not one of the four");
  return diffs;
}

/** The document with one entry added at the end of its last numbered section. */
const withEntry = (text, entry) => text.replace("\n## Changes since the previous list\n", () => "\n" + entry + "\n\n## Changes since the previous list\n");

test("test 55: known-issues.json has the document's ids, titles and statuses; every status is one of four; it is the generator's output", () => {
  const doc = readFileSync(DOC, "utf8"), json = readFileSync(JSON_FILE, "utf8");
  assert.deepEqual(parity(json, doc), []);
  assert.equal(json, gen.renderKnownIssues(doc), "known-issues.json differs from the document: run node scripts/generate-known-issues.mjs");
  const data = JSON.parse(json);
  assert.ok(data.entries.length >= 100, "entries: " + data.entries.length);
  for (const e of data.entries) assert.ok(STATUSES.includes(e.status), e.id + " " + e.status);
  // MR-525 (the Coordinator's ruling for 1.0.0-rc.3.1): the list may name this package's version OR the release it fixes, and
  // only that pair. For a fix release x.y.z-rc.N.M the release it fixes is x.y.z-rc.N, as check-coherence's RC_VERSIONS reads it;
  // any other version has no such release, so only its own version passes. 1.0.0-rc.3.1 ships 1.0.0-rc.3's frozen record
  // (docs/records/KNOWN-ISSUES-r3.md, its title naming 1.0.0-rc.3), supplemented by the CHANGELOG's known limits. The
  // rc.3.2 known-issues record replaces this: then the list names its own release again.
  const version = JSON.parse(readFileSync(resolve(here, "../package.json"), "utf8")).version;
  const fixes = version.replace(/^(\d+\.\d+\.\d+-rc\.\d+)\.\d+$/, "$1");
  assert.ok(data.release === version || (fixes !== version && data.release === fixes),
    "the list is this release's, or the one it fixes: release " + data.release + ", package " + version + (fixes !== version ? " (fixes " + fixes + ")" : ""));
  assert.ok(JSON.parse(readFileSync(resolve(here, "../package.json"), "utf8")).files.includes("known-issues.json"), "the package ships the list");
  // "Read these first": the entries the table names, each with the closed tag of its row.
  assert.deepEqual(data.entries.filter((e) => e.audience.includes("hook")).map((e) => e.id), [61, 103, 106, 114]);
  for (const e of data.entries) assert.equal(e.readFirst, e.audience.length > 0, "entry " + e.id);
});

test("test 55 CONTRAST: a scratch document with one added entry fails the parity check, and one whose status does not read is refused", () => {
  const doc = readFileSync(DOC, "utf8"), json = readFileSync(JSON_FILE, "utf8");
  const scratch = withEntry(doc, "998. **A scratch entry for the parity contrast.** It is not a real issue. Status: open.");
  const diffs = parity(json, scratch);
  assert.ok(diffs.includes("entry 998 is in the document, not in the file"), diffs.join("\n"));
  assert.notEqual(json, gen.renderKnownIssues(scratch), "the generator's --check would fail on the scratch document");
  // The generated file for the scratch document carries the entry, so the check is about content, not about the file name.
  assert.deepEqual(JSON.parse(gen.renderKnownIssues(scratch)).entries.find((e) => e.id === 998), { id: 998, title: "A scratch entry for the parity contrast.", status: "open", readFirst: false, audience: [] });
  const unread = withEntry(doc, "999. **A scratch entry whose status does not read.** Status: documented.");
  assert.throws(() => gen.renderKnownIssues(unread), (error) => error.problems.some((p) => /entry 999 has no status that reads as open, by design, partly resolved or resolved/.test(p)));
  const twice = withEntry(doc, "103. **A second entry 103.** Status: open.");
  assert.throws(() => gen.renderKnownIssues(twice), (error) => error.problems.some((p) => /entry 103 is numbered twice/.test(p)));
});

// ---------------------------------------------------------------- the command

const home = () => tracked(mkdtempSync(join(tmpdir(), "it-f25-ki-home-")));
const run = (args, env, hook = false) => {
  const r = spawnSyncBounded(process.execPath, [...(hook ? ["--import", pathToFileURL(KI_HOOK).href] : []), BIN, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", ...env } }, 60_000);
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
};
const json = (r) => { try { return JSON.parse(r.stdout); } catch (error) { assert.fail("not one JSON document (" + error.message + "):\n" + r.stdout + "\n" + r.stderr); } };

test("test 55: irontrellis brief --known-issues lists exactly the open and partly resolved entries, by number and title", () => {
  const data = JSON.parse(readFileSync(JSON_FILE, "utf8"));
  const open = data.entries.filter((e) => e.status === "open" || e.status === "partly-resolved");
  const env = { IRONTRELLIS_HOME: home() };
  const asJson = run(["brief", "--known-issues", "--json"], env);
  assert.equal(asJson.code, 0, asJson.stdout + asJson.stderr);
  assert.deepEqual(json(asJson).open.map((e) => [e.id, e.title, e.status]), open.map((e) => [e.id, e.title, e.status]));
  const text = run(["brief", "--known-issues"], env);
  assert.equal(text.code, 0, text.stdout + text.stderr);
  for (const e of open) assert.ok(text.stdout.includes(e.id + "  " + e.title), "entry " + e.id + " is listed");
  for (const e of data.entries.filter((x) => x.status === "resolved" || x.status === "by-design")) assert.ok(!text.stdout.includes(e.id + "  " + e.title), "entry " + e.id + " (" + e.status + ") is not listed");
});

test("test 55: after an acknowledgement, a list with one more entry shows that entry as new (and the shipped list shows none)", () => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-f25-ki-"))), log = join(dir, "hook.log");
  const env = { IRONTRELLIS_HOME: home(), IRONTRELLIS_HISTORY: join(dir, "history.jsonl"), IT_F25_KI_LOG: log };
  const init = run(["init", "--owner", "operations", "--controller", "operator", "--json"], env);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  const ack = run(["brief", "--ack", "--json"], env, true);
  // MR-424 D2, MR-436 F-A, MR-439: on Windows the mark goes only to %ProgramData%\IronTrellis\operator-records (an administrator's
  // approval step makes the folder; the product's switch is its platform, operator-records.ts operatorPlatform()). The arm reads
  // which case the machine is in: ABSENT asserts the plain Windows refusal and stops; PRESENT expects the mark and goes on.
  if (process.platform === "win32") {
    const records = join(process.env.ProgramData ?? "C:\\ProgramData", "IronTrellis", "operator-records");
    const doctor = json(run(["doctor", "--json"], env));
    const codes = JSON.stringify(doctor.findings.map((f) => f.level + " " + f.code));
    if (!existsSync(records)) {
      assert.ok(doctor.findings.some((f) => f.code === "OPERATOR_RECORDS_FOLDER_MISSING"), "ABSENT: doctor says the folder does not exist yet: " + codes);
      assert.equal(ack.code, 1, "ABSENT: refused: " + ack.stdout + ack.stderr);
      const e = json(ack).error;
      assert.equal(e.code, "BRIEFING_NOT_ACKNOWLEDGED"); assert.equal(e.context.reason, "WINDOWS_RECORDS_NOT_SET_UP", e.message);
      assert.match(e.message, /%ProgramData%\\IronTrellis\\operator-records/); assert.match(e.message, /irontrellis windows approve-helper --history <path> --once/);
      assert.doesNotMatch(e.message, /disk is full|cannot be made/, "no POSIX wording on Windows");
      assert.equal(existsSync(records), false, "ABSENT: a standard account never makes the folder");
      return;
    }
    assert.ok(!doctor.findings.some((f) => f.code === "OPERATOR_RECORDS_FOLDER_MISSING"), "PRESENT: " + codes);
    assert.equal(ack.code, 0, "PRESENT: the mark is written: " + ack.stdout + ack.stderr + "\ndoctor: " + codes);
  }
  assert.equal(ack.code, 0, ack.stdout + ack.stderr);
  // The same list as at the acknowledgement: nothing is new (the contrast for "shows it as new").
  const same = run(["brief", "--json"], env, true);
  assert.equal(same.code, 0, same.stdout + same.stderr);
  assert.deepEqual(json(same).knownIssues.new, [], "nothing changed in the list");
  // One more open entry.
  const data = JSON.parse(readFileSync(JSON_FILE, "utf8"));
  const added = { id: 998, title: "A scratch known issue added after the acknowledgement.", status: "open", readFirst: false, audience: [] };
  const scratch = join(dir, "known-issues.json");
  writeFileSync(scratch, JSON.stringify({ ...data, entries: [...data.entries, added] }));
  const more = run(["brief", "--json"], { ...env, IT_F25_KI_FILE: scratch }, true);
  assert.equal(more.code, 0, more.stdout + more.stderr);
  assert.deepEqual(json(more).knownIssues.new.map((e) => e.id), [998]);
  assert.equal(json(more).knownIssues.new[0].title, added.title);
  assert.ok(readFileSync(log, "utf8").split("\n").filter((l) => l === "known-issues-file").length >= 3, "the instrument was applied in every briefing run");
});
