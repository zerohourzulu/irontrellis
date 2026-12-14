// f25 (SPEC-F25-02 tests 56 and 57): the briefing's refusals are in the refusal tables, and the docs say what a briefing is.
// Test 56: BRIEFING_NOT_ACKNOWLEDGED and OPERATOR_STORE_NOT_INITIALIZED, with their subreasons, are in
// scripts/refusal-registry.json, in the generated docs/reference/REFUSALS.md, in the irontrellis command's rows and in Core's
// shipped rows data, and each (code, subreason) rendered through the command's real output step passes f22's judgments a-e.
// CONTRAST: a scratch registry without their rows makes the refusal scan fail on the tree's own sites, naming both codes; and
// tables without their rows give a page that differs from REFUSALS.md (the generator's --check fails).
// Test 57: the docs carry the tamper limits in substance, never call the operator records, the acknowledgement, the cursor or
// a failed check a security control, an audit log, proof, tamper-evident or reliable, KNOWN-ISSUES 103 has its "Partly
// resolved" paragraph, and the REFUSALS page says the Python verifier is outside the store.
// CONTRAST: a scratch page saying "tamper-evident briefing", and one saying "a failed check is reliable", each make the check
// fail; so do the docs without the 103 paragraph or without the sentence on what a failed check means.
// IRONTRELLIS_HOME is a temporary folder for this process (the output step records refusals there). Build first.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";

process.env.IRONTRELLIS_HOME = tracked(mkdtempSync(join(tmpdir(), "it-f25-docs-home-")));
const here = fileURLToPath(new URL(".", import.meta.url));
const ROOT = resolve(here, "../../..");
const read = (p) => readFileSync(join(ROOT, p), "utf8");
const { writeCliError } = await import("../dist/error-output.js");
const { style } = await import("../dist/output.js");
const { CliError } = await import("../dist/history.js");
const { CLI_MESSAGE_ROWS } = await import("../dist/messages.js");

const F25 = Object.freeze({
  // MR-436: WINDOWS_RECORDS_NOT_SET_UP (F-A) and NOT_ON_WINDOWS (U2) are Windows's own plain refusals.
  // MR-480 (c): STATE_UNREADABLE: the operator state could not be loaded, so today's count of marks is unknown (the daily cap).
  BRIEFING_NOT_ACKNOWLEDGED: ["DAILY_LIMIT", "HISTORY_UNREADABLE", "NOTHING_SHOWN", "STATE_UNREADABLE", "STORE_NOT_PRIVATE", "STORE_NOT_WRITABLE", "STORE_NOT_YOURS", "WINDOWS_RECORDS_NOT_SET_UP"],
  OPERATOR_STORE_NOT_INITIALIZED: ["ALREADY_PRESENT", "GROUP_NOT_FOUND", "GROUP_REQUIRED", "NOT_ON_WINDOWS", "NOT_ROOT", "PATH_NOT_SAFE"],
});
const COMMAND = { BRIEFING_NOT_ACKNOWLEDGED: ["brief", "--ack"], OPERATOR_STORE_NOT_INITIALIZED: ["operator-store", "init", "--shared", "--group", "staff"] };
const CANARY_PATH = "/cases/x/f25-canary-folder";
const INIT_STEP = "sudo irontrellis operator-store init --shared --group <group>";

const render = (error, argv, json) => {
  let stdout = "", stderr = "";
  const exit = writeCliError(error, { argv, style: style({ isTTY: false, env: {} }, false), json, io: { stdout: (t) => { stdout += t; }, stderr: (t) => { stderr += t; } },
    commandName: (a) => (a[0] === "operator-store" ? a[0] + " " + a[1] : a[0]) });
  if (json) {
    const e = JSON.parse(stdout).error;
    return { exit, code: e.code, errorReason: e.errorReason ?? e.context?.reason, nextStep: e.nextStep, explanation: e.message, text: JSON.stringify({ ...e, context: undefined, fields: undefined }) };
  }
  const m = /^error: (\S+)(?: \[([A-Z][A-Z0-9_]*)\])? — (.*)$/m.exec(stderr);
  return { exit, code: m?.[1], errorReason: m?.[2], explanation: m?.[3], nextStep: /^\s*Next: (.+)$/m.exec(stderr)?.[1], text: stderr.split("\n").filter((l) => !/^ {2}[a-zA-Z]+: ".*"$/.test(l)).join("\n"), raw: stderr };
};

test("test 56: both codes and their subreasons are in the registry, the generated page, the command's rows and Core's shipped rows", async () => {
  const registry = JSON.parse(read("scripts/refusal-registry.json"));
  for (const [code, reasons] of Object.entries(F25)) {
    assert.deepEqual(registry.pairs.cli[code], reasons, code + " in scripts/refusal-registry.json");
    const row = CLI_MESSAGE_ROWS[code];
    assert.equal(row?.effect, "none", code + " row");
    assert.match(row.nextStep, /\birontrellis\b/, code + ": the next step is a command");
  }
  assert.ok(CLI_MESSAGE_ROWS.OPERATOR_STORE_NOT_INITIALIZED.nextStep.includes(INIT_STEP), "the exact command for an administrator");
  assert.match(CLI_MESSAGE_ROWS.BRIEFING_NOT_ACKNOWLEDGED.sentence, /Nothing was recorded\./);
  const page = read("docs/reference/REFUSALS.md");
  for (const [code, reasons] of Object.entries(F25)) {
    assert.ok(page.includes("| `" + code + "` | " + CLI_MESSAGE_ROWS[code].sentence.replaceAll("|", "\\|")), code + " has its row on the page");
    assert.ok(page.includes("| `" + code + "` | " + reasons.map((r) => "`" + r + "`").join(", ") + " |"), code + " has its subreasons on the page");
  }
  const rows = await import(pathToFileURL(join(ROOT, "packages/core/dist/refusal-rows-data.js")).href);
  for (const code of Object.keys(F25)) {
    assert.deepEqual(rows.REFUSAL_ROWS[code], { meaning: CLI_MESSAGE_ROWS[code].sentence, next: CLI_MESSAGE_ROWS[code].nextStep, effect: rows.EFFECT_SENTENCES.none }, code + " in Core's rows data");
    assert.ok(rows.REFUSAL_CODES.includes(code), code + " in REFUSAL_CODES");
  }
  // The data file is what the generator writes (node scripts/generate-refusals.mjs --check).
  const { tables, renderRowsData, render: renderPage } = await import(pathToFileURL(join(ROOT, "scripts/generate-refusals.mjs")).href);
  const t = await tables();
  assert.equal(read("packages/core/src/refusal-rows-data.ts"), renderRowsData(t), "the rows data differs: run node scripts/generate-refusals.mjs");
  assert.equal(page, renderPage(t) + "\n", "the page differs: run node scripts/generate-refusals.mjs");
});

test("test 56: each code and subreason, through the irontrellis command's output step (text and --json), passes f22's judgments a-e", () => {
  for (const [code, reasons] of Object.entries(F25)) for (const reason of reasons) for (const json of [false, true]) {
    const at = code + " [" + reason + "]" + (json ? " --json" : "");
    const r = render(new CliError(code, undefined, { reason, folder: CANARY_PATH }), COMMAND[code], json);
    assert.equal(r.exit, 1, at + ": exit");
    assert.equal(r.code, code, at + ": (a) the code");
    assert.equal(r.errorReason, reason, at + ": (b) the subreason");
    assert.ok(typeof r.nextStep === "string" && /\birontrellis\b/.test(r.nextStep), at + ": (c) a next step that is a command");
    assert.match(r.text, /\b[Nn]othing was (recorded|created|changed)\b/, at + ": (d) the effect sentence");
    assert.doesNotMatch(r.text, /\b(some files may have been written|may have)\b/i, at + ": (d) no other effect");
    assert.ok(!r.text.includes(CANARY_PATH) && !/\n\s+at\s/.test(r.text) && !/^[A-Z][A-Z0-9_]{2,}: /.test(r.explanation ?? ""), at + ": (e) no path, stack or code prefix");
    assert.ok((r.explanation ?? "").length > 20 && r.explanation !== code, at + ": (e) a sentence, not the bare code");
    if (reason === "NOT_ROOT" && !json) assert.ok(r.raw.includes(INIT_STEP), at + ": the exact command");
  }
});

test("test 56 CONTRAST: a scratch registry without their rows makes the scan fail, naming both codes; scratch tables give another page", { timeout: 600_000 }, async () => {
  const { scanRefusals, checkRegistry } = await import(pathToFileURL(join(ROOT, "scripts/refusal-scan.mjs")).href);
  const registry = JSON.parse(read("scripts/refusal-registry.json"));
  const { sites } = scanRefusals({ root: ROOT });
  for (const code of Object.keys(F25)) assert.ok(sites.some((s) => s.package === "cli" && (s.code === code || s.codeValues?.includes(code))), "the tree raises " + code + " (the command's own site)");
  const ours = (f) => Object.keys(F25).some((code) => f.includes(code));
  const scratch = structuredClone(registry);
  for (const code of Object.keys(F25)) delete scratch.pairs.cli[code];
  const findings = checkRegistry(sites, scratch).filter(ours);
  for (const code of Object.keys(F25)) assert.ok(findings.some((f) => f.includes("new refusal code " + code)), "the scan fails on " + code + ":\n" + findings.join("\n"));
  const { tables, render: renderPage } = await import(pathToFileURL(join(ROOT, "scripts/generate-refusals.mjs")).href);
  const t = await tables();
  const without = (o) => Object.fromEntries(Object.entries(o).filter(([c]) => !Object.hasOwn(F25, c)));
  assert.notEqual(renderPage({ ...t, cliRows: without(t.cliRows), pairs: { ...t.pairs, cli: without(t.pairs.cli) } }) + "\n", read("docs/reference/REFUSALS.md"));
  // The real registry: no finding names either code (each site raises a closed reason the registry lists).
  assert.deepEqual(checkRegistry(sites, registry).filter(ours), [], "the real registry lists every pair the tree raises for both codes");
});

// ---------------------------------------------------------------- test 57

/** The public pages a reader meets: docs/ (not the review, history, specification and Internet-Draft records), the READMEs, the changelog. */
function publicPages() {
  const out = new Map();
  const skip = /^docs\/(history|reviews|spec|ietf|legacy-semantics|examples)\//;
  const walk = (dir) => { for (const name of readdirSync(join(ROOT, dir))) { const p = dir + "/" + name; if (statSync(join(ROOT, p)).isDirectory()) { if (!skip.test(p + "/")) walk(p); } else if (p.endsWith(".md") && !skip.test(p)) out.set(p, read(p)); } };
  walk("docs");
  for (const name of readdirSync(join(ROOT, "packages"))) { try { out.set("packages/" + name + "/README.md", read("packages/" + name + "/README.md")); } catch { /* none */ } }
  for (const p of ["README.md", "CHANGELOG.md", "SECURITY.md"]) out.set(p, read(p));
  return out;
}
const SUBJECT = /\b(briefings?|operator[- ]records?|operator-record store|acknowledg(e)?ments?|marked (it |a briefing )?as seen|last head you marked|failed check|record of what you saw)\b|\bcursor\b(?!\s*[A-Z])/i;
const BANNED = /\b(security controls?|audit (log|trail)s?|proofs?|tamper[- ]evident|reliabl[ey]|reliability)\b/i;
const NEGATION = /\b(not|no|never|nor|cannot|can't|isn't|aren't|doesn't|without)\b/i;
/** Each sentence (or table cell) that names a briefing's records and calls them a control, an audit log, proof, tamper-evident or reliable. */
function bannedClaims(pages) {
  const found = [];
  for (const [path, text] of pages) for (const line of text.split("\n")) for (const sentence of line.split(/(?<=[.!?;:])\s+|\s\|\s/)) {
    if (SUBJECT.test(sentence) && BANNED.test(sentence) && !NEGATION.test(sentence)) found.push(path + ": " + sentence.trim().slice(0, 160));
  }
  return found;
}
const norm = (t) => t.replace(/[`*_]/g, "").replace(/\s+/g, " ").toLowerCase();
const LIMITS = ["advisory", "not signed", "an account can change the records it wrote", "either the history changed, or the record of what you saw did"];
/** What test 57 requires of the docs; empty when they meet it. */
function docsFindings(pages) {
  const out = [];
  for (const page of ["docs/reference/operator-briefings.md", "docs/OPERATOR.md"]) for (const phrase of LIMITS) if (!norm(pages.get(page) ?? "").includes(phrase)) out.push(page + " lacks \"" + phrase + "\"");
  for (const phrase of ["advisory", "not signed", "an account can change the records it wrote"]) if (!norm(pages.get("docs/SECURITY.md") ?? "").includes(phrase)) out.push("docs/SECURITY.md lacks \"" + phrase + "\"");
  const ki = pages.get("docs/records/KNOWN-ISSUES-r3.2.md") ?? "";
  const e103 = /^103\. \*\*[\s\S]*?(?=^\d+\. \*\*|^## )/m.exec(ki)?.[0] ?? "";
  if (!e103.includes("**Partly resolved in 1.0.0-rc.3.**") || !/Status: partly resolved in 1\.0\.0-rc\.3/.test(e103)) out.push("KNOWN-ISSUES 103 lacks its \"Partly resolved in 1.0.0-rc.3\" paragraph and status");
  const python = /## The Python verifier\n[\s\S]*?(?=\n## )/.exec(pages.get("docs/reference/REFUSALS.md") ?? "")?.[0] ?? "";
  if (!norm(python).includes("records no refusal for a briefing and is outside the operator-record store")) out.push("REFUSALS.md: the Python verifier's exclusion is missing");
  for (const claim of bannedClaims(pages)) out.push("a banned claim: " + claim);
  return out;
}

test("test 57: the docs state the limits in substance, call the records nothing they are not, and carry the 103 and Python sentences", () => {
  assert.deepEqual(docsFindings(publicPages()), []);
});

test("test 57 CONTRAST: a scratch page saying \"tamper-evident briefing\" or \"a failed check is reliable\" fails the check, as do the docs without 103's paragraph or the failed-check sentence", () => {
  const pages = publicPages();
  const withPage = (text) => new Map([...pages, ["docs/SCRATCH.md", text]]);
  const one = docsFindings(withPage("# Scratch\n\nRead the tamper-evident briefing before each shift.\n"));
  assert.ok(one.some((f) => f.includes("docs/SCRATCH.md: Read the tamper-evident briefing")), one.join("\n"));
  const two = docsFindings(withPage("# Scratch\n\nWhen a briefing's check fails, it is reliable: a failed check is reliable.\n"));
  assert.ok(two.some((f) => f.includes("docs/SCRATCH.md") && f.includes("a failed check is reliable")), two.join("\n"));
  const ki = pages.get("docs/records/KNOWN-ISSUES-r3.2.md");
  const no103 = docsFindings(new Map([...pages, ["docs/records/KNOWN-ISSUES-r3.2.md", ki.replace("**Partly resolved in 1.0.0-rc.3.** Every refusal the hook makes", "Every refusal the hook makes")]]));
  assert.ok(no103.some((f) => f.startsWith("KNOWN-ISSUES 103")), no103.join("\n"));
  const op = pages.get("docs/OPERATOR.md");
  const noLimit = docsFindings(new Map([...pages, ["docs/OPERATOR.md", op.replace("either the history changed, or the record of what you saw did", "the history may have changed")]]));
  assert.deepEqual(noLimit, ["docs/OPERATOR.md lacks \"either the history changed, or the record of what you saw did\""]);
});
