#!/usr/bin/env node
/**
 * The old-history gate: every release must still read the histories older releases wrote, with the same verdicts.
 *
 *   node conformance/history-corpus/run.mjs                       # check this build against the recorded verdicts (exit 1 on a regression)
 *   node conformance/history-corpus/run.mjs --matrix              # also print every entry × check
 *   node conformance/history-corpus/run.mjs --json                # the full report as JSON
 *   node conformance/history-corpus/run.mjs --filter rc.2/native  # only the entries whose id contains the text
 *   node conformance/history-corpus/run.mjs --allow-new           # do not fail on entries no release has recorded yet
 *   node conformance/history-corpus/run.mjs --record <label> --cli <bin> --core <dist/index.js>
 *                                                                 # observe with another build (the release that wrote a corpus)
 *                                                                 # and write expected/<label>.json; never overwrites
 *
 * What it reads (README.md has the rules):
 *  - ENTRIES.json: the corpus, one entry per old history, export view or Continuity 0.3 store, with the checks to run.
 *    Entries point at frozen files in place (the conformance suites, the reference packages) or under corpus/.
 *  - expected/*.json: what a release observed for each entry and check. A check's expectation is the one in the oldest
 *    expected file that has it: later releases must read the history exactly as the first release that recorded it did.
 *  - ACCEPTED-CHANGES.json: a deliberate verdict change (a security fix, a documented refusal), with its reason and the
 *    observation now accepted instead. Anything else that differs fails the gate.
 *
 * Every check runs on a fresh copy of the entry's files in a temporary directory, so nothing in the repository is
 * opened for writing. Notes (the `CODE: text` lines a verify or status prints) are compared too, but a changed note
 * list is reported as informational, not as a regression.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const HERE = fileURLToPath(new URL(".", import.meta.url));
export const ROOT = resolve(HERE, "..", "..");
const DEFAULT_CLI = join(ROOT, "packages/cli/bin/irontrellis.mjs");
const DEFAULT_CORE = join(ROOT, "packages/core/dist/index.js");
const READER = join(ROOT, "scripts/read-continuity-directory-history.mjs");

// ---------------------------------------------------------------- loading

export const loadEntries = (dir = HERE) => JSON.parse(readFileSync(join(dir, "ENTRIES.json"), "utf8")).entries;
export const loadAccepted = (dir = HERE) => JSON.parse(readFileSync(join(dir, "ACCEPTED-CHANGES.json"), "utf8")).changes;
/** The expected files, oldest first (by their `recordedAt` order number, then name). */
export function loadExpected(dir = HERE) {
  const expectedDir = join(dir, "expected");
  if (!existsSync(expectedDir)) return [];
  return readdirSync(expectedDir).filter((n) => n.endsWith(".json")).map((n) => ({ name: n, ...JSON.parse(readFileSync(join(expectedDir, n), "utf8")) }))
    .sort((a, b) => (a.order - b.order) || a.name.localeCompare(b.name));
}
/** The first recorded expectation for each entry and check: `{ [entryId]: { [check]: { observation, recordedWith } } }`. */
export function expectationsOf(expectedFiles) {
  const out = {};
  for (const file of expectedFiles) {
    for (const [id, checks] of Object.entries(file.observations)) {
      for (const [check, observation] of Object.entries(checks)) {
        out[id] ??= {};
        if (out[id][check] === undefined) out[id][check] = { observation, recordedWith: file.recordedWith };
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------- normalization

const sha256 = (text) => createHash("sha256").update(text).digest("hex");
/** Stable JSON: keys sorted, so a hash or a comparison does not depend on key order. */
export const stable = (value) => JSON.stringify(value, (_k, v) => (v !== null && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]])) : v));
const codeOf = (line) => (typeof line === "string" ? /^([A-Z][A-Z0-9_]*)(?::|$)/.exec(line)?.[1] ?? line : String(line));
const codes = (lines) => (Array.isArray(lines) ? lines.map(codeOf) : null);
const parse = (text) => { try { return JSON.parse(text); } catch { return undefined; } };
const head = (h) => (h && typeof h === "object" ? { hash: h.hash ?? null, position: h.position ?? null, canonicalTime: h.canonicalTime ?? null } : null);

/** One CLI run, reduced to what a reader's verdict is: exit status, error code, and the fields each check names. */
const NORMALIZE = {
  verify: (r, j) => ({ exit: r.exit, error: j?.error?.code ?? null, ok: j?.ok ?? null, failures: codes(j?.failures), notes: codes(j?.notes) }),
  status: (r, j) => ({
    exit: r.exit, error: j?.error?.code ?? null, format: j?.format ?? null, head: head(j?.head), eventCount: j?.eventCount ?? null,
    stateRoot: j?.stateRoot ?? null, projectionHead: j?.projectionHead ?? null, recordCount: j?.recordCount ?? null, readOnly: j?.readOnly ?? null,
    pinnedHeadStatus: j?.pinnedHeadStatus ?? null, anchorLogStatus: j?.anchorLogStatus ?? null, counts: j?.counts ?? null,
    ok: j?.ok ?? null, failures: codes(j?.failures), notes: codes(j?.notes),
  }),
  export: (r, j) => ({ exit: r.exit, error: j?.error?.code ?? null, events: Array.isArray(j) ? j.length : null, sha256: Array.isArray(j) ? sha256(stable(j)) : null }),
  answer: (r, j) => ({ exit: r.exit, error: j?.error?.code ?? null, answerSha256: j?.answer === undefined ? null : sha256(stable(j.answer)) }),
  authorize: (r, j) => ({ exit: r.exit, error: j?.error?.code ?? null, decision: j?.decision ?? null, code: j?.evidence?.code ?? j?.code ?? null, headPosition: j?.head?.position ?? null }),
  checkpoints: (r, j) => ({ exit: r.exit, error: j?.error?.code ?? null, ok: j?.ok ?? null, checkpoints: Array.isArray(j?.checkpoints) ? j.checkpoints.map((c) => ({ position: c.position, ok: c.ok })) : null }),
  migrateStatus: (r, j) => ({ exit: r.exit, error: j?.error?.code ?? null, kind: j?.kind ?? null, format: j?.format ?? null, head: head(j?.head), targetHead: head(j?.targetHead) }),
  exportVerify: (r, j) => ({ exit: r.exit, error: j?.error?.code ?? null, ok: j?.ok ?? null, code: j?.code ?? null, failures: codes(j?.failures) }),
  reader: (r, j) => ({ exit: r.exit, ok: j?.ok ?? null, code: j?.code ?? null, events: j?.events ?? null, replay: j?.replay?.status ?? null, head: head(j?.replay?.head ?? null) }),
};
/** Fields compared for information only: a change is reported, never a regression. */
export const INFORMATIONAL = new Set(["notes"]);

// ---------------------------------------------------------------- running

function run(command, args, { cwd, env, timeoutMs = 120_000 }) {
  return new Promise((resolveRun) => {
    const child = spawn(command, args, { cwd, env: { ...process.env, NO_COLOR: "1", ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.on("close", (code, signal) => { clearTimeout(timer); resolveRun({ exit: signal === null ? code : `signal ${signal}`, stdout, stderr }); });
  });
}

/** A fresh copy of the entry's files: `files` are repository paths copied by name, `dir` a directory copied whole. */
function stage(entry, root) {
  const work = mkdtempSync(join(tmpdir(), "irontrellis-corpus-"));
  if (entry.dir !== undefined) cpSync(join(root, entry.dir), work, { recursive: true });
  for (const file of entry.files ?? []) cpSync(join(root, file), join(work, basename(file)));
  return work;
}

/** The event values a check needs (agent, grant), from the events the CLI exports; `undefined` when it cannot export. */
function pickQuery(events) {
  if (!Array.isArray(events)) return {};
  const unmark = (v) => (v && typeof v === "object" && "$continuity.bigint" in v ? v["$continuity.bigint"] : v);
  const agent = events.find((e) => e?.type === "AGENT_CREATED")?.data?.agentId;
  const grant = events.find((e) => e?.type === "AUTHORITY_GRANTED")?.data?.grant;
  const last = events.at(-1);
  return {
    agent, at: unmark(last?.timestamp),
    authorize: grant === undefined ? undefined : { actor: grant.granteeId ?? grant.grantee ?? agent, action: grant.constraints?.actions?.[0], resource: grant.constraints?.resources?.[0] },
  };
}

/** Every check of one entry, as `{ [check]: observation }`. */
export async function observeEntry(entry, { cli = DEFAULT_CLI, core = DEFAULT_CORE, root = ROOT } = {}) {
  const work = stage(entry, root);
  // Since 4ge, `verify --no-remote` and `--allow-unpinned` are overrides: without a terminal they need --reason, and
  // they write a disposition log. That log and the per-user folder go to a scratch folder of their own, outside the
  // entry's copy, so later checks see the same files as before and nothing reaches the real ~/.irontrellis.
  const side = mkdtempSync(join(tmpdir(), "irontrellis-corpus-side-"));
  const env = { IRONTRELLIS_HOME: join(side, "home"), ...(entry.env ?? {}) };
  const override = ["--reason", "history-corpus: offline compatibility check; no witnesses asked", "--disposition-log", join(side, "dispositions.jsonl")];
  const cliRun = async (args, kind) => {
    const r = await run(process.execPath, [cli, ...args, "--json"], { cwd: work, env });
    return NORMALIZE[kind](r, parse(r.stdout));
  };
  const out = {};
  try {
    const history = entry.history === undefined ? undefined : join(work, entry.history);
    const h = history === undefined ? [] : ["--history", history];
    for (const check of entry.checks) {
      if (check === "verify") out.verify = await cliRun([...h, "verify", "--no-remote", ...override], "verify");
      else if (check === "verify-unpinned") out["verify-unpinned"] = await cliRun([...h, "verify", "--no-remote", "--allow-unpinned", ...override], "verify");
      else if (check === "status") out.status = await cliRun([...h, "status"], "status");
      else if (check === "export" || check === "queries") {
        const r = await run(process.execPath, [cli, ...h, "export", "--json"], { cwd: work, env });
        const events = parse(r.stdout);
        if (check === "export") out.export = NORMALIZE.export(r, events);
        if (check === "queries") {
          const q = { ...pickQuery(events), ...(entry.query ?? {}) };
          const at = q.at === undefined ? [] : ["--at", String(q.at)];
          if (q.agent !== undefined) {
            out.survives = await cliRun([...h, ...at, "survives", q.agent], "answer");
            out.handover = await cliRun([...h, ...at, "handover", q.agent], "answer");
          }
          if (q.authorize?.actor !== undefined && q.authorize.action !== undefined && q.authorize.resource !== undefined) {
            out.authorize = await cliRun([...h, ...at, "authorize", "--actor", q.authorize.actor, "--action", q.authorize.action, "--resource", q.authorize.resource], "authorize");
            out.why = await cliRun([...h, ...at, "why", "--actor", q.authorize.actor, "--action", q.authorize.action, "--resource", q.authorize.resource], "answer");
          }
        }
      } else if (check === "checkpoint-verify") out["checkpoint-verify"] = await cliRun([...h, "checkpoint", "verify"], "checkpoints");
      else if (check === "migrate-status") out["migrate-status"] = await cliRun(["migrate", "--status", "--history", history], "migrateStatus");
      else if (check === "export-verify") out["export-verify"] = await cliRun(["export", "verify", join(work, entry.view)], "exportVerify");
      else if (check === "writer-verify" || check === "portable-writer-head") {
        const { openHistoryStore } = await import(pathToFileURL(core).href);
        const store = openHistoryStore(history, { inspect: true, witness: false });
        try {
          // The released format-1 conformance files were distributed without pins.
          const portable = check === "portable-writer-head";
          const { ok, head, stateRoot } = store.verify({ allowUnpinned: portable && entry.format === "irontrellis-event/1" });
          const events = store.state().events;
          out[check] = portable ? { ok, head, stateRoot: stateRoot ?? null } : { ok, head: head.hash, position: head.position, stateRoot,
            types: events.map(event => event.type), versions: events[0].data.versions };
        } finally {
          await store.close();
        }
      }
      else if (check === "replay") {
        // A child process, so the entry's environment (the challenge profile, read when the core loads) applies.
        const r = await run(process.execPath, ["--input-type=module", "-e", REPLAY_CHILD, core, join(work, entry.events)], { cwd: work, env });
        out.replay = parse(r.stdout) ?? { status: "ERROR", code: `exit ${r.exit}: ${r.stderr.trim().split("\n").at(-1)}`, position: null, head: null, stateRoot: null, projectionHead: null };
      }
      else if (check === "directory-reader") {
        const r = await run(process.execPath, [READER, join(work, entry.store), "--json", "--core", core], { cwd: work, env });
        out["directory-reader"] = NORMALIZE.reader(r, parse(r.stdout));
      } else if (check === "directory-manifest") out["directory-manifest"] = await manifestObservation(join(work, entry.store));
      else throw new Error(`entry ${entry.id}: unknown check ${check}`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
    rmSync(side, { recursive: true, force: true });
  }
  return out;
}

/**
 * In-memory replay of a JSON event array through the core library's `replay`, fed the way the conformance adapter
 * feeds it (bigint markers revived for legacy and format 1; format 2 as is). argv: <core dist/index.js> <events.json>.
 */
const REPLAY_CHILD = `
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [corePath, path] = process.argv.slice(1);
const core = await import(pathToFileURL(corePath).href);
const revive = (v) => {
  if (v === null || typeof v !== "object") return v;
  if (Object.hasOwn(v, "$continuity.bigint")) return BigInt(v["$continuity.bigint"]);
  if (Array.isArray(v)) return v.map(revive);
  const o = Object.create(null);
  for (const [k, x] of Object.entries(v)) o[k] = revive(x);
  return o;
};
const head = (h) => ({ hash: h.hash, position: h.position, canonicalTime: h.canonicalTime });
const events = JSON.parse(readFileSync(path, "utf8"));
const format2 = events[0]?.data?.versions?.eventSchemaVersion === "irontrellis-event/2";
let out;
try {
  const r = core.replay(format2 ? events : revive(events));
  const a = r.status === "ACCEPTED";
  out = { status: r.status, code: a ? null : r.code ?? null, position: a ? null : r.position ?? null, head: a ? head(r.head) : null, stateRoot: a ? r.stateRoot ?? null : null, projectionHead: a ? r.projectionHead ?? null : null };
} catch (error) {
  out = { status: "THREW", code: error?.code ?? String(error?.message ?? error), position: null, head: null, stateRoot: null, projectionHead: null };
}
console.log(JSON.stringify(out));
`;

/**
 * What the frozen Continuity 0.3 reference reader (packages/reference-0.3, history-store readSnapshot) answers for a
 * directory store: it replays the store with the 0.3 engine and checks it at the manifest head. An actual reading by
 * the release that wrote the store, not the manifest's own claim. (The migration binding's machine-local files are
 * not checked: readSnapshot is asked with allowInactive, as for a store read away from the machine that wrote it.)
 */
async function manifestObservation(path) {
  const dir = statSync(path).isDirectory() ? path : join(path, "..", "store");
  const reference = await import(pathToFileURL(join(ROOT, "packages/reference-0.3/sdk/continuation-release/core/dist/core-0.3/src/history-store/store.js")).href);
  // The reference reader refuses a store directory or file that is group- or other-writable (its local trust rule,
  // files.js). A checkout keeps the umask's modes (0775/0664 under umask 002), so it reads a private copy: owner-only
  // modes, the same bytes. Its own checks are not touched.
  const own = mkdtempSync(join(tmpdir(), "irontrellis-corpus-ref-"));
  try {
    const copy = join(own, "store");
    cpSync(dir, copy, { recursive: true });
    privateModes(copy);
    const s = reference.readSnapshot(copy, true);
    return { exit: 0, ok: true, code: null, events: s.manifest.head.position + 1, replay: "ACCEPTED", head: head(s.manifest.head) };
  } catch (error) {
    return { exit: 1, ok: false, code: error?.code ?? "FAILED", events: null, replay: null, head: null };
  } finally {
    rmSync(own, { recursive: true, force: true });
  }
}
/** Owner-only modes on a copied tree: directories 0700, files 0600. A symlink is left as it is (the reader refuses it). */
export function privateModes(path) {
  const info = lstatSync(path);
  if (info.isSymbolicLink()) return;
  if (info.isDirectory()) {
    chmodSync(path, 0o700);
    for (const name of readdirSync(path)) privateModes(join(path, name));
  } else chmodSync(path, 0o600);
}

// ---------------------------------------------------------------- comparing

const sameValue = (a, b) => stable(a) === stable(b);
/** `{ status: "MATCH" | "ACCEPTED_CHANGE" | "REGRESSION" | "NEW", ... }` for one entry and check. */
export function judge(id, check, observed, expectation, accepted) {
  if (expectation === undefined) return { status: "NEW", observed };
  const expected = expectation.observation;
  const strip = (o) => Object.fromEntries(Object.entries(o ?? {}).filter(([k]) => !INFORMATIONAL.has(k)));
  const informational = [...INFORMATIONAL].filter((k) => !sameValue(observed?.[k], expected?.[k]));
  if (sameValue(strip(observed), strip(expected))) return { status: "MATCH", observed, informational, recordedWith: expectation.recordedWith };
  const change = accepted.find((c) => c.entry === id && c.check === check);
  if (change !== undefined && sameValue(strip(observed), strip(change.accepted))) return { status: "ACCEPTED_CHANGE", reason: change.reason, since: change.since, expected, observed, informational, recordedWith: expectation.recordedWith };
  return { status: "REGRESSION", expected, observed, informational, recordedWith: expectation.recordedWith, ...(change === undefined ? {} : { acceptedButDifferent: change.accepted }) };
}

async function pool(items, size, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (next < items.length) { const i = next++; results[i] = await fn(items[i], i); }
  }));
  return results;
}

/** Observe every selected entry and judge each check; the report the CLI prints. */
export async function runGate({ dir = HERE, root = ROOT, filter, cli, core, concurrency = 6 } = {}) {
  const entries = loadEntries(dir).filter((e) => filter === undefined || e.id.includes(filter));
  const expectations = expectationsOf(loadExpected(dir));
  const accepted = loadAccepted(dir);
  const observations = await pool(entries, concurrency, (e) => observeEntry(e, { cli, core, root }));
  const rows = [];
  entries.forEach((entry, i) => {
    for (const [check, observed] of Object.entries(observations[i])) {
      rows.push({ entry: entry.id, writer: entry.writer, format: entry.format, check, ...judge(entry.id, check, observed, expectations[entry.id]?.[check], accepted) });
    }
    for (const check of Object.keys(expectations[entry.id] ?? {})) {
      if (!(check in observations[i])) rows.push({ entry: entry.id, writer: entry.writer, format: entry.format, check, status: "REGRESSION", expected: expectations[entry.id][check].observation, observed: "the check no longer runs" });
    }
  });
  const missing = filter === undefined ? Object.keys(expectations).filter((id) => !entries.some((e) => e.id === id)) : [];
  for (const id of missing) rows.push({ entry: id, check: "*", status: "REGRESSION", observed: "the entry was removed from ENTRIES.json" });
  const count = (s) => rows.filter((r) => r.status === s).length;
  return { entries: entries.length, rows, summary: { MATCH: count("MATCH"), ACCEPTED_CHANGE: count("ACCEPTED_CHANGE"), REGRESSION: count("REGRESSION"), NEW: count("NEW") }, observations: Object.fromEntries(entries.map((e, i) => [e.id, observations[i]])) };
}

// ---------------------------------------------------------------- command line

const brief = (o) => {
  if (o === undefined || o === null || typeof o !== "object") return String(o);
  const parts = [];
  if ("exit" in o) parts.push(`exit ${o.exit}`);
  if (o.error) parts.push(o.error);
  if (o.ok === true || o.ok === false) parts.push(o.ok ? "ok" : "not ok");
  for (const k of ["status", "decision", "kind", "readOnly", "code"]) if (o[k]) parts.push(String(o[k]));
  if (Array.isArray(o.failures) && o.failures.length > 0) parts.push(o.failures.join(","));
  return parts.join(" ");
};

async function main(argv) {
  const flag = (name) => argv.includes(name);
  const value = (name) => { const i = argv.indexOf(name); return i === -1 ? undefined : argv[i + 1]; };
  const cli = value("--cli") === undefined ? undefined : resolve(value("--cli"));
  const core = value("--core") === undefined ? undefined : resolve(value("--core"));
  const filter = value("--filter");
  const record = value("--record");
  if (record !== undefined) {
    const target = join(HERE, "expected", `${record}.json`);
    if (existsSync(target)) { console.error(`${target} exists; recorded verdicts are never overwritten`); return 2; }
    const entries = loadEntries().filter((e) => filter === undefined || e.id.includes(filter));
    const observations = await pool(entries, 6, (e) => observeEntry(e, { cli, core }));
    const order = Number(value("--order") ?? loadExpected().length);
    mkdirSync(join(HERE, "expected"), { recursive: true });
    writeFileSync(target, `${JSON.stringify({ recordedWith: record, order, cli: cli ?? DEFAULT_CLI, observations: Object.fromEntries(entries.map((e, i) => [e.id, observations[i]])) }, null, 1)}\n`, { flag: "wx" });
    console.log(`recorded ${entries.length} entries in ${target}`);
    return 0;
  }
  const report = await runGate({ filter, cli, core });
  // One exit rule for every output mode: a regression fails, and so does a check not yet recorded unless --allow-new.
  const failed = report.summary.REGRESSION > 0 || (report.summary.NEW > 0 && !flag("--allow-new"));
  if (flag("--json")) { console.log(JSON.stringify(report, null, 1)); return failed ? 1 : 0; }
  if (flag("--matrix")) {
    for (const r of report.rows) console.log(`${r.status.padEnd(15)} ${r.entry.padEnd(52)} ${r.check.padEnd(18)} ${brief(r.observed ?? r.expected)}${r.status === "MATCH" ? "" : `   (expected: ${brief(r.expected)})`}`);
  } else {
    for (const r of report.rows.filter((x) => x.status !== "MATCH")) {
      console.log(`${r.status} ${r.entry} ${r.check}`);
      if (r.status === "ACCEPTED_CHANGE") console.log(`  accepted since ${r.since}: ${r.reason}`);
      else console.log(`  expected (${r.recordedWith ?? "no record"}): ${stable(r.expected)}\n  observed: ${stable(r.observed)}`);
    }
  }
  const info = report.rows.filter((r) => r.informational?.length > 0);
  if (info.length > 0) console.log(`${info.length} check(s) changed only informational fields (notes): ${info.map((r) => `${r.entry}:${r.check}`).join(" ")}`);
  const s = report.summary;
  console.log(`[history-corpus] ${failed ? "FAIL" : "PASS"}: ${report.entries} entries, ${report.rows.length} checks: ${s.MATCH} matched, ${s.ACCEPTED_CHANGE} accepted changes, ${s.REGRESSION} regressions, ${s.NEW} new (not yet recorded${s.NEW > 0 ? "; record them with --record, or pass --allow-new" : ""})`);
  return failed ? 1 : 0;
}

if (process.argv[1] !== undefined && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) process.exitCode = await main(process.argv.slice(2));
