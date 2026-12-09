#!/usr/bin/env node
/**
 * Command-line front of Core's reader for the Continuity 0.3 preview directory store (`continuity-directory-history/1`,
 * profile `continuity-segmented-local/1`): readContinuityDirectoryHistory, which makes the frozen reference reader's
 * checks (packages/core/src/continuity-directory.ts says which, and what it leaves out). The normal commands open such
 * a store, or its migration marker, read only, at its manifest head; this script prints a summary or, with --out,
 * writes the events as a `continuity-portable-file-store/0.2` file.
 *
 *   node scripts/read-continuity-directory-history.mjs <store-dir | migrated-marker-file> [--out <file.jsonl>] [--json] [--core <dist/index.js>]
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const STORE_FORMAT = "continuity-directory-history/1";
export const STORE_PROFILE = "continuity-segmented-local/1";
export const MARKER_VERSION = "continuity-migrated-file/1";

export class DirectoryHistoryError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = "DirectoryHistoryError"; this.code = code; }
}

/**
 * Reads and checks a directory store with Core's reader. Returns the store, the marker (when the path was one), the
 * manifest's phase and head, the events, and the replay (ACCEPTED at the manifest head: Core refuses anything else).
 */
export function readDirectoryHistory(path, core) {
  let h;
  try { h = core.readContinuityDirectoryHistory(path); } catch (error) {
    throw new DirectoryHistoryError(error?.detail?.reason ?? error?.code ?? "FAILED", error?.message ?? String(error));
  }
  const marker = h.marker === null ? null : JSON.parse(readFileSync(h.marker, "utf8"));
  return Object.freeze({
    store: h.store, marker, manifest: Object.freeze({ phase: h.phase, head: h.head, instance: h.instance, generation: h.generation }), events: h.events, history: h,
    replay: { status: "ACCEPTED", code: null, head: h.head }, ok: true, headMatches: true, genesisMatches: true,
  });
}

/** The events as `continuity-portable-file-store/0.2` lines (Core's continuityLegacyFileText). */
export const toPortableFileLines = (report, core) => core.continuityLegacyFileText(report.history);

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const valueOf = (name) => { const i = args.indexOf(name); return i === -1 ? undefined : args[i + 1]; };
  const out = valueOf("--out");
  const corePath = valueOf("--core");
  const path = args.find((a, i) => !a.startsWith("--") && !["--out", "--core"].includes(args[i - 1]));
  if (path === undefined) {
    console.error("usage: node scripts/read-continuity-directory-history.mjs <store-dir | migrated-marker-file> [--out <file.jsonl>] [--json] [--core <dist/index.js>]");
    process.exit(2);
  }
  const root = fileURLToPath(new URL("..", import.meta.url));
  const core = await import(pathToFileURL(corePath === undefined ? join(root, "packages/core/dist/index.js") : resolve(corePath)).href);
  let report;
  try {
    report = readDirectoryHistory(path, core);
  } catch (error) {
    const code = error instanceof DirectoryHistoryError ? error.code : "FAILED";
    if (json) console.log(JSON.stringify({ ok: false, code, message: error.message }));
    else console.error(`error: ${error.message}`);
    process.exit(1);
  }
  if (out !== undefined && report.ok) {
    if (existsSync(out)) { console.error(`error: ${out} exists; not overwritten`); process.exit(1); }
    writeFileSync(out, toPortableFileLines(report, core), { flag: "wx" });
  }
  const summary = { ok: report.ok, store: report.store, phase: report.manifest.phase, events: report.events.length, head: report.manifest.head, replay: report.replay, headMatches: report.headMatches, genesisMatches: report.genesisMatches, ...(out !== undefined && report.ok ? { out: resolve(out) } : {}) };
  if (json) console.log(JSON.stringify(summary, null, 2));
  else console.log(`${report.ok ? "OK" : "FAILED"}  ${report.store}: ${report.events.length} events, ${report.manifest.phase}, replay ${report.replay.status}${report.replay.code ? ` (${report.replay.code})` : ""}, head ${report.headMatches ? "matches" : "differs from"} the manifest${out !== undefined && report.ok ? `; wrote ${resolve(out)}` : ""}`);
  process.exit(report.ok ? 0 : 1);
}
