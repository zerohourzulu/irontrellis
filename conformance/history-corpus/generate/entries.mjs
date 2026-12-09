#!/usr/bin/env node
/**
 * Writes ../ENTRIES.json: one entry per old history the gate reads. Run it when a corpus is added; then record the
 * new entries' verdicts with the release that wrote them (`run.mjs --record`). An entry, once recorded, is never
 * removed or renamed (the gate fails on a recorded entry that is missing).
 *
 *   node conformance/history-corpus/generate/entries.mjs [--check]
 */
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = fileURLToPath(new URL("..", import.meta.url));
const ROOT = resolve(HERE, "..", "..");
const CORPUS = "conformance/history-corpus/corpus";
const STORE_CHECKS = ["verify", "verify-unpinned", "status", "export", "queries", "migrate-status"];
const F2_STORE_CHECKS = [...STORE_CHECKS, "checkpoint-verify"];
const list = (dir, ext) => readdirSync(join(ROOT, dir)).filter((n) => n.endsWith(ext)).sort();
const entries = [];
const store = (id, writer, format, file, extra = {}) => entries.push({ id, writer, format, kind: "store", files: [file], history: file.split("/").at(-1), checks: format === "irontrellis-event/2" ? F2_STORE_CHECKS : STORE_CHECKS, ...extra });
const events = (id, writer, format, file, extra = {}) => entries.push({ id, writer, format, kind: "events", files: [file], events: file.split("/").at(-1), checks: ["replay"], ...extra });

// Continuity Core 0.2.2: the frozen reference package's recorded histories (portable file store 0.2, and event arrays).
const REF = "packages/reference-0.2";
const C02 = "continuity-0.2.2";
store("legacy/handover-history", C02, "continuity-event/0.2", `${REF}/tests/fixtures/handover-history.jsonl`);
store("legacy/demo-08f957452f74", C02, "continuity-event/0.2", `${REF}/integrations/core-0.2-reference/cases/demo-08f957452f74/history.jsonl`);
store("legacy/core02-packet-r1", C02, "continuity-event/0.2", `${REF}/tests/fixtures/original-core/cases/core02-packet-r1/history.jsonl`);
for (const f of ["handover-history.json", "handover-denied-history.json", "mandate-history.json", "original-core/legacy-handover-history.json", "original-core/legacy-intake-history.json",
  "original-core/cases/core02-packet-r1/export/history.json", "original-core/cases/core02-simulated-r1/export/history.json"]) {
  events(`legacy/events/${f.replace(/\.json$/, "").replaceAll("/", ":")}`, C02, "continuity-event/0.2", `${REF}/tests/fixtures/${f}`);
}
events("legacy/events/demo-08f957452f74:export:history", C02, "continuity-event/0.2", `${REF}/integrations/core-0.2-reference/cases/demo-08f957452f74/export/history.json`);

// Continuity 0.3.0-preview.10.2: its portable file before migration, and the directory store its migration wrote.
const C03 = "continuity-0.3.0-preview.10.2";
for (const name of ["simulated", "e6"]) {
  store(`continuity-0.3/${name}/portable`, C03, "continuity-event/0.2", `${CORPUS}/${C03}/${name}/portable.jsonl`);
  entries.push({ id: `continuity-0.3/${name}/directory-store`, writer: C03, format: "continuity-directory-history/1", kind: "directory-store",
    dir: `${CORPUS}/${C03}/${name}`, history: "history.jsonl", store: "history.jsonl", checks: ["verify", "status", "directory-manifest", "directory-reader"] });
}

entries.push({ id: "continuity-0.3/npm-preview.10/directory-store", writer: "@ramex-labs/continuity@0.3.0-preview.10",
  format: "continuity-directory-history/1", kind: "directory-store", dir: `${CORPUS}/continuity-0.3.0-preview.10/npm-e6`,
  history: "history.jsonl", store: "history.jsonl", checks: ["verify", "status", "directory-manifest", "directory-reader"] });

// Format 1 (irontrellis-event/1): the frozen v1 suite's histories, written by the format-1 engine of 1.0.0-rc.1.
const V1 = "conformance/v1/histories";
for (const f of list(V1, ".jsonl")) store(`format-1/${f.replace(/\.jsonl$/, "")}`, "irontrellis-1.0.0-rc.1 (format-1 suite)", "irontrellis-event/1", `${V1}/${f}`);
for (const f of list(V1, ".json")) events(`format-1/events/${f.replace(/\.json$/, "")}`, "irontrellis-1.0.0-rc.1 (format-1 suite)", "irontrellis-event/1", `${V1}/${f}`);

// Format 2, frozen r2.3 rules: verifies only under the frozen-r2.3 profile; read once with it and once with the default.
const V2 = "conformance/v2/histories";
const R23 = { IRONTRELLIS_CHALLENGE_PROFILE: "frozen-r2.3" };
store("format-2-r2.3/budget-v2", "format-2 r2.3 specification generator", "irontrellis-event/2", `${V2}/budget-v2.jsonl`, { env: R23 });
store("format-2-r2.3/budget-v2:default-profile", "format-2 r2.3 specification generator", "irontrellis-event/2", `${V2}/budget-v2.jsonl`, { checks: ["verify-unpinned", "status"] });
for (const f of list(V2, ".json")) events(`format-2-r2.3/events/${f.replace(/\.json$/, "")}`, "format-2 r2.3 specification generator", f.includes("format1") ? "irontrellis-event/1" : "irontrellis-event/2", `${V2}/${f}`, { env: R23 });

// Format 2 as released (profile g3): the specification vectors re-signed, and the engine-derived suites.
const G3 = "conformance/v2-g3/histories";
store("format-2/v2-g3/budget-v2", "format-2 g3 specification generator", "irontrellis-event/2", `${G3}/budget-v2.jsonl`);
for (const f of list(G3, ".json")) events(`format-2/v2-g3/events/${f.replace(/\.json$/, "")}`, "format-2 g3 specification generator", f.includes("format1") ? "irontrellis-event/1" : "irontrellis-event/2", `${G3}/${f}`);
const RG = "conformance/v2-regenerated/histories";
for (const f of list(RG, ".jsonl")) store(`format-2/regenerated/${f.replace(/\.jsonl$/, "")}`, "irontrellis-1.0.0-rc.2 (v2-regenerated suite)", "irontrellis-event/2", `${RG}/${f}`);
for (const f of list(RG, ".json")) events(`format-2/regenerated/events/${f.replace(/\.json$/, "")}`, "irontrellis-1.0.0-rc.2 (v2-regenerated suite)", "irontrellis-event/2", `${RG}/${f}`);
events("format-2/owner-policy/events/policy-history", "irontrellis-1.0.0-rc.2 (v2-owner-policy suite)", "irontrellis-event/2", "conformance/v2-owner-policy/histories/policy-history.json");
events("format-2/human-attestation/events/attestation-history", "irontrellis-1.0.0-rc.2 (v2-human-attestation suite)", "irontrellis-event/2", "conformance/v2-human-attestation/histories/attestation-history.json");

// 1.0.0-rc.2's own files, written by its CLI (generate/release-corpus.sh): history, pin, anchor log, snapshot,
// witness state, key-event bundle, export views, and both migrations with their plans and fences.
const RC2 = `${CORPUS}/irontrellis-1.0.0-rc.2`;
const W = "irontrellis-1.0.0-rc.2";
for (const name of ["native", "rotated", "session-tail", "witnessed"]) {
  entries.push({ id: `rc.2/${name}`, writer: W, format: "irontrellis-event/2", kind: "store", dir: `${RC2}/${name}`, history: "h.jsonl", checks: F2_STORE_CHECKS });
}
for (const name of ["mig-legacy", "mig-v1"]) {
  entries.push({ id: `rc.2/${name}/source`, writer: W, format: name === "mig-legacy" ? "continuity-event/0.2" : "irontrellis-event/1", kind: "store", dir: `${RC2}/${name}`, history: "source.jsonl", checks: STORE_CHECKS });
  entries.push({ id: `rc.2/${name}/target`, writer: W, format: "irontrellis-event/2", kind: "store", dir: `${RC2}/${name}`, history: "target.jsonl", checks: F2_STORE_CHECKS });
}
events("rc.2/native/export-events", W, "irontrellis-event/2", `${RC2}/native/export-events.json`);
for (const v of ["native/view-full", "native/view-mid-signed-start", "native/view-mid-unsigned-start", "rotated/view-full", "rotated/view-mid-unsigned-start"]) {
  entries.push({ id: `rc.2/${v}`, writer: W, format: "irontrellis-export/2", kind: "export-view", files: [`${RC2}/${v}.json`], view: `${v.split("/")[1]}.json`, checks: ["export-verify"] });
}

store("format-1/authority-v1-original", "IronTrellis 1.0.0-rc.1 original", "irontrellis-event/1",
  `${CORPUS}/irontrellis-1.0.0-rc.1-original/authority-v1.jsonl`, { checks: [] });
for (const id of ["legacy/core02-packet-r1", "continuity-0.3/e6/portable", "format-1/authority-v1", "format-1/authority-v1-original"]) {
  const entry = entries.find(candidate => candidate.id === id);
  entry.checks = [...entry.checks, "portable-writer-head"];
}

const writerDir = `${CORPUS}/release-writers`;
for (const {ref, commit} of JSON.parse(readFileSync(join(ROOT, writerDir, "writers.json"), "utf8"))) {
  entries.push({ id: `writers/${ref}`, writer: commit, format: "irontrellis-event/2", kind: "store",
    dir: `${writerDir}/${ref}`, history: "history.jsonl", checks: ["writer-verify"] });
}

const text = `${JSON.stringify({ about: "The old histories the history-corpus gate reads; generated by generate/entries.mjs. Never remove or rename a recorded entry.", entries }, null, 1)}\n`;
const target = join(HERE, "ENTRIES.json");
if (process.argv.includes("--check")) {
  const same = readFileSync(target, "utf8") === text;
  console.log(same ? "ENTRIES.json is current" : "ENTRIES.json differs from a fresh generation");
  process.exit(same ? 0 : 1);
}
writeFileSync(target, text);
console.log(`${entries.length} entries`);
