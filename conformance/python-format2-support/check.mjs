#!/usr/bin/env node
/**
 * The Python package's format-2 support, pinned vector by vector (conformance/python-format2-support/matrix.json).
 *
 * Every vector of every format-2 suite goes through the real runner (conformance/run.mjs) and the Python adapter, for
 * every operation the runner sends (replay, authorize, survives, attestation, headroom, export, duty views, the export
 * verifier, writer opens, authority evaluation). Each one must be either
 *   - answered, and identical to the TypeScript engine's recorded answer, or
 *   - UNIMPLEMENTED: the adapter raised Format2Unsupported, so it gave no answer at all (never ACCEPTED, never a verdict).
 * A mismatch, any other error, a vector not run, or any change from the pinned matrix fails, in either direction: a
 * vector that becomes answered is re-pinned on purpose (--write), so coverage cannot shrink, or grow, unnoticed.
 *
 *   node conformance/python-format2-support/check.mjs [--write]
 *
 * The totals are coverage, not correctness: "N of M format-2 vectors answered, all identical to TypeScript". They never
 * mean that the Python package supports format 2.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const MATRIX = join(HERE, 'matrix.json');
const VERSION = 'irontrellis-python-format2-support/1';
export const SUITES = Object.freeze(['v2', 'v2-g3', 'v2-regenerated', 'v2-owner-policy', 'v2-human-attestation', 'v2-renamed-literals', 'v2-version-set-2-4']);
// The runner reports an adapter's error as `ADAPTER_REPORTED_ERROR: <the adapter's message>`.
const UNIMPLEMENTED = /^ADAPTER_REPORTED_ERROR: Format2Unsupported: UNIMPLEMENTED: format-2 /;

/** Runs one suite through the Python adapter; returns { answered, unimplemented, problems }. */
export function observe(suite) {
  const r = spawnSync(process.execPath, [join(ROOT, 'conformance', 'run.mjs'), '--suite', suite, '--adapter', join(ROOT, 'conformance', 'adapters', 'python.py'), '--json'],
    { cwd: ROOT, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, timeout: 30 * 60_000 });
  let reports;
  try { reports = JSON.parse(r.stdout); } catch { return { answered: [], unimplemented: [], problems: [`${suite}: the runner printed no JSON report (exit ${r.status}): ${r.stderr.slice(0, 500)}`] }; }
  const [report] = reports;
  const answered = [], unimplemented = [], problems = [];
  if (report.error) problems.push(`${suite}: ${report.error}`);
  for (const id of report.notRun) problems.push(`${suite}: ${id} was not run`);
  for (const result of report.results) {
    if (result.status === 'PASS') answered.push(result.id);
    else if (result.status === 'ERROR' && UNIMPLEMENTED.test(result.error)) unimplemented.push(result.id);
    else if (result.status === 'MISMATCH') problems.push(`${suite}: ${result.id} answered differently from TypeScript: ${result.differences.join('; ')}`);
    else problems.push(`${suite}: ${result.id}: ${result.error}`);
  }
  return { answered: answered.sort(), unimplemented: unimplemented.sort(), problems };
}

const isMain = process.argv[1] !== undefined && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (isMain) {
  const write = process.argv.includes('--write');
  const observed = Object.fromEntries(SUITES.map((suite) => [suite, observe(suite)]));
  const problems = Object.values(observed).flatMap((o) => o.problems);
  const totals = (suites) => {
    const answered = Object.values(suites).reduce((n, s) => n + s.answered.length, 0);
    const unimplemented = Object.values(suites).reduce((n, s) => n + s.unimplemented.length, 0);
    return { answered, unimplemented, vectors: answered + unimplemented };
  };
  const matrix = { version: VERSION, suites: Object.fromEntries(SUITES.map((s) => [s, { answered: observed[s].answered, unimplemented: observed[s].unimplemented }])) };
  matrix.totals = totals(matrix.suites);
  if (problems.length > 0) {
    for (const p of problems) console.error(`FAIL ${p}`);
    console.error(`${problems.length} vector(s) neither matched TypeScript nor reported UNIMPLEMENTED`);
    process.exit(1);
  }
  if (write) {
    writeFileSync(MATRIX, `${JSON.stringify(matrix, null, 2)}\n`);
    console.log(`wrote ${MATRIX}: ${matrix.totals.answered} of ${matrix.totals.vectors} format-2 vectors answered, all identical to TypeScript`);
    process.exit(0);
  }
  const pinned = JSON.parse(readFileSync(MATRIX, 'utf8'));
  const changes = [];
  if (pinned.version !== VERSION) changes.push(`matrix version ${pinned.version}, expected ${VERSION}`);
  for (const suite of new Set([...SUITES, ...Object.keys(pinned.suites ?? {})])) {
    const was = pinned.suites?.[suite], now = matrix.suites[suite];
    if (was === undefined || now === undefined) { changes.push(`${suite}: ${was === undefined ? 'not pinned' : 'pinned but not checked'}`); continue; }
    for (const kind of ['answered', 'unimplemented']) {
      const before = new Set(was[kind]), after = new Set(now[kind]);
      for (const id of after) if (!before.has(id)) changes.push(`${suite}: ${id} is now ${kind} (pinned: ${kind === 'answered' ? 'unimplemented or absent' : 'answered or absent'})`);
      for (const id of before) if (!after.has(id)) changes.push(`${suite}: ${id} is no longer ${kind}`);
    }
  }
  if (changes.length > 0) {
    for (const c of changes) console.error(`CHANGED ${c}`);
    console.error('the Python format-2 support differs from the pinned matrix; review the change, then run with --write');
    process.exit(1);
  }
  for (const s of SUITES) console.log(`${s.padEnd(22)} ${String(matrix.suites[s].answered.length).padStart(4)} answered  ${String(matrix.suites[s].unimplemented.length).padStart(4)} UNIMPLEMENTED`);
  console.log(`${matrix.totals.answered} of ${matrix.totals.vectors} format-2 vectors answered, all identical to TypeScript; the rest UNIMPLEMENTED (no answer). Coverage, not a claim of format-2 support.`);
}
