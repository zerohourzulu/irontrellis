#!/usr/bin/env node
/**
 * The format-1 conformance check (`pnpm conformance:check`, KNOWN-ISSUES 19).
 *
 *   node scripts/check-v1-conformance.mjs
 *
 * The frozen generator `conformance/v1/generate.mjs` can no longer run under the current default version set: since
 * 9 Nov 2026 it stops at DISPOSITIONS_REQUIRED when it migrates the legacy fixture, before it writes anything, and it
 * is hash-pinned, so it cannot be fixed in place. This check does not run it. It passes only when both hold:
 *  1. every format-1 file listed in conformance/FROZEN.sha256 (the lines under `v1/`) has exactly its recorded sha256,
 *     no line is malformed, the list itself has its pinned sha256, and conformance/v1 holds no file the list omits;
 *  2. edition 2 (`conformance/v1-edition2/generate.mjs --check`, which pins version set 2.0) regenerates the format-1
 *     files and finds them identical.
 * Exit 0 when both pass, 1 when either fails (each failure is printed).
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** The same pin as scripts/check-frozen-vectors.mjs: the list cannot be edited to match a changed vector. */
export const FROZEN_LIST_SHA256 = "501b196795fc2bacd7029a640fb3240aaefa3e4e91fcf1b9d66fac26c98d33ef";
const LIST = "conformance/FROZEN.sha256";
const PREFIX = "v1/";

const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

function* walk(dir, rel) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name), name = `${rel}${entry.name}`;
    if (entry.isDirectory()) yield* walk(path, `${name}/`);
    else yield { path, name };
  }
}

/** Step 1. Returns the list of problems (empty when the frozen format-1 files are exactly as recorded). */
export function checkFrozenV1(root, pinned = FROZEN_LIST_SHA256) {
  const problems = [], listPath = join(root, LIST);
  if (!existsSync(listPath)) return [`${LIST}: missing`];
  const listHash = sha256(listPath);
  if (listHash !== pinned) problems.push(`${LIST}: sha256 ${listHash}, pinned ${pinned} (the hash list itself changed)`);
  const listed = new Map();
  for (const [index, line] of readFileSync(listPath, "utf8").split("\n").entries()) {
    if (line === "") continue;
    const match = /^([0-9a-f]{64}) {2}([^\s].*)$/.exec(line);
    if (match === null) { problems.push(`${LIST}:${index + 1}: malformed line`); continue; }
    if (!match[2].startsWith(PREFIX)) continue;
    if (listed.has(match[2])) { problems.push(`${LIST}:${index + 1}: ${match[2]} listed twice`); continue; }
    listed.set(match[2], match[1]);
  }
  if (listed.size === 0) problems.push(`${LIST}: no ${PREFIX} lines`);
  for (const [name, hash] of listed) {
    const abs = join(root, "conformance", name);
    let stat;
    try { stat = lstatSync(abs); } catch { problems.push(`MISSING    conformance/${name}`); continue; }
    if (!stat.isFile()) { problems.push(`NOT A FILE conformance/${name}`); continue; }
    const actual = sha256(abs);
    if (actual !== hash) problems.push(`MODIFIED   conformance/${name}: sha256 ${actual}, recorded ${hash}`);
  }
  const dir = join(root, "conformance", PREFIX);
  if (existsSync(dir)) {
    for (const file of walk(dir, PREFIX)) {
      if (!listed.has(file.name)) problems.push(`UNEXPECTED conformance/${file.name} (not in ${LIST})`);
    }
  } else problems.push(`MISSING    conformance/${PREFIX}`);
  return problems;
}

/** Step 2. Runs edition 2's --check as the package script does; returns its exit status. */
export function runEdition2(root) {
  const result = spawnSync(process.execPath, [join(root, "scripts/with-test-seams.mjs"), join(root, "conformance/v1-edition2/generate.mjs"), "--check"],
    { cwd: root, stdio: "inherit" });
  if (result.error !== undefined) { console.error(`check-v1-conformance: cannot run edition 2: ${result.error.message}`); return 1; }
  return result.status ?? 1;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const problems = checkFrozenV1(root);
  for (const problem of problems) console.error(`check-v1-conformance: ${problem}`);
  console.log(problems.length === 0 ? "frozen format-1 files: ok" : `frozen format-1 files: ${problems.length} problem(s)`);
  const edition2 = runEdition2(root);
  console.log(edition2 === 0 ? "edition 2 --check: ok" : `edition 2 --check: failed (exit ${edition2})`);
  process.exit(problems.length === 0 && edition2 === 0 ? 0 : 1);
}
