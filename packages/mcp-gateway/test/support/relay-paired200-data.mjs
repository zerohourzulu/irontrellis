// Test-only data/retention helpers. No Core, Gateway, or fixture imports.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

export const PLAN_SHA256 = 'c65905ce22853c2f84ec6cb4a5ad12a107431544fe1f7e67e6fda778b2e08107';
export const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export const json = path => JSON.parse(readFileSync(path, 'utf8'));
export function save(path, value) { mkdirSync(dirname(path), { recursive: true, mode: 0o700 }); writeFileSync(path, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 }); }
export function loadPlan(path) {
  const bytes = readFileSync(path); assert.equal(sha(bytes), PLAN_SHA256, 'frozen root-reviewed payload');
  const plan = JSON.parse(bytes); assert.equal(plan.total, 200); assert.equal(plan.configuredJobLimit, 32);
  assert.equal(plan.operations.length, 200); assert.equal(plan.operations.filter(p => p.kill).length, 100);
  assert.deepEqual(plan.batches, [32, 32, 32, 32, 32, 32, 8]);
  for (const [index, p] of plan.operations.entries()) {
    assert.equal(p.index, index); assert.equal(p.label, String(index).padStart(3, '0'));
    assert.equal(p.jobPatch.name, `soak_job_${p.label}`); assert.equal(p.jobPatch.businessKey, `native-soak:${p.label}`);
    assert.equal(p.args.title, `Native soak operation ${p.label}`); assert.equal(typeof p.kill, 'boolean');
    for (const arm of ['onCheckpoint', 'offCheckpoint']) {
      assert.ok(['NO_KILL', 'AWAIT', 'AWAIT_PREFIX', 'MARK', 'CUT'].includes(p[arm].mode));
      assert.equal(p[arm].mode === 'NO_KILL', !p.kill);
      if (p[arm].mode === 'CUT') assert.ok(['before-append', 'line-appended'].includes(p[arm].cut));
    }
  }
  return plan;
}
export function inventory(root) {
  const result = [];
  if (!existsSync(root)) return result;
  const walk = (directory, prefix = '') => {
    for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(directory, entry.name), relative = prefix + entry.name;
      if (entry.isDirectory()) walk(path, relative + '/');
      else { assert.equal(entry.isFile(), true, `nonregular artifact ${relative}`); const bytes = readFileSync(path); result.push({ path: relative, bytes: bytes.length, sha256: sha(bytes) }); }
    }
  };
  walk(root); return result;
}
export function directoryBytes(root) {
  if (!existsSync(root)) return 0;
  return readdirSync(root, { withFileTypes: true }).reduce((bytes, entry) => {
    const path = join(root, entry.name);
    return bytes + (entry.isDirectory() ? directoryBytes(path) : statSync(path).size);
  }, 0);
}
export function retain(source, target) {
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 }); copyFileSync(source, target);
  assert.deepEqual(readFileSync(target), readFileSync(source), 'original byte copy before cleanup');
}
export function checkpoint(path) {
  if (!existsSync(path)) return { present: false };
  const bytes = readFileSync(path); return { present: true, bytes: bytes.length, sha256: sha(bytes) };
}
export function verifyPrefix(path, observed) {
  if (!observed.present) return;
  const bytes = readFileSync(path); assert.ok(bytes.length >= observed.bytes);
  assert.equal(sha(bytes.subarray(0, observed.bytes)), observed.sha256, 'retained original prefix');
}
export function operationFiles(listing, intentId) {
  const stem = intentId.slice(intentId.indexOf(':') + 1);
  return listing.filter(f => f.path.startsWith(stem + '.') || f.path.startsWith(`barriers/${stem}/`));
}
export function categories(files) {
  return files.map(f => f.path.includes('.request-') ? 'request' : f.path.endsWith('.attempt.json') ? 'attempt'
    : f.path.endsWith('.report.json') ? 'report' : f.path.startsWith('barriers/') ? 'barrier' : f.path).sort();
}
export function expectedCategories(terminal) {
  if (terminal === 'DISPATCHED') return ['attempt', 'barrier', 'report', 'request'];
  if (terminal === 'DISPATCH_STARTED') return ['attempt', 'barrier', 'request'];
  assert.equal(terminal, 'EXPIRED'); return ['request'];
}
export function globals(listing, records) {
  const owned = new Set(records.flatMap(r => r.files.map(f => f.path)));
  return listing.filter(f => !owned.has(f.path));
}
export const normalizeGlobal = file => file.path.replace(/^anchor-instance-[0-9a-f]{64}\.json$/, 'anchor-instance.json');
export const resources = () => ({ memory: process.memoryUsage(), usage: process.resourceUsage(), active: process.getActiveResourcesInfo().slice().sort() });
export const errorData = e => ({ name: e?.name, code: e?.code, message: e?.message, stack: e?.stack,
  ...(e && Object.hasOwn(e, 'detail') ? { detail: e.detail } : {}) });
export function manifest(root, output = 'manifest.json') {
  const files = inventory(root).filter(f => f.path !== output); save(join(root, output), { files, count: files.length }); return files;
}
