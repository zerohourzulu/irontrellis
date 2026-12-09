import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defaultReplayHooks } from '../../src/replay.ts';
import { loadBytes } from '../../src/store.ts';
import { replayHeldWithCombinedOwner } from '../../src/replay-held-combined-owner.ts';
import { stateRootOf } from '../../src/state-records.ts';

export const root = fileURLToPath(new URL('../../../../', import.meta.url));
export const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export const digest = file => sha(fs.readFileSync(file));
export function integer(text, name, min, max = Number.MAX_SAFE_INTEGER) {
  const value = Number(text);
  assert.ok(Number.isSafeInteger(value) && value >= min && value <= max, name + ' outside supported range');
  return value;
}
export function directory(arg) {
  assert.ok(arg, 'provide a new output directory');
  const dir = path.resolve(arg);
  fs.mkdirSync(dir, { mode: 0o700 });
  return dir;
}
export function manifest(dir, name, script, parameters, inputs, details, files) {
  const body = {
    schema: 'mem52-fixture/1', name, generator: path.basename(script),
    generatorSha256: digest(script), commonSha256: digest(import.meta.filename), parameters, inputs,
    ...details, files: Object.fromEntries(files.map(file => [file, digest(path.join(dir, file))])),
  };
  fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(body, null, 2) + '\n');
  console.log(JSON.stringify({ name, parameters, files: files.length, manifestSha256: digest(path.join(dir, 'manifest.json')) }));
}
export const ordinary = bytes => {
  const result = loadBytes(bytes, defaultReplayHooks);
  if (result.error) throw result.error;
  return result.state;
};
export const summary = state => ({
  head: state.head, records: state.stateRecords.size, root: stateRootOf(state).root,
  projection: state.projectionHeads.at(-1), events: state.events.length, bytes: state.canonicalBytes,
});
export const paged = {bodyBudgetBytes: 0, entityCacheBudgetBytes: 0, eventCacheEntries: 1};
export function bounded(file, options = {}) {
  const fd = fs.openSync(file, 'r');
  let owner;
  try {
    owner = replayHeldWithCombinedOwner(fd, {storeOptions: paged, ...options});
    return owner.withRead(() => summary(owner.state));
  } finally {
    try { owner?.recordView?.close(); } finally { fs.closeSync(fd); }
  }
}
