// Item 5 of the H2 findings (Astra 20261110T022257Z): every core error code has an explicit public form in the gateway, so a
// core refusal is never flattened into GATEWAY_UNAVAILABLE. The core's code list is read from its source (the
// IronTrellisErrorCode type in packages/core/src/input.ts), so a new core code without a gateway entry fails here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as gatewayModule from '../dist/gateway.js';
// Read as properties, so a build without the mapping fails these tests on behavior, not at load.
const CORE_REFUSALS = gatewayModule.CORE_REFUSALS ?? {}, { publicError } = gatewayModule;
import { EngineError } from '../../core/dist/errors.js';

function coreCodes() {
  const src = readFileSync(fileURLToPath(new URL('../../core/src/input.ts', import.meta.url)), 'utf8');
  const start = src.indexOf('export type IronTrellisErrorCode =');
  assert.ok(start >= 0, 'IronTrellisErrorCode not found in core/src/input.ts');
  const body = src.slice(start, src.indexOf(';\n', start)).replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const codes = [...body.matchAll(/"([A-Z][A-Z0-9_]*)"/g)].map((m) => m[1]);
  assert.ok(codes.length >= 40, `only ${codes.length} codes read: the type's shape changed`);
  return codes;
}

test('every core error code has an explicit public refusal (no fallback to GATEWAY_UNAVAILABLE), with a fixed path-free detail', () => {
  const codes = coreCodes();
  const missing = codes.filter((c) => !Object.hasOwn(CORE_REFUSALS, c));
  assert.deepEqual(missing, [], `core codes without a gateway entry: ${missing.join(', ')}`);
  const stale = Object.keys(CORE_REFUSALS).filter((c) => !codes.includes(c));
  assert.deepEqual(stale, [], `gateway entries for codes the core no longer has: ${stale.join(', ')}`);
  for (const code of codes) {
    // A message carrying a path and record content: none of it may reach the public form.
    const error = new EngineError(code, '/home/someone/secret/history.jsonl: {"secret":"value"}', { position: 3 });
    const r = publicError(error);
    if (code === 'COMMITTED_WITH_FINDING') { assert.equal(r.status, 'COMMITTED_WITH_FINDING'); continue; }
    assert.equal(r.status, 'REFUSED', code);
    assert.equal(r.reason, code, `${code} became ${r.reason}`);
    assert.equal(typeof r.detail, 'string', code);
    assert.ok(r.detail.length > 0 && r.detail.length <= 200, code);
    assert.doesNotMatch(JSON.stringify(r), /\/|secret/, `${code}: the error's message leaked: ${JSON.stringify(r)}`);
  }
});

test('the four named codes: ROLLBACK_DETECTED, HISTORY_IDENTITY_MISMATCH, ATTESTED_STATE_ROOT_MISMATCH by their own reason and detail', () => {
  for (const code of ['ROLLBACK_DETECTED', 'HISTORY_IDENTITY_MISMATCH', 'ATTESTED_STATE_ROOT_MISMATCH']) {
    const r = publicError(new EngineError(code, 'x'));
    assert.deepEqual({ status: r.status, reason: r.reason, detail: r.detail }, { status: 'REFUSED', reason: code, detail: CORE_REFUSALS[code] });
  }
  // STORAGE_UNAVAILABLE is the gateway's own code (attempt storage), not a core code: it keeps its reason and remedy.
  const s = publicError(Object.assign(new Error('x'), { code: 'STORAGE_UNAVAILABLE' }));
  assert.equal(s.reason, 'STORAGE_UNAVAILABLE');
  // A non-core, non-gateway code (an errno) still becomes GATEWAY_UNAVAILABLE.
  assert.equal(publicError(Object.assign(new Error('/x'), { code: 'ENOENT' })).reason, 'GATEWAY_UNAVAILABLE');
});
