// Instrument the equality operands at their point of use, as in the charged-append review probe.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {registerHooks, syncBuiltinESMExports} from 'node:module';

const compare = Symbol.for('mem52.chargedAppend');
registerHooks({load(url, context, next) {
  const loaded = next(url, context);
  if (!url.endsWith('/src/canonical-record-backing.ts')) return loaded;
  const source = String(loaded.source);
  const legacy = 'bodyText === canonicalRecordText(expected)';
  const current = 'timingSafeEqual(entry.leaf, expectedLeaf)';
  const call = source.includes(legacy) ? legacy : current;
  assert.equal(source.split(call).length, 2, 'locate the actual event comparison');
  const args = call === legacy ? 'bodyText, canonicalRecordText(expected)' : 'entry.leaf, expectedLeaf';
  return {...loaded, source: source.replace(call, 'globalThis[Symbol.for("mem52.chargedAppend")](position, '+args+')')};
}});

export function chargeAppend(ledger) {
  const nativeScope = ledger.withScratch, update = crypto.Hash.prototype.update, once = crypto.hash;
  const create = crypto.createHash, eventHashes = new WeakSet();
  crypto.createHash = function(...args) {
    const hash = create.apply(this, args);
    if (new Error().stack.split('\n')[2]?.includes('at withEventDigest (')) eventHashes.add(hash);
    return hash;
  };
  const scopes = [], comparisons = [], eventHashInputs = {buffers:0, staging:0};
  const stackLimit = Error.stackTraceLimit;
  Error.stackTraceLimit = Infinity;
  const nativeEncode = TextEncoder.prototype.encode;
  TextEncoder.prototype.encode = function(value) {
    const stack = new Error().stack;
    assert.ok(!/at (?:eventHashBytes|RecordChain\.push) \(/.test(stack.split('\n')[2]),
      'held source event materialized a full canonical UTF-8 representation');
    return nativeEncode.call(this, value);
  };
  let hashInputs = 0;
  ledger.withScratch = function(text, views, use, line) {
    return nativeScope.call(this, text, views, () => {
      scopes.push({views, line});
      try { return use(); } finally { scopes.pop(); }
    }, line);
  };
  const charged = (view, line = 'staging') => scopes.some(s => s.line === line && s.views.some(b => b.buffer === view.buffer &&
    b.byteOffset <= view.byteOffset && view.byteOffset + view.byteLength <= b.byteOffset + b.byteLength));
  globalThis[compare] = (position, left, right) => {
    if (typeof left === 'string') {
      return ledger.withScratch(left, [], () => ledger.withScratch(right, [], () => {
        comparisons.push({position, textUnits:[left.length, right.length]});
        return left === right;
      }, 'staging'), 'staging');
    }
    assert.ok(charged(left) && charged(right), 'both independently computed digest operands are live and charged');
    comparisons.push({position, digestBytes:[left.length, right.length]});
    return crypto.timingSafeEqual(left, right);
  };
  // Observe the native hash API. A reintroduced one-shot canonical body is charged
  // with the live overlay; every streamed record chunk must belong to an active scope.
  crypto.hash = function(algorithm, data, ...rest) {
    if (typeof data === 'string' && new Error().stack.includes('at leafOf (')) {
      return ledger.withScratch(data, [], () => once(algorithm, data, ...rest), 'staging');
    }
    return once(algorithm, data, ...rest);
  };
  crypto.Hash.prototype.update = function(data, ...args) {
    const stack = new Error().stack;
    if (ArrayBuffer.isView(data) && stack.includes('withRecordLeaf') && stack.split('\n')[2]?.includes('/state-records.ts:') &&
        !(data.byteLength === 1 && data[0] === 0)) {
      assert.ok(charged(data), 'canonical hash input has a live staging backing');
      hashInputs++;
    }
    if (eventHashes.has(this)) {
      const line = charged(data, 'buffers') ? 'buffers' : 'staging';
      assert.ok(charged(data, line), 'native event hash input is charged at consumption');
      eventHashInputs[line]++;
    }
    return update.call(this, data, ...args);
  };
  syncBuiltinESMExports();
  return {comparisons, eventHashInputs, get hashInputs(){return hashInputs;}, close() {
    Error.stackTraceLimit = stackLimit;
    TextEncoder.prototype.encode = nativeEncode;
    delete globalThis[compare];
    delete ledger.withScratch;
    crypto.Hash.prototype.update = update;
    crypto.createHash = create;
    crypto.hash = once;
    syncBuiltinESMExports();
  }};
}
