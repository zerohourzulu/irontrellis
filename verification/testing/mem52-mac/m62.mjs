// Port of m62-03. Use the retained signed and packed case, without a live gateway.
import assert from 'node:assert/strict';
import {types} from 'node:util';
import {packedCase} from './packed.mjs';
import {algorithmFor} from '../../../packages/mcp-gateway/src/data.ts';
import {factsView, verifyItem, RequestMismatch} from '../../../packages/mcp-gateway/src/verify-family.ts';

function checkGraph(value, seen = new Set()) {
  if (value === null || ['string', 'number', 'boolean'].includes(typeof value)) return;
  assert.equal(typeof value, 'object');
  assert.ok(!types.isProxy(value));
  if (seen.has(value)) return;
  seen.add(value);
  assert.ok(Object.isFrozen(value));
  const proto = Object.getPrototypeOf(value);
  assert.ok(Array.isArray(value) ? proto === Array.prototype : proto === null || proto === Object.prototype);
  assert.ok(!(['configurable','enumerable'].every(k=>Object.hasOwn(value,k)) &&
    ['value','get','set','writable'].some(k=>Object.hasOwn(value,k))), 'descriptor object');
  for (const key of Reflect.ownKeys(value)) {
    assert.equal(typeof key, 'string');
    assert.ok(!['fd','fileDescriptor','descriptor','next'].includes(key), key);
    const field = Object.getOwnPropertyDescriptor(value, key);
    assert.ok(Object.hasOwn(field, 'value'));
    checkGraph(field.value, seen);
  }
  return seen.size;
}

packedCase(process.argv[2], ({facts, item}) => {
  const identity = facts.identity(), algorithm = algorithmFor(identity.domain);
  const selector = {operationId:item.operationId, packedItem:{finalPosition:item.history.final.position}};
  let calls = 0;
  const unread = () => { calls++; throw Error('selector trap'); };
  const proxy = new Proxy(selector, {get:unread, ownKeys:unread, getPrototypeOf:unread, getOwnPropertyDescriptor:unread});
  const accessor = Object.defineProperty({...selector}, 'operationId', {get:unread});
  for (const [name, bad] of Object.entries({proxy, accessor, extra:{...selector, x:1},
    symbol:{...selector, [Symbol()]:1}, packedExtra:{...selector, packedItem:{...selector.packedItem, x:1}}})) {
    assert.throws(() => facts.recordReads([bad]), error => {
      assert.equal(error.code, 'INVALID_INPUT');
      assert.equal(error.message,'INVALID_INPUT');
      assert.equal(error.mayHaveCommitted,false);
      console.log(name, error.code, error.message, JSON.stringify(error.detail));
      return true;
    });
  }
  assert.equal(calls, 0);
  const batch = facts.recordReads([selector]), [row] = batch.rows;
  assert.ok(facts.issued(batch));
  assert.deepEqual(JSON.parse(JSON.stringify(row.selector)), selector);
  selector.packedItem.finalPosition++;
  assert.equal(row.selector.packedItem.finalPosition, item.history.final.position);
  const view = factsView(row.operation, row.selector.packedItem, algorithm);
  assert.deepEqual(verifyItem(view, identity.historyId, item), {ok:true});
  assert.throws(() => factsView(row.operation, selector.packedItem, algorithm), RequestMismatch);
  const other = facts.recordReads([{operationId:item.operationId, packedItem:null}]);
  const verdict = verifyItem(factsView(other.rows[0].operation, undefined, algorithm), identity.historyId, item);
  assert.deepEqual(verdict, {ok:false, kind:'EVIDENCE_INVALID', reason:'REQUEST_MISMATCH'});
  const absent = facts.recordReads([{operationId:'operation:absent', packedItem:null}]);
  const missing = absent.rows[0].operation;
  assert.equal(Object.hasOwn(missing,'consumption'), false);
  assert.equal(Object.hasOwn(Object.prototype,'consumption'), false);
  Object.defineProperty(Object.prototype,'consumption',{value:{eventId:'forged'},configurable:true});
  try {
    assert.equal(missing.consumption, undefined);
    assert.equal(factsView(missing, undefined, algorithm).final(missing.intentId), undefined);
  } finally { delete Object.prototype.consumption; }
  for (const value of [row, row.operation, batch, batch.rows, identity, identity.head]) {
    assert.throws(() => { value.mutation = true; }, TypeError);
  }
  console.log(JSON.stringify({trapsAndGetterCalls:calls, verdict,
    objectsInspected:[batch, other, absent, identity].map(value => checkGraph(value))}));
});
