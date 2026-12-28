import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { forkArray } from '../src/fork-array.ts';

test('append-only array fork does not copy or read its existing prefix',()=>{
  let reads=0;const raw=Array.from({length:10000},(_,i)=>i);
  const base=new Proxy(raw,{get(t,p,r){if(typeof p==='string'&&/^\d+$/.test(p))reads++;return Reflect.get(t,p,r);}});
  const fork=forkArray(base); assert.ok(Array.isArray(fork)); fork.push(10000,10001);
  assert.equal(reads,0);assert.equal(raw.length,10000);assert.equal(fork.length,10002);
  assert.deepEqual(fork.slice(9998),[9998,9999,10000,10001]);
  assert.deepEqual(Object.keys(fork).slice(-2),['10000','10001']);
  const nested=forkArray(fork);nested.push(10002);assert.equal(fork.length,10002);assert.equal(nested.at(-1),10002);
});
test('fallback mutation, sparse arrays and freeze match a normal slice',()=>{
  for (const operation of [a=>a.pop(),a=>a.shift(),a=>a.unshift(8),a=>a.reverse(),a=>a.sort((x,y)=>y-x),a=>{a.length=1;},a=>{a[8]=9;},a=>{delete a[1];},a=>Object.defineProperty(a,'1',{value:11,writable:true,configurable:true,enumerable:true})]) {
    const source=[1,,3], actual=forkArray(source), expected=source.slice();
    operation(actual);operation(expected);assert.deepEqual(actual,expected);assert.deepEqual(source,[1,,3]);
  }
  const source=[1,,3], f=forkArray(source);assert.equal(1 in f,false);assert.deepEqual(Object.keys(f),['0','2']);
  f.push(4);f[0]=7;assert.equal(1 in f,false);assert.deepEqual(Object.keys(f),['0','2','3']);
  const q=forkArray(source);Object.freeze(q);assert.deepEqual(q,source);assert.ok(Object.isFrozen(q));
});
test('prototype changes preserve inherited numeric properties on holes',()=>{
  const source=[1,,3], actual=forkArray(source), expected=source.slice(), proto=Object.create(Array.prototype);
  proto[1]=77;Object.setPrototypeOf(actual,proto);Object.setPrototypeOf(expected,proto);
  assert.equal(1 in actual,true);assert.equal(actual[1],77);assert.deepEqual(actual.slice(),expected.slice());
});
