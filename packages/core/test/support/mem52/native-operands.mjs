// Inspect backing identities at the call boundary. Node builtins can be imported
// by name or through their default exports, so synchronize both on install/restore.
import assert from 'node:assert/strict';
import crypto, {Hash} from 'node:crypto';
import buffer from 'node:buffer';
import fs from 'node:fs';
import v8 from 'node:v8';
import {syncBuiltinESMExports} from 'node:module';
import {SelectorIndex} from '../../../src/selector-index.ts';
import allowlist from './native-allowlist.json' with {type:'json'};

export function inspectOperands(read) {
  const restore = [], calls = {}, missing = {}, allowed = new Set();
  const constants = new Map();
  let checking = false;
  function inspect(method, operands) {
    if (checking) return;
    const views = operands.filter(v => ArrayBuffer.isView(v) && v.byteLength > 0);
    if (!views.length) return;
    checking = true;
    try {
      const frame = new Error().stack.split('\n').slice(1).find(line =>
        !line.includes(import.meta.url) && !line.includes('node:'));
      const where = frame?.match(/\/packages\/core\/src\/(.+?:\d+):\d+\)?$/)?.[1];
      if (!where) return;
      const site = method + ' @ ' + where, known = new Set();
      const add = views => { for (const view of views) known.add(view.buffer); };
      read({provider:(_name,_line,views)=>add(views), scope:(_line,views)=>add(views), text(){}});
      calls[site] = (calls[site] ?? 0) + 1;
      for (const v of views) {
        if (known.has(v.buffer)) continue;
        const entry = allowlist.find(e => e.site === site && e.bytes === v.buffer.byteLength && v.byteLength === e.bytes);
        if (entry) {
          assert.ok(entry.kind === 'a' || (entry.kind === 'b' && entry.bytes <= 64));
          if (entry.kind === 'a') {
            if (constants.has(site)) assert.equal(constants.get(site), v.buffer, site);
            constants.set(site, v.buffer);
          }
          allowed.add(site);
        } else {
          const row = missing[site] ??= {count:0, bytes:v.byteLength, capacity:v.buffer.byteLength, stack:new Error().stack.split('\n').filter(l=>l.includes('/packages/core/src/')).slice(0,4).map(l=>l.split('/packages/core/src/')[1])};
          row.count++;
        }
      }
    } finally { checking = false; }
  }
  function wrap(object, method, label, operands) {
    const original = object[method];
    object[method] = function(...args) {
      inspect(label, operands(this,args));
      return original.apply(this,args);
    };
    restore.push(() => { object[method] = original; });
  }
  for (const name of ['copy','equals','compare','toString','write','fill','indexOf','includes'])
    wrap(Buffer.prototype,name,'Buffer#'+name,(self,args)=>[self,args[0]]);
  wrap(Buffer,'compare','Buffer.compare',(_,args)=>args);
  wrap(Uint8Array.prototype,'set','Uint8Array#set',(self,args)=>[self,args[0]]);
  for (const [object,method,label,index] of [
    [Hash.prototype,'update','Hash#update',0], [crypto,'hash','crypto.hash',1],
    [buffer,'isUtf8','isUtf8',0], [TextDecoder.prototype,'decode','TextDecoder#decode',0],
    [v8,'deserialize','v8.deserialize',0], [fs,'readSync','fs.readSync',1], [fs,'writeSync','fs.writeSync',1],
    ...['find','insert','delete'].map(name=>[SelectorIndex.prototype,name,'SelectorIndex#'+name,0]),
  ]) wrap(object,method,label,(_,args)=>[args[index]]);
  syncBuiltinESMExports();
  return {calls, allowed, verify(){
    assert.ok(Object.keys(calls).length > 0, 'no product operands observed');
    assert.deepEqual(missing, {}, JSON.stringify(missing));
  }, close(){ for (const undo of restore.reverse()) undo(); syncBuiltinESMExports(); }};
}
