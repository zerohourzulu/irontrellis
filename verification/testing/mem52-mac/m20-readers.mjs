// Ports m20-corruption59, genesis61, formats62 and position65. A genesis
// hint and an authenticated random read have narrower domains than a replay.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {loadBytes,readGenesisLine,readFirstLine,lineFormatOf,parseLine} from '../../../packages/core/src/store.ts';
import {defaultReplayHooks} from '../../../packages/core/src/replay.ts';
import {replayHeldWithCombinedOwner} from '../../../packages/core/src/replay-held-combined-owner.ts';
import {openOrdinaryHeldReplay} from '../../../packages/core/src/ordinary-held-replay.ts';
import {AuthenticatedEventReader,scanHistory,SegmentedPositionTable} from '../../../packages/core/src/s1/foundation.ts';
import {EVENT_TYPE_CODES} from '../../../packages/core/src/types.ts';
const [corpus,files] = process.argv.slice(2);
const cases = fs.readFileSync(path.join(corpus,'cases.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
function observe(fn) {
  try {return fn();} catch (error) {
    if (!error?.code || error.code.startsWith('ERR_')) throw error;
    return {code:error.code, message:error.message, ...(error.detail===undefined?{}:{detail:error.detail})};
  }
}
const hints = new Map();
let mismatches = 0;
for (const row of cases) {
  const file = path.join(files,row.id+'.jsonl'), bytes = fs.readFileSync(file);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),row.sha256);
  const fd = fs.openSync(file,'r');
  const failures = [];
  function check(label,fn) {try {fn();} catch(e) {failures.push({label,reason:e.message});}}
  try {
    const ordinary = observe(() => {
      const r = loadBytes(bytes,defaultReplayHooks);
      if (r.error) throw r.error;
      return r.state ? {head:r.state.head,recordHash:r.recordHashes.at(-1)} : {empty:true};
    });
    const held = observe(() => {
      const r = replayHeldWithCombinedOwner(fd);
      try {
        if (r.scan.disposition === 'ORDINARY') {
          const o = openOrdinaryHeldReplay(fd,{label:file,witnessMode:false,
            companionBytes:{pin:fs.readFileSync(path.join(corpus,'seeds',row.format,'history.jsonl.head'))}});
          try {const s=o.source();return {head:s.logicalHead,recordHash:s.portableHeadRecordHash};} finally {o.close();}
        }
        return r.state ? r.withRead(()=>({head:r.state.head, recordHash:r.table.get(r.table.length-1).recordHash})) : {empty:true};
      } finally {r.recordView?.close();}
    });
    const genesis = observe(() => {
      const hint = readGenesisLine(file);
      return hint ? {genesisId:hint.event.id,format:hint.format} : {noHint:true};
    });
    let stage = 'scan';
    const position = observe(() => {
      const table = new SegmentedPositionTable();
      const scan = scanHistory(fd,{lineFormatOf,readFirstLine,parseLine,onLine(line) {
        table.append({offset:line.offset,recordHash:line.recordHash,typeCode:EVENT_TYPE_CODES.get(line.event.type),
          timestamp:line.event.timestamp,id:line.event.id,eventLeaf:'0x'+'0'.repeat(64)});
      }});
      if (scan.disposition !== 'FORMAT2') return {disposition:scan.disposition};
      const p = row.position ?? table.length-1;
      const reader = new AuthenticatedEventReader(fd,table,scan.format,parseLine,bytes.length,1,{byteLimit:1048576});
      stage = 'get';
      const event = reader.get(p);
      assert.deepEqual(reader.get(p),event);
      return {position:p,eventId:event.id,recordHash:table.get(p).recordHash,head:table.get(table.length-1).recordHash};
    });
    check('ordinary / held',()=>assert.deepEqual(held,ordinary));
    if (row.kind==='valid') hints.set(row.format,genesis);
    const over = row.kind==='length-8388609' && (row.position===0 || row.format==='format2');
    if (row.kind==='valid' || (row.kind.startsWith('length-') && !over)) {
      check('accept and preserve record head',()=>assert.equal(ordinary.recordHash,row.baselineHead));
    } else if (over) {
      check('length refusal',()=>{assert.equal(ordinary.code,'INVALID_HISTORY');assert.deepEqual(ordinary.detail,{position:row.position,reason:'LINE_TOO_LONG'});});
    } else if (row.kind==='empty') {
      check('ordinary empty',()=>assert.deepEqual(ordinary,{empty:true}));
    } else {
      check('refusal',()=>assert.equal(ordinary.code,'INVALID_HISTORY'));
      if (row.position!==null) check('fault position',()=>assert.equal(ordinary.detail?.position,row.position));
      if (row.kind==='cut') check('cut message',()=>assert.equal(ordinary.message,'history file has an incomplete record'));
      if (row.kind==='cap') check('size limit',()=>assert.match(ordinary.message,/exceeds the format's size limit/));
    }
    if (row.position===0 && over) check('genesis length refusal',()=>assert.deepEqual(genesis,ordinary));
    else if (row.kind==='empty') check('genesis empty',()=>assert.deepEqual(genesis,{noHint:true}));
    else if (row.position!==0 && row.kind!=='bom' || row.kind.startsWith('length-'))
      check('genesis hint',()=>assert.deepEqual(genesis,hints.get(row.format)));
    if (position.code) check('initial position scan',()=>assert.deepEqual(position,ordinary));
    else if (row.format==='format2' && !ordinary.empty) check('position reader',()=>assert.equal(position.head,row.baselineHead));
    console.log(JSON.stringify({id:row.id,sha256:row.sha256,ordinary,held,genesis,position,stage,failures}));
  } finally {fs.closeSync(fd);}
  mismatches += failures.length;
}
console.log(JSON.stringify({rows:cases.length,mismatches}));
process.exitCode = mismatches ? 1 : 0;
