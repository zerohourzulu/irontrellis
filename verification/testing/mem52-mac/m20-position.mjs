// The original m20-position65 post-scan contrast on an authenticated table.
// Mutate only a private copy; initial fixture faults use the real scan in m20-readers.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFirstLine,lineFormatOf,parseLine} from '../../../packages/core/src/store.ts';
import {AuthenticatedEventReader,scanHistory,SegmentedPositionTable} from '../../../packages/core/src/s1/foundation.ts';
import {EVENT_TYPE_CODES} from '../../../packages/core/src/types.ts';
const source=fs.readFileSync(process.argv[2]), lines=source.toString().trimEnd().split('\n');
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'position-')), file=path.join(temp,'history.jsonl');
console.log('seed',createHash('sha256').update(source).digest('hex'));
try {
  for(const p of [0,Math.floor(lines.length/2),lines.length-1]) {
    fs.writeFileSync(file,source,{mode:0o600});
    const fd=fs.openSync(file,'r+');
    try {
      const table=new SegmentedPositionTable();
      const scan=scanHistory(fd,{lineFormatOf,readFirstLine,parseLine,onLine(r) {
        table.append({offset:r.offset,recordHash:r.recordHash,typeCode:EVENT_TYPE_CODES.get(r.event.type),
          timestamp:r.event.timestamp,id:r.event.id,eventLeaf:'0x'+'0'.repeat(64)});
      }});
      const reader=new AuthenticatedEventReader(fd,table,scan.format,parseLine,source.length,1);
      const expected=JSON.parse(lines[p]).event;
      assert.deepEqual(reader.get(p),expected);
      reader.get(p===0?1:0); // evict; next get is a physical read
      const at=table.get(p).offset+5;
      fs.writeSync(fd,Buffer.from([source[at]^1]),0,1,at);
      assert.throws(()=>reader.get(p),e=>{
        assert.equal(e.code,'HISTORY_CONFLICT');
        assert.deepEqual(e.detail,{reason:'CHANGED_DURING_RUN',position:p});
        console.log(JSON.stringify({position:p,code:e.code,detail:e.detail,message:e.message,
          changedSha256:createHash('sha256').update(fs.readFileSync(file)).digest('hex')}));
        return true;
      });
    }finally{fs.closeSync(fd);}
  }
}finally{fs.rmSync(temp,{recursive:true});}
