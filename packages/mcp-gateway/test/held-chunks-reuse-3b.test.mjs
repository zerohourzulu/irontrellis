// MEM-01 3B commit H1 (3B notes 02 item (2); RSS-GAP-01): heldChunks reuses the command's read buffer across files instead
// of a fresh zeroed 1 MiB buffer per file. Rows:
//  STALE-TAIL  a short file read after a long one, with the same (reused) buffer, yields exactly bytesRead bytes: one chunk
//              of the short file's length and bytes, no leftover byte of the long file; an empty file yields no chunk.
//  ALIASING    a consumer holds chunk N of file A while another file is read (an interleaved generator, and a reader nested
//              in the consumer's callback): chunk N's bytes stay intact, because a buffer is lent to one reader at a time
//              and the second reader gets another; the rest of A then reads intact.
//  RETENTION   a chunk is valid only until its reader's next read or completion (slice-A review Low 3): a caller that
//              keeps bytes longer copies them, and the copy stays exact while the next file's chunk is active and after;
//              the kept view reads 0xA5 poison in the test build from its reader's end until the next reader starts, and
//              the next file's bytes once it has (shown, as the contract the comments now state).
//  SCOPE       outside a command scope, and for a smaller block, each reader has its own buffer, as before; inside, the
//              borrowed peak is one block for sequential reads and two for interleaved ones, as with per-file buffers.
// Contrasts: STALE-TAIL's reuse assertion and RETENTION fail on the parent (a fresh buffer per file); the mutants in the
// commit message: a whole-buffer yield (STALE-TAIL), a buffer shared while lent (ALIASING), no poison (RETENTION).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {openRoot,openChildFile,heldChunks,streamHeldFile,closeHeld} from '../dist/anchored-walk.js';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {borrowCommandBuffers,borrowCommandText,connectCommandBuffers,withCommandBufferAccounting,captureCommandBufferInputs} from '../dist/command-buffer-accounting.js';

const BLOCK=1024*1024;
function fixture(sizes){const dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'held-chunks-reuse-'));fs.chmodSync(dir,0o700);
  const data={};for(const [name,size] of Object.entries(sizes)){data[name]=randomBytes(size);fs.writeFileSync(path.join(dir,name),data[name],{mode:0o600});}
  const root=openRoot(dir),opened=[];
  const open=name=>{const f=openChildFile(root,name,1<<30);opened.push(f);return f;};
  const done=()=>{for(const f of opened)try{fs.closeSync(f.fd);}catch{}closeHeld(root);fs.rmSync(dir,{recursive:true,force:true});};
  return {data,open,done};
}
const copies=file=>{const out=[];for(const chunk of heldChunks(file))out.push({bytes:Buffer.from(chunk),length:chunk.length,buffer:chunk.buffer,offset:chunk.byteOffset});return out;};

test('STALE-TAIL a short file after a long one, same reused buffer: exactly bytesRead, no leftover byte; an empty file yields no chunk',()=>{
  const f=fixture({long:2*BLOCK+777,short:5,empty:0});
  try{withCommandBufferAccounting(()=>{
    const long=copies(f.open('long'));
    assert.deepEqual(long.map(c=>c.length),[BLOCK,BLOCK,777]);assert.ok(Buffer.concat(long.map(c=>c.bytes)).equals(f.data.long));
    const short=copies(f.open('short'));
    assert.equal(short.length,1);assert.equal(short[0].length,5,'exactly bytesRead');assert.ok(short[0].bytes.equals(f.data.short),'the short file\'s own bytes');
    assert.equal(short[0].offset,0);assert.equal(short[0].buffer,long[0].buffer,'the command\'s buffer was reused (else this row tests nothing)');
    assert.deepEqual(copies(f.open('empty')),[]);
    return {};});}
  finally{f.done();}
});

test('ALIASING a held chunk N stays intact while another file is read (interleaved generator, nested reader); the rest reads intact',()=>{
  const f=fixture({a:2*BLOCK+3,b:BLOCK+11,c:BLOCK+5});
  try{withCommandBufferAccounting(()=>{
    // Interleaved: generator 1 holds its first chunk while generator 2 reads a whole file.
    const g1=heldChunks(f.open('a')),held=g1.next().value;
    const b=copies(f.open('b'));assert.ok(Buffer.concat(b.map(c=>c.bytes)).equals(f.data.b));
    assert.ok(held.equals(f.data.a.subarray(0,BLOCK)),'chunk N of a is intact after b was read');
    assert.notEqual(b[0].buffer,held.buffer,'the second reader got another buffer');
    const first=Buffer.from(held),rest=[];for(const chunk of g1)rest.push(Buffer.from(chunk));assert.ok(Buffer.concat([first,...rest]).equals(f.data.a),'the rest of a reads intact');
    // Nested in the consumer's callback: a reader started inside onChunk.
    let checked=0;
    streamHeldFile(f.open('a'),chunk=>{const before=Buffer.from(chunk);const inner=copies(f.open('c'));assert.ok(Buffer.concat(inner.map(c=>c.bytes)).equals(f.data.c));
      assert.ok(chunk.equals(before),'the outer chunk is intact after a nested read');checked++;});
    assert.equal(checked,3);
    return {};});}
  finally{f.done();}
});

test('RETENTION a chunk is valid only until its reader\'s next read or completion; a caller that keeps the bytes copies them, and the copy stays exact while the next file\'s chunk is active',()=>{
  const f=fixture({a:BLOCK-1,b:BLOCK-1});
  try{withCommandBufferAccounting(()=>{
    let kept,copy;streamHeldFile(f.open('a'),chunk=>{kept=chunk;copy=Buffer.from(chunk);});
    assert.ok(copy.equals(f.data.a),'the explicit copy is a\'s bytes');
    assert.equal(kept.length,BLOCK-1);assert.ok(kept.every(x=>x===0xa5),'test build: from its reader\'s end, the kept view reads poison');
    const g=heldChunks(f.open('b')),active=g.next().value;
    assert.equal(active.buffer,kept.buffer,'the next reader reuses the buffer (else this row tests nothing)');
    assert.ok(active.equals(f.data.b),'the next file\'s active chunk is exactly its own bytes (independent fixture)');
    assert.ok(kept.equals(f.data.b),'the kept view now shows the next file\'s bytes: it was valid only until its reader completed');
    assert.ok(copy.equals(f.data.a),'the copy is exact while the next file\'s chunk is active');
    const rest=[];for(const chunk of g)rest.push(Buffer.from(chunk));assert.equal(rest.length,0);
    assert.ok(copy.equals(f.data.a),'and after the next reader completes');
    return {};});}
  finally{f.done();}
});

test('SCOPE outside a command scope and for a smaller block each reader has its own buffer; the borrowed peak is one block sequential, two interleaved',()=>{
  const f=fixture({a:BLOCK+1,b:BLOCK+1});
  try{
    const a=copies(f.open('a')),b=copies(f.open('b'));assert.notEqual(a[0].buffer,b[0].buffer,'no command scope: own buffers');
    const sequential=withCommandBufferAccounting(()=>{copies(f.open('a'));copies(f.open('b'));return {};});
    assert.equal(captureCommandBufferInputs(sequential).peakBytes,BLOCK);
    const mixed=withCommandBufferAccounting(()=>{copies(f.open('a'));
      const small1=[],small2=[];for(const c of heldChunks(f.open('a'),8192))small1.push(c.buffer);for(const c of heldChunks(f.open('b'),8192))small2.push(c.buffer);
      assert.notEqual(small1[0],small2[0],'an 8 KiB block is never lent');assert.equal(small1[0].byteLength,8192);return {};});
    assert.equal(captureCommandBufferInputs(mixed).peakBytes,BLOCK+8192,'idle reusable block plus a reader-owned short block');
    const interleaved=withCommandBufferAccounting(()=>{const g=heldChunks(f.open('a'));g.next();copies(f.open('b'));for(const _ of g);return {};});
    assert.equal(captureCommandBufferInputs(interleaved).peakBytes,2*BLOCK);
  }finally{f.done();}
});

for(const stage3A of [false,true])test(`held-file capacity across loans, replay and disconnect (stage3A=${stage3A})`,()=>{
  const f=fixture({one:1}), ledger=new OwnerMemoryLedger({stage3A});
  const bytes=()=>ledger.classifiedAllocationSamples().current.buffers;
  try{
    const result=withCommandBufferAccounting(()=>{
      const file=f.open('one');
      const first=heldChunks(file), chunk=first.next().value;
      first.return();
      const disconnect=connectCommandBuffers(ledger);
      assert.equal(bytes(),BLOCK,'idle at connection');
      assert.throws(()=>borrowCommandBuffers([chunk]),/OWNER_LEDGER_SHARED_BACKING/);
      const a=heldChunks(file), b=heldChunks(file);
      assert.equal(a.next().value.buffer,chunk.buffer);
      const second=b.next().value;
      assert.notEqual(second.buffer,chunk.buffer);
      const releaseAlias=borrowCommandBuffers([second]);
      assert.equal(bytes(),2*BLOCK,'two active loans and an alias');
      releaseAlias();
      a.return();
      assert.equal(bytes(),2*BLOCK,'one idle and one active');
      b.return();
      assert.equal(bytes(),2*BLOCK,'both idle');
      const c=heldChunks(file);
      assert.equal(c.next().value.buffer,second.buffer);
      c.return();
      disconnect();
      assert.equal(bytes(),0);
      borrowCommandText('after')();
      return {};
    });
    const totals=captureCommandBufferInputs(result);
    assert.equal(totals.peakBytes,2*BLOCK);
    assert.equal(totals.classifiedPeaks.buffers,2*BLOCK+10,'both idle stores overlap command text after disconnect');
    const next=withCommandBufferAccounting(()=>({}));
    assert.equal(captureCommandBufferInputs(next).peakBytes,0);
  }finally{ledger.close();f.done();}
});

test('failed pool allocation notification rolls back ownership and the next reader can retry',()=>{
  const ledger=new OwnerMemoryLedger({stage3A:true}), f=fixture({one:1});
  try{
    withCommandBufferAccounting(()=>{
      const disconnect=connectCommandBuffers(ledger), file=f.open('one');
      const failure=new Error('sample failed');
      ledger.sample=()=>{delete ledger.sample;throw failure;};
      assert.throws(()=>heldChunks(file).next(),error=>error===failure);
      assert.equal(ledger.classifiedAllocationSamples().current.buffers,0);
      for(const chunk of heldChunks(file))assert.equal(chunk.length,1);
      assert.equal(ledger.classifiedAllocationSamples().current.buffers,BLOCK);
      disconnect();
      return {};
    });
  }finally{ledger.close();f.done();}
});
