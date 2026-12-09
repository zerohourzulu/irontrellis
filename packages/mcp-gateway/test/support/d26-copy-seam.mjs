// MEM-01 3B commit 1 (D26, 3B-R12; TESTS-06 C10), Builder's coding agent, 19 Nov 2026. The copy seam: between snapshot
// creation's plan and its copy (WALK.between stage "plan", after the completed replay), the next held reader of the history
// file (the snapshot's own copy) receives other bytes. The real read still runs to its end with every check (EOF, confirmFile
// against the open-time identity), so the source file and its identity stay unchanged: only what the copy reads differs.
// Used in-process and, through node --import, by the ops CLI child (snapshot-d26-copy-identity.test.mjs).
import {basename} from 'node:path';
import {WALK} from '#test-seams';

const lines=b=>{const out=[];let at=0;while(at<b.length){const end=b.indexOf(10,at);const stop=end<0?b.length:end+1;out.push(b.subarray(at,stop));at=stop;}return out;};
/** Swap the first two keys of a JSON line: the same bytes in another order (same length; parses to the same event). */
const reorder=line=>{const text=line.toString('utf8'),body=text.endsWith('\n')?text.slice(0,-1):text,o=JSON.parse(body),k=Object.keys(o);
  const swapped={[k[1]]:o[k[1]],[k[0]]:o[k[0]]};for(const key of k.slice(2))swapped[key]=o[key];
  const out=Buffer.from(JSON.stringify(swapped)+(text.endsWith('\n')?'\n':''),'utf8');
  if(out.length!==line.length||out.equals(line))throw new Error('reorder must keep the length and change the bytes');return out;};
/** The changes, each from the bytes the replay judged (b). The last line (the head event) is kept by all but truncate. */
export const CHANGES=Object.freeze({
  // other length: the replayed bytes and then their last line again (a pure append)
  append:b=>{const all=lines(b);return Buffer.concat([b,all[all.length-1]]);},
  // other length: the replayed bytes without their last line
  truncate:b=>{const all=lines(b);return b.subarray(0,b.length-all[all.length-1].length);},
  // equal length: one hex digit of the first line's previousHash or recordHash changed (bytes that do not replay)
  flip:b=>{const out=Buffer.from(b),at=out.indexOf('0x')+2;out[at]=out[at]===0x30?0x31:0x30;return out;},
  // equal length, equal replayed head: line 1 reserialized with two keys swapped (it parses to the same event)
  reorder:b=>{const all=lines(b);return Buffer.concat([all[0],reorder(all[1]),...all.slice(2)]);},
});
function* substitute(chunks,change,log){
  const parts=[];for(const chunk of chunks)parts.push(Buffer.from(chunk));
  const real=Buffer.concat(parts),copied=CHANGES[change](real);
  log?.({change,realBytes:real.length,copiedBytes:copied.length});
  yield copied;
}
/** Arm the seam for one snapshot: the history copy after the plan gets CHANGES[change] of the bytes it read. */
export function armCopySeam(historyName,change,log){
  if(!Object.hasOwn(CHANGES,change))throw new Error('unknown change '+change);
  WALK.between=stage=>{if(stage!=='plan')return;delete WALK.between;
    WALK.chunks=(path,chunks)=>{if(basename(path)!==historyName)return chunks;delete WALK.chunks;return substitute(chunks,change,log);};};
}
export function disarmCopySeam(){delete WALK.between;delete WALK.chunks;}
