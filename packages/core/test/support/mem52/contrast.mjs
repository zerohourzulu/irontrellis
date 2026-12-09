// Test process only. Change real algorithms at reviewed anchors. Ambiguous/drifting source fails at load.
import {registerHooks} from 'node:module';
import {fileURLToPath} from 'node:url';
import fs from 'node:fs';
const mode=process.env.MEM52_MUTANT;
const edits={
  eviction:['entity-frame.ts',[['if (this.#cachedBytes <= retainBodyBytes) break;','break; // eviction disabled for this contrast']]],
  evidence:['authority-evidence.ts',[
    ['bindingPositions: positionBacking?.index("binding")??new Map(),','bindingPositions: new Map(),'],
    ['ctx.bindingReady && !(BOUNDED_CONTEXTS.has(ctx) && isIntentEvent(event.type))','ctx.bindingReady'],
    ['if (!(BOUNDED_CONTEXTS.has(ctx) && isIntentEvent(event.type))) indexBindingEvent','indexBindingEvent'],
    ['if(!BOUNDED_CONTEXTS.has(ctx)){yield*ctx.bindingPositions.get(key)??[];return;}','{yield*ctx.bindingPositions.get(key)??[];return;}']]],
  edition02:['history-memory-report.ts',[['[140,n],[32,m],[176,r-n]','[140,n],[176,r-n]']]],
  // One reported table byte count is replaced with the visible length of a subview.
  used:['owner-memory-ledger.ts',[['this.#observeBuffers?.(this.#classCurrent,this.#boundedCurrent);',
    'this.#observeBuffers?.({...this.#classCurrent,tables:this.#classCurrent.tables===1024?8:this.#classCurrent.tables},this.#boundedCurrent);',2]]],
};
if(!Object.hasOwn(edits,mode))throw Error('unknown memory contrast');
const [file,replacements]=edits[mode], target=new URL('../../../src/'+file,import.meta.url).href;
let loaded=false;
registerHooks({load(url,context,next){
  if(url!==target)return next(url,context);
  let source=fs.readFileSync(fileURLToPath(url),'utf8');
  for(const [before,after,n=1] of replacements){
    if(source.split(before).length!==n+1)throw Error('contrast source mismatch '+file);
    source=source.replaceAll(before,after);
  }
  loaded=true;return {format:'module-typescript',source,shortCircuit:true};
}});
process.on('exit',()=>{if(!loaded){console.error('contrast target never loaded');process.exitCode=2;}});
