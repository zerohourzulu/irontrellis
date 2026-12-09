// m33-refusal127 and m33-ordinary-contrast236, in isolated CLI processes.
import {registerHooks} from 'node:module';
import assert from 'node:assert/strict';
const zero = process.env.MEM52_MEMORY === 'ordinary-zero';
const moduleName = zero ? 'experimental-command-memory.js' : 'history-memory-report.js';
const target = new URL('../../../packages/core/dist/'+moduleName,import.meta.url).href;
registerHooks({load(url,c,next) {
  const r=next(url,c);
  if (url !== target) return r;
  const raw=String(r.source);
  let needle, replacement;
  if (zero) {
    needle = "const maxRss = sample(); // after command-owned cleanup, immediately before final assembly";
    const keys = 'stateRecords migratedPrefixEvents indexEntries plannedPositions largestBody tables bodiesInMemory buffers staging commandTables eventCacheLineBytes hydratedBodyBytes pinnedBodyBytesPeak residentPopulationBodyBytes commandListEntries workFileLiveBytes workFileAppendedBytes workFileLength workFileCompactions deterministicBound'.split(' ');
    const zeros = JSON.stringify(Object.fromEntries(keys.map(k=>[k,0])));
    const start = raw.indexOf(needle);
    assert.ok(start>=0);
    const end = raw.slice(start);
    const mark = '...values, maxRss';
    assert.equal(end.split(mark).length,2);
    return {...r,source:raw.slice(0,start)+end.replace(mark,'...values, ...'+zeros+', maxRss')};
  }
  needle = 'export function finishCommandMemoryReport(command, mode, input, readMaxRssKiB = () => process.resourceUsage().maxRSS) {';
  const count=Number(process.env.MEM52_MEMORY);
  assert.ok(count===-1 || count===2**53);
  replacement = needle + "\n    if (mode === 'BOUNDED') input = {...input, tables: "+count+"};";
  assert.equal(raw.split(needle).length,2);
  return {...r,source:raw.replace(needle,replacement)};
}});
