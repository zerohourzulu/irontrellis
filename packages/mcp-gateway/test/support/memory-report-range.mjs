// The W3 AT-M33 seam changes one ledger input before the real report validation.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';

const target = new URL('../../../core/dist/history-memory-report.js', import.meta.url).href;
const count = Number(process.env.M33_TABLES);
assert.ok(count === -1 || count === 2 ** 53);
registerHooks({
  load(url, context, next) {
    const result = next(url, context);
    if (url !== target) return result;
    const source = String(result.source);
    const entry = 'export function finishCommandMemoryReport(command, mode, input, readMaxRssKiB = () => process.resourceUsage().maxRSS) {';
    assert.equal(source.split(entry).length, 2, 'expected one report assembly entry point');
    return {...result, source: source.replace(entry, entry + `\n    if (mode === 'BOUNDED') input = {...input, tables: ${count}};`)};
  },
});
