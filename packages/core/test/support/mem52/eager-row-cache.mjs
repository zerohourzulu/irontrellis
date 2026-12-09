// Test-only behavioral control. Keep the entire writer and both cache budgets.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
registerHooks({
  load(url, context, next) {
    const loaded = next(url, context);
    if (!url.endsWith('/s1/row-bytes-cache.ts')) return loaded;
    const source = String(loaded.source), lazy = 'const target=Math.min(pages,this.#maxSlabs);';
    assert.equal(source.split(lazy).length, 2);
    return {...loaded, source: source.replace(lazy, 'const target=this.#maxSlabs;')};
  }
});
