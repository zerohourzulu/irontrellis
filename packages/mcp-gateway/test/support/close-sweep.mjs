// PCQ-200-01 structural (Coordinator 111359Z item 2b / 121321Z): the successive-observation expiry sweep's tools. A run is
// recorded through the live CLOSE_BUDGET seam (every checkpoint, with whether it was inside a mandatory unit); a forced run
// makes exactly one observation expire. Independent of the checkpoints, the watch counts what starts after the expiry: every
// directory listing (readdirSync, opendirSync), every pass over the history events, and every pass over the admissions.
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { CLOSE_BUDGET } from '#test-seams';

/** Observe every checkpoint; `force(i)` (0-based count of observations so far) returns true to expire that one. */
export function observe(t, force = () => false) {
  const seen = [];
  let expiredAt;
  CLOSE_BUDGET.observe = (id, mandatory) => {
    const i = seen.length;
    seen.push({ id, mandatory, afterExpiry: expiredAt !== undefined });
    if (expiredAt === undefined && force(i, id, mandatory)) { if (!mandatory) expiredAt = i; return true; }
    return false;
  };
  t.after(() => { delete CLOSE_BUDGET.observe; });
  return { seen, expiredAt: () => expiredAt, stop: () => { delete CLOSE_BUDGET.observe; } };
}

/** Count listings, history-event passes and admission passes, split at the forced expiry (`isExpired()`). */
export function watch(t, isExpired) {
  const fs = createRequire(import.meta.url)('node:fs'), realReaddir = fs.readdirSync, realOpendir = fs.opendirSync;
  const after = [];
  fs.readdirSync = function watchedReaddir(path, ...rest) { if (isExpired()) after.push(`readdir ${path}`); return realReaddir.call(this, path, ...rest); };
  fs.opendirSync = function watchedOpendir(path, ...rest) { if (isExpired()) after.push(`opendir ${path}`); return realOpendir.call(this, path, ...rest); };
  syncBuiltinESMExports();
  t.after(() => { fs.readdirSync = realReaddir; fs.opendirSync = realOpendir; syncBuiltinESMExports(); });
  /** The state with its events and admissions watched: any pass started after the expiry is recorded. */
  const state = (s) => {
    const events = new Proxy(s.events, { get(target, key, receiver) {
      if (isExpired() && (key === Symbol.iterator || key === 'length' || key === 'forEach' || key === 'map' || key === 'filter' || key === 'some' || key === 'find')) after.push(`events.${String(key)}`);
      return Reflect.get(target, key, receiver);
    } });
    class Watched extends Map {
      keys() { if (isExpired()) after.push('admissions.keys'); return super.keys(); }
      values() { if (isExpired()) after.push('admissions.values'); return super.values(); }
      entries() { if (isExpired()) after.push('admissions.entries'); return super.entries(); }
      forEach(...a) { if (isExpired()) after.push('admissions.forEach'); return super.forEach(...a); }
      [Symbol.iterator]() { if (isExpired()) after.push('admissions.iterator'); return super.entries(); }
    }
    return { ...s, events, intentAdmissions: new Watched(s.intentAdmissions) };
  };
  return { after, state, stop: () => { fs.readdirSync = realReaddir; fs.opendirSync = realOpendir; syncBuiltinESMExports(); } };
}
