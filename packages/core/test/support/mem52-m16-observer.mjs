// Additional M16 taps compose with the shared read observer. No production files are written.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {installReadObserver} from './mem52-read-observer.mjs';

let active, dutyScan, dutyQuery;
const base = new URL('../../src/', import.meta.url);
export const tap = {
  get rotation() { return active?.type === 'OWNER_KEYS_ROTATED'; },
  cold(position, delta) {
    if (!active) return;
    if (dutyScan) dutyScan.requests.push(position);
    if (!delta) return;
    assert.equal(delta, 1);
    active.cold.push(position);
    if (dutyScan) dutyScan.cold.push(position);
  },
  evidence(dutyId, operation) {
    if (!active) return operation();
    assert.equal(dutyScan, undefined);
    dutyScan = {dutyId, requests: [], cold: []};
    active.scans.push(dutyScan);
    try { return operation(); } finally { dutyScan = undefined; }
  },
  visit(id) { dutyQuery?.visits.push(id); },
  pinned(pins, current) {
    if (!dutyQuery) return;
    const keys = new Set(pins.keys());
    if (current) keys.add(current.key);
    const duties = [...keys].filter(key => typeof key === 'string' && key.startsWith('["duty",')).map(key => JSON.parse(key)[1]);
    if (duties.length > dutyQuery.peak.length) dutyQuery.peak = duties;
  },
  oldSet(keys, identify) {
    active.materialized.push(keys.length);
    return new Set(keys.map(identify));
  },
};

export function observeDutyQuery(operation) {
  dutyQuery = {visits: [], peak: []};
  try { return {...dutyQuery, counts: operation(), peak: dutyQuery.peak}; }
  finally { dutyQuery = undefined; }
}

export function installM16(control, publish, mode) {
  installReadObserver({
    onBegin(row) {
      active = {position: row.position, type: row.type, cold: [], scans: [], materialized: []};
    },
    onApplication(row, runtime) {
      assert.equal(active.cold.length, row.rereads, 'held cold loads and event counter differ');
      const counts = mode === 'full' ? runtime.frame.counts() : undefined;
      publish({...active, outcome: row.outcome, rereads: row.rereads, hydrations: row.hydrations,
        hydratedKinds: row.hydratedKinds, ...(counts && {eventPinnedBodyBytesPeak: counts.eventPinnedBodyBytesPeak,
          pinnedBodyBytesPeak: counts.pinnedBodyBytesPeak})});
      active = undefined;
    },
  });
  const changes = new Map();
  function change(file, from, to) {
    const url = new URL(file, base).href;
    changes.set(url, [...(changes.get(url) ?? []), [from, to]]);
  }
  // The held reader counts only authenticated cache misses. Include lookup paths which
  // bypass the array proxy, and distinguish the provisional event from its predecessors.
  change('held-event-backing.ts', 'value = this.#reader!.get(position);',
    'const before = this.#reader!.eventRereads; value = this.#reader!.get(position); m16.cold(position, this.#reader!.eventRereads - before);');
  change('duty-policy.ts', 'for (const e of dutyEvidenceEvents(state, dutyId, sourceIntentId)) { // :36-38',
    'm16.evidence(dutyId, () => { for (const e of dutyEvidenceEvents(state, dutyId, sourceIntentId)) { // :36-38');
  change('duty-policy.ts', '  return captureValue({ // :40-42', '  }); return captureValue({ // :40-42');
  change('history-facts-duty-summary.ts', 'const view=inspectDutyPolicyState(current,id)',
    'm16.visit(id); const view=inspectDutyPolicyState(current,id)');
  change('entity-frame.ts', '#sampleRetained(){', '#sampleRetained(){m16.pinned(this.#pinned,this.#current);');
  if (control === 'foreign') {
    change('state.ts','if(entityRuntime(s)===undefined&&!boundedForeignForks.has(s))',
      'if(m16.rotation)return m16.oldSet(foreignCredentials(s),identify); if(entityRuntime(s)===undefined&&!boundedForeignForks.has(s))');
  }
  if (control === 'walk') {
    // Add a previously unindexed full walk inside the real foreign-membership rule.
    change('state.ts', 'const indexed=foreignMembershipOf(s);',
      'if(m16.rotation)for(const event of s.events)void event.id; const indexed=foreignMembershipOf(s);');
  }
  return registerHooks({load(url, context, next) {
    const result = next(url, context);
    if (!changes.has(url)) return result;
    let source = Buffer.from(result.source).toString();
    for (const [from, to] of changes.get(url)) {
      assert.equal(source.split(from).length, 2, 'M16 observer site changed: '+from);
      source = source.replace(from, () => to);
    }
    return {...result, source: 'import {tap as m16} from '+JSON.stringify(import.meta.url)+';\n'+source};
  }});
}
