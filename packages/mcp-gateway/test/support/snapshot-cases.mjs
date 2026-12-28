// Real gateway cases for the snapshot rows, made with the functions of any edition: this one's (snapshot-records.test.mjs) or a
// published one's. The upstream is the demo's own; its control file makes a long reply or loses one.
import { rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const HARD_TITLE = 'Zeile eins\nZeile zwei\r\n\tTab "Zitat" \\ Ende \x01 \x7f \u{2028} Überprüfung 調査 \u{1f680} e\u{301}';
/** A reply of over 10,000 bytes with line breaks and several scripts. */
const LONG = { lines: Array.from({ length: 130 }, (_, n) => `${n}: Prüfung\nпроверка\t調査 \u{1f680} ${'x'.repeat(40)}`), numbers: [0, -1, 9007199254740991], none: null, empty: {} };
/**
 * One case with finished calls and, last, one whose reply was lost. `edition` holds createDemoCase and createGateway.
 * perCall: four recorded calls; otherwise the two exactly-once jobs.
 */
export async function caseWithCalls(edition, directory, { perCall = false, lost = true } = {}) {
  const f = await edition.createDemoCase(directory, perCall ? { mode: 'per-call', recordCalls: true } : {});
  const control = (value) => { const file = join(directory, 'tickets.control.json'); if (value === undefined) rmSync(file, { force: true }); else writeFileSync(file, JSON.stringify(value), { mode: 0o600 }); };
  const gateway = await edition.createGateway({ ...f.config, local: f.local }), statuses = [];
  const run = async (name, args) => { const answer = await gateway.run(name, args); statuses.push(answer.status); };
  try {
    await run('read_incident', { document: 'incident' });
    if (perCall) {
      await run('create_incident_ticket', { title: HARD_TITLE });
      control({ report: LONG });
      await run('create_incident_ticket', { title: 'long' });
    }
    control(lost ? { crash: true } : undefined);
    await run('create_incident_ticket', { title: lost ? 'lost \n 調査' : HARD_TITLE });
  } finally { control(undefined); await gateway.close(); f.owner.close(); }
  return { ...f, statuses, location: { historyFile: f.local.historyFile, storage: f.config.storage } };
}
