// Writes today's answers into was-it-sent.txt; the lines that begin with # stay as they are. Read each changed line before you commit it.
// A changed line that turns a refusal or "unknown" into something milder needs a maintainer's word before the file is
// renewed; name each such line. They are printed at the end.
//   node ../../scripts/with-test-seams.mjs test/vectors/generate-was-it-sent.mjs
import "../../../../scripts/test-runner-only.mjs";
import { readFileSync, writeFileSync } from 'node:fs';
import { ENTRIES, HOSTS, TABLE, milder, oneJob, onlyRemembered, parseLine, readTable, sameProcessOf, sectionOf } from '../support/was-it-sent.mjs';

const cleanup = [], job = await oneJob({ after: work => cleanup.push(work) }, 'generate');
const intro = readFileSync(TABLE, 'utf8').split('\n').filter(line => line.startsWith('#')), first = [], second = [], old = readTable();
try {
  for (const host of Object.keys(HOSTS)) for (const entry of ENTRIES) {
    first.push('', '== ' + sectionOf(host, entry), ...await job.lines(host, entry, false));
    second.push('', '== ' + sameProcessOf(host, entry), ...await job.lines(host, entry, true, onlyRemembered));
  }
} finally { for (const work of cleanup) await work(); }
const text = [...intro, ...first, ...second, ''].join('\n'); writeFileSync(TABLE, text); let count = 0;
for (const [section, lines] of readTable(text)) {
  const before = new Map((old.get(section) ?? []).map(parseLine).map(line => [line.key, line.answers]));
  for (const { key, answers } of lines.map(parseLine)) for (const change of before.has(key) ? milder(before.get(key), answers) : []) { count++; console.log('MILDER  ' + section + '\n  ' + key + '\n  ' + change); }
}
console.log(count + ' answers became milder' + (count === 0 ? '.' : ": each needs a maintainer's word before you commit the file."));
