// The rows of ../was-it-sent-*.test.mjs, one file for each host. Expected answers: ../vectors/was-it-sent.txt.
// A row is red when an answer, a mark or the set of lines differs. An intended change goes into the file with
// ../vectors/generate-was-it-sent.mjs, so that the commit shows each changed answer.
import "../../../../scripts/test-runner-only.mjs";
import assert from 'node:assert/strict';
import { ENTRIES, HOSTS, claimsUnsent, factsFor, keyOf, marksOf, oneJob, onlyRemembered, parseLine, readTable, requestLost, sameProcessOf, sectionOf } from './was-it-sent.mjs';

/** Each line that differs, with the line of the file and today's. */
const differences = (expected, today) => {
  const old = new Map(expected.map(line => [parseLine(line).key, line])), now = new Map(today.map(line => [parseLine(line).key, line]));
  return [...new Set([...old.keys(), ...now.keys()])].filter(key => old.get(key) !== now.get(key)).map(key => '\n  file:  ' + (old.get(key) ?? '(no line)') + '\n  today: ' + (now.get(key) ?? '(no line)'));
};
const same = (section, expected, today) => { const found = differences(expected, today); assert.equal(found.length, 0, section + ': ' + found.length + ' lines differ' + found.join('')); };

export function hostRows(test, host) {
  const table = readTable(), linesOf = section => { const lines = table.get(section); assert.ok(lines, 'the file has the section: ' + section); return lines; };
  const askedAgain = entry => factsFor(entry).map(keyOf).filter(onlyRemembered);

  test('was it sent, ' + host + ': the file has each set of facts once, in order, and its marks fit the answers', () => {
    assert.deepEqual([...table.keys()].sort(), Object.keys(HOSTS).flatMap(one => ENTRIES.flatMap(entry => [sectionOf(one, entry), sameProcessOf(one, entry)])).sort());
    for (const entry of ENTRIES) {
      const section = sectionOf(host, entry), again = sameProcessOf(host, entry);
      assert.deepEqual(linesOf(section).map(line => parseLine(line).key), factsFor(entry).map(keyOf), section);
      assert.deepEqual(linesOf(again).map(line => parseLine(line).key), askedAgain(entry), again);
      for (const name of [section, again]) for (const line of linesOf(name)) { const parsed = parseLine(line); assert.equal(parsed.marks, marksOf(parsed), name + '\n' + line); }
    }
  });
  test('was it sent, ' + host + ': the process that sent the job does not send it again or call it unsent, and a lost request is an unknown outcome', () => {
    for (const entry of ENTRIES) for (const name of [sectionOf(host, entry), sameProcessOf(host, entry)]) for (const line of linesOf(name)) {
      const parsed = parseLine(line);
      if (name === sameProcessOf(host, entry) || requestLost(name, parsed.key)) assert.equal(claimsUnsent(parsed), false, name + '\n' + line);
    }
  });
  test('was it sent, ' + host + ': where the history or a file shows a sending, no call goes out, no permit is given, and the list does not say "no record"', () => {
    for (const entry of ENTRIES) for (const name of [sectionOf(host, entry), sameProcessOf(host, entry)]) for (const line of linesOf(name)) {
      const { key, answers } = parseLine(line), traced = !onlyRemembered(key), barrier = key.includes(' barrier ');
      assert.doesNotMatch(answers.fenced, /RECOVERY_PERMIT/, name + '\n' + line); if (traced) assert.doesNotMatch(answers.permitted, /RECOVERY_PERMIT/, name + '\n' + line);
      if (key.includes(' evidence ')) assert.deepEqual([answers.fenced, answers.permitted], ['refused DISPATCH_STARTED', 'refused DISPATCH_STARTED'], name + '\n' + line);
      if (/ calls?$/.test(answers.run)) assert.ok(!traced && (!barrier || key.includes(' unused ')), name + '\n' + line);
      if (/no record$/.test(answers.list)) assert.ok(!traced && !barrier && key.endsWith(' request') && name === sectionOf(host, entry), name + '\n' + line);
    }
  });
  test('was it sent, ' + host + ': run, status, reconcile-fenced and the relay list answer as the file says', async t => {
    const job = await oneJob(t, 'sent table');
    for (const entry of ENTRIES) {
      await t.test('relay entry: ' + entry, async () => same(sectionOf(host, entry), linesOf(sectionOf(host, entry)), await job.lines(host, entry, false)));
      await t.test('relay entry: ' + entry + '; asked by the process that sent the job', async () => {
        same(sameProcessOf(host, entry), linesOf(sameProcessOf(host, entry)), await job.lines(host, entry, true, onlyRemembered));
      });
    }
  });
}
