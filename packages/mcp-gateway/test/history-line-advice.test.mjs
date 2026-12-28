// MR-341 (P1), MR-346 (L10): a history line rewritten by another tool (not canonical, a duplicate key, a mixed line ending) is refused by the gateway's snapshot,
// verify and inspect with Core's fixed template: the content is intact, IronTrellis has not changed the file, and the next step is
// `irontrellis verify --report-lines`. The test runs that command on the same file, so the advice is proven to work.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {closeSync, openSync} from 'node:fs';
import {openHistoryStore} from '../../core/src/store.ts';
import {FORMAT2, scanHistory} from '../../core/src/s1/foundation.ts';
import {publicRefusalDiagnostic} from '../dist/snapshot-public-error.js';
import {completeRefusal, opsDetailBody} from '../dist/refusal-complete.js';
import {publicError} from '../dist/gateway.js';
import {tracked} from './support/tmp.mjs';

const CLI = fileURLToPath(new URL('../../cli/bin/irontrellis.mjs', import.meta.url));
const D26 = readFileSync(fileURLToPath(new URL('./fixtures/d26-snapshot-copy/ordinary/history.jsonl', import.meta.url)), 'utf8').split('\n').filter(Boolean);
const once = (s, from, to) => { assert.equal(s.split(from).length, 2, from); return s.replace(from, () => to); };
const CASES = [
  {name: 'not canonical', reason: 'NOT_CANONICAL', kind: 'NOT_AS_WRITTEN', edit: (lines) => { lines[2] = lines[2].replaceAll('":', '": '); }, position: 2, line: 3, finding: /not in canonical form/},
  {name: 'duplicate key', reason: 'DUPLICATE_KEY', kind: 'DUPLICATE_FIELD', edit: (lines) => { lines[1] = once(lines[1], '"data":{', '"data":{"principalId":"other",'); }, position: 1, line: 2, finding: /duplicate key/},
  // MR-346 (L10): one CRLF line in an LF file (the fixture is a legacy-format history, whose lines share record 0's ending).
  {name: 'line ending', reason: 'LINE_ENDING', kind: 'LINE_ENDING', edit: (lines) => { lines[2] = lines[2] + '\r'; }, position: 2, line: 3, finding: /line ending differs from record 0/},
];
const UNUSABLE = 'This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.';

for (const c of CASES) {
  test('MR-341: a line rewritten by another tool (' + c.name + '): the template, its position, and a next step that lists the line', (t) => {
    const dir = tracked(mkdtempSync(join(tmpdir(), 'it-line-advice-')));
    t.after(() => rmSync(dir, {recursive: true, force: true}));
    const lines = [...D26]; c.edit(lines);
    const history = join(dir, 'history.jsonl');
    writeFileSync(history, lines.join('\n') + '\n');
    let error;
    try { openHistoryStore(history, {trust: 'FULL_REPLAY', witness: false}).state(); } catch (e) { error = e; }
    assert.equal(error?.code, 'INVALID_HISTORY', String(error));
    assert.equal(error.detail?.reason, c.reason);
    for (const op of ['snapshot', 'verify', 'inspect']) {
      const d = publicRefusalDiagnostic(error, op);
      assert.equal(d.reason, 'INVALID_HISTORY');
      assert.equal(d.errorReason, c.reason, op);
      assert.equal(d.position, c.position, op);
      assert.match(d.detail, c.finding, op);
      assert.match(d.detail, /IronTrellis has not changed the file\./, op);
      assert.doesNotMatch(d.detail, /damaged/, op + ': the content is intact, not damaged');
      assert.match(d.nextStep, /^Run `irontrellis verify --report-lines` to list every affected line/, op);
      assert.doesNotMatch(d.nextStep, /Stop writers and keep the history as evidence/, op);
      assert.ok(!d.detail.includes('..') && !d.nextStep.includes('..'), op + ': no double period');
      // MR-346 (L10): verify reads a snapshot directory: its step also says the snapshot is not usable.
      if (op === 'verify') assert.ok(d.nextStep.endsWith(' ' + UNUSABLE), d.nextStep); else assert.ok(!d.nextStep.includes(UNUSABLE), op);
    }
    // MR-346 (M4): the ops commands' generic branch gives the same finding and next step, never "damaged".
    const ops = completeRefusal(error, {operation: 'inspect'});
    assert.equal(ops.reason, 'INVALID_HISTORY');
    assert.equal(ops.errorReason, c.reason);
    assert.match(ops.detail, new RegExp('^The history file is not as IronTrellis wrote it: record ' + c.position + ': '));
    assert.match(ops.detail, c.finding);
    assert.doesNotMatch(ops.detail, /damaged|\.\./);
    assert.match(ops.nextStep, /^Run `irontrellis verify --report-lines` to list every affected line/);
    // MR-346 (a): the MCP client (the agent) is given the short finding and the closed code, never a command or restore advice;
    // its step is to stop and report the code to its operator.
    const agent = publicError(error, 'NOT_DISPATCHED');
    assert.equal(agent.reason, 'INVALID_HISTORY');
    assert.match(agent.detail, c.finding);
    assert.ok(agent.detail.endsWith('Code: ' + c.reason + '.'), agent.detail);
    assert.doesNotMatch(agent.detail, /irontrellis verify|--report-lines|restore|backup|\.\./, 'agent detail: ' + agent.detail);
    assert.equal(agent.nextStep, 'Stop, and report ' + c.reason + ' to the operator of this gateway.');
    // The advice works: the named command lists the line.
    const r = spawnSync(process.execPath, [CLI, 'verify', '--history', history, '--report-lines', '--json'], {encoding: 'utf8', timeout: 60_000, env: {...process.env, NO_COLOR: '1'}});
    assert.equal(r.status, 1, r.stderr);
    const found = JSON.parse(r.stdout).reportLines.findings.map((f) => [f.line, f.recordIndex, f.kind]);
    assert.deepEqual(found, [[c.line, c.position, c.kind]], 'irontrellis verify --report-lines lists the rewritten line');
  });
}

// MR-342 (2), MR-346 (L11): READER_FAILURE is how Core wraps an unexpected non-Engine error (s1/foundation.ts, the scan's parser
// wrapper: "record N: <message>" with closedReason of no closed reason). Its text (which can name a path or a value) never reaches
// the public detail: the generic sentence only, with the closed reason as errorReason. The error is Core's own, not built here.
test('MR-342, MR-346: READER_FAILURE from Core\'s own wrapping carries no wrapped message into public detail, on every command and in completeRefusal', (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), 'it-reader-failure-')));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const history = join(dir, 'history.jsonl');
  writeFileSync(history, '{"version":"irontrellis-event/2"}\n');
  const fd = openSync(history, 'r');
  let wrapped;
  try {
    scanHistory(fd, {lineFormatOf: () => FORMAT2, onLine: () => {},
      parseLine: () => { throw new TypeError("Cannot read properties of undefined (reading 'acme-secret') at /home/alice/case/history.jsonl"); }});
  } catch (e) { wrapped = e; } finally { closeSync(fd); }
  assert.equal(wrapped?.code, 'INVALID_HISTORY', String(wrapped));
  assert.equal(wrapped.detail?.reason, 'READER_FAILURE', 'Core wraps a non-Engine error as READER_FAILURE');
  assert.match(wrapped.message, /^record 0: .*acme-secret.*\/home\/alice/, 'the wrapped text is in Core\'s own message (an SDK caller sees it)');
  for (const op of ['snapshot', 'verify', 'inspect']) {
    const d = publicRefusalDiagnostic(wrapped, op);
    assert.equal(d.errorReason, 'READER_FAILURE', op);
    assert.match(d.detail, /^The history file is damaged, out of order or fails a signature or hash check\./, op);
    for (const leak of ['acme-secret', 'alice', 'TypeError', 'history.jsonl']) assert.ok(!d.detail.includes(leak), op + ' leaks ' + leak + ': ' + d.detail);
  }
  const c = completeRefusal(wrapped, {operation: 'inspect'});
  assert.equal(c.errorReason, 'READER_FAILURE');
  for (const leak of ['acme-secret', 'alice', 'TypeError']) assert.ok(!JSON.stringify(c).includes(leak), 'completeRefusal leaks ' + leak + ': ' + JSON.stringify(c));
  const agent = publicError(wrapped, 'NOT_DISPATCHED');
  for (const leak of ['acme-secret', 'alice', 'TypeError']) assert.ok(!JSON.stringify(agent).includes(leak), 'publicError leaks ' + leak + ': ' + JSON.stringify(agent));
});

// MR-346 (M3): a subreason outside Core's closed set never becomes errorReason, on any surface; a replay rejection's code is its
// own field (rejectionCode) beside HISTORY_REJECTED.
// MR-430 L-8 (expectation flip): the example code is a ReplayCode (EVENT_DATA_INVALID; GRANT_DENIED is not one).
test('MR-346: errorReason for INVALID_HISTORY is only a closed reason; a rejection code is rejectionCode', async () => {
  const {EngineError} = await import('../../core/src/errors.ts');
  const open = new EngineError('INVALID_HISTORY', 'history file has an incomplete record', {reason: 'NOT_A_CLOSED_REASON'});
  for (const op of ['snapshot', 'verify', 'inspect']) assert.equal(publicRefusalDiagnostic(open, op).errorReason, undefined, op);
  assert.equal(completeRefusal(open, {operation: 'inspect'}).errorReason, undefined);
  const rejected = new EngineError('INVALID_HISTORY', 'history rejected at position 4: EVENT_DATA_INVALID (actor carol has no grant)', {position: 4, reason: 'HISTORY_REJECTED', code: 'EVENT_DATA_INVALID'});
  const d = publicRefusalDiagnostic(rejected, 'inspect');
  assert.equal(d.errorReason, 'HISTORY_REJECTED');
  assert.equal(d.rejectionCode, 'EVENT_DATA_INVALID');
  assert.equal(d.position, 4);
  assert.equal(completeRefusal(rejected, {operation: 'inspect'}).errorReason, 'HISTORY_REJECTED');
});

// Coordinator condition on the MR-346 clip fix: only a text EXACTLY equal to the line-refusal sentence (Core's fixed template
// constants) is printed whole; a text that starts with it and then carries file text is clipped like any other detail.
test('ops detail: only the exact line-refusal sentence escapes the 300-character clip', async () => {
  const {LINE_REFUSAL_TEMPLATES} = await import('../../core/src/history-reader-text.ts');
  const fileText = ' ' + 'f'.repeat(400) + ' {"secret":"from the file"}';
  let longer = 0;
  for (const code of ['NOT_CANONICAL', 'DUPLICATE_KEY', 'LINE_ENDING']) {
    const sentence = 'The history file is not as IronTrellis wrote it: record 2: ' + LINE_REFUSAL_TEMPLATES[code].finding;
    if (sentence.length > 300) longer++;
    assert.equal(opsDetailBody(sentence, sentence), sentence, code + ': the exact sentence is whole');
    for (const [what, text] of [['the sentence followed by file text', sentence + fileText], ['a near-match (one character changed) followed by file text', sentence.slice(0, -1) + '!' + fileText]]) {
      const shown = opsDetailBody(text, sentence);
      assert.equal(shown.length, 300, code + ': ' + what + ' is clipped');
      assert.ok(shown.endsWith('...') && !shown.includes('secret'), code + ': ' + what);
      assert.equal(opsDetailBody(text), shown, code + ': without a sentence the same clip');
    }
  }
  assert.ok(longer >= 1, 'at least one line-refusal sentence is longer than the clip (the case the exception exists for)');
});

// Re-check N1 (MR-352): INTERNAL_INVARIANT is a bug in IronTrellis, not damage: the gateway's snapshot, verify and inspect say so
// and give the bug-report step, never "damaged" or restore advice.
test('INTERNAL_INVARIANT on snapshot, verify and inspect: a bug report, not damage', async () => {
  const {EngineError} = await import('../../core/src/errors.ts');
  const {INTERNAL_INVARIANT_STEP} = await import('../../core/src/history-reader-text.ts');
  const error = new EngineError('INVALID_HISTORY', 'relay event type check failed', {reason: 'INTERNAL_INVARIANT'});
  for (const op of ['snapshot', 'verify', 'inspect']) {
    const d = publicRefusalDiagnostic(error, op);
    assert.equal(d.reason, 'INVALID_HISTORY', op);
    assert.equal(d.errorReason, 'INTERNAL_INVARIANT', op);
    assert.match(d.detail, /this is a bug in IronTrellis, not damage to the history/, op);
    assert.doesNotMatch(d.detail, /damaged/, op);
    assert.equal(d.nextStep, INTERNAL_INVARIANT_STEP, op);
    assert.ok(!d.detail.includes('relay event type check failed'), op + ": Core's message does not leave");
  }
});

test('a rejected history is verified on another computer before a backup is put in its place; other damage keeps its step', async () => {
  const {EngineError} = await import('../../core/src/errors.ts');
  const step = /^Stop writers\. Keep the original and its side files\. Verify a private copy on another trusted computer with the same release\. .* before restoring or restarting\. .* ask the maintainers\.$/;
  const rejected = new EngineError('INVALID_HISTORY', 'history rejected at position 0: EVENT_DATA_INVALID (x)', {position: 0, reason: 'HISTORY_REJECTED', code: 'EVENT_DATA_INVALID'});
  for (const op of ['snapshot', 'inspect']) {
    assert.match(publicRefusalDiagnostic(rejected, op).nextStep, step, op);
    assert.doesNotMatch(publicRefusalDiagnostic(rejected, op).detail, /damaged/, op);
    assert.match(completeRefusal(rejected, {operation: op}).nextStep, step, op);
  }
  const torn = new EngineError('INVALID_HISTORY', 'history file has an incomplete record', {reason: 'INCOMPLETE_RECORD'});
  for (const next of [publicRefusalDiagnostic(torn, 'inspect').nextStep, completeRefusal(torn, {operation: 'inspect'}).nextStep]) assert.match(next, /^Stop writers and keep/);
});
