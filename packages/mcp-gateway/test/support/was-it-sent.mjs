// Was this job already sent? Every set of facts about one exactly-once job, and what run, status, reconcile-fenced and the relay list
// answer today. The expected answers are in ../vectors/was-it-sent.txt; the rows are in
// was-it-sent-rows.mjs, one test file for each host.
// The product itself makes all facts: the history is kept at several moments of a real sending, and the files of that sending are put
// beside it or left out. A history or a file that is put back or missing stands for a crash, an older copy of the folder, a clean-up tool,
// or a hand.
import "../../../../scripts/test-runner-only.mjs";
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { ownerStepsOf } from '../../dist/maybe-sent.js';
import { reconcileFencedAdmission, relayQueue } from '../../dist/operations.js';
import { setH2AwaitHook } from '../../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './relay-storage-fixture.mjs';

const JOB = 'create_incident_ticket', PERMIT_MS = 15 * 60 * 1000;
export const TABLE = new URL('../vectors/was-it-sent.txt', import.meta.url);

// ---------------------------------------------------------------- the sets of facts

/** The hosts, as options of the gateway. */
export const HOSTS = { 'no live anchoring': { anchoring: undefined }, 'live anchoring': {}, 'live anchoring and relay': { relay: {} } };
/** The relay's entry for this job in the history. It stays there when the relay is turned off. */
export const ENTRIES = ['none', 'PENDING', 'ANCHORED'];
const yesNo = [false, true];
/** Each set of facts, for one host and one entry. The history shows evidence and an entry only for a job that it shows as admitted. */
export const factsFor = entry => yesNo.flatMap(admitted => (admitted ? yesNo : [false]).flatMap(evidence => yesNo.flatMap(attempt => yesNo.flatMap(reply => yesNo.flatMap(barrier =>
  ['-', 'unused', 'used'].flatMap(permit => [true, false].map(request => ({ admitted, evidence, attempt, reply, barrier, permit, request }))))))))
  .filter(facts => facts.admitted || entry === 'none');
export const keyOf = facts => [facts.admitted ? 'admitted' : '-', facts.evidence ? 'evidence' : '-', facts.attempt ? 'attempt' : '-', facts.reply ? 'reply' : '-',
  facts.barrier ? 'barrier' : '-', facts.permit, facts.request ? 'request' : '-'].map((word, i) => word.padEnd([8, 8, 7, 5, 7, 6, 7][i])).join(' ');
export const sectionOf = (host, entry) => host + '; relay entry: ' + entry;
export const sameProcessOf = (host, entry) => sectionOf(host, entry) + '; asked by the process that sent the job';

// ---------------------------------------------------------------- the answers as text

const letters = a => (a.dispatchPerformed === false ? 'n' : '') + (a.mayHaveCommitted === true ? 'm' : '') + (a.externalOutcome === 'NOT_PROVEN' ? 'x' : '');
const answer = a => [a.status + (a.reason === undefined || a.reason === a.status ? '' : '/' + a.reason), letters(a)].filter(Boolean).join(' ');
const refused = error => 'refused ' + error.code + (typeof error.detail?.reason === 'string' ? '/' + error.detail.reason : '') + (ownerStepsOf(error)?.command?.endsWith('--allow-possible-second-send') ? ', names the permit' : '');
const permit = a => answer(a) + (a.notice?.includes("A gateway that anchors won't use this permit") ? ', not with anchoring' : '');
const listed = row => row === undefined ? '-' : row.status + '/' + row.reasonCode + ' attempt:' + ({ true: 'yes', false: 'no' }[row.attemptPresent] ?? '?') +
  (row.reason.includes('no record that it was sent') ? ', no record' : row.reason.includes('may already have been sent') ? ', may be sent' : '');
const COLUMNS = ['status', 'list', 'fenced', 'permitted', 'run'], WIDTHS = [42, 57, 73, 54, 42];
/** One line. The widths are fixed, so a changed answer changes no other line. */
export const lineOf = (key, answers, marks) => [key, ...COLUMNS.map((name, i) => answers[name].padEnd(WIDTHS[i])), ...(marks === '' ? [] : [marks])].join(' | ').trimEnd();
export function parseLine(line) {
  const parts = line.split(' | ').map(part => part.trimEnd()); assert.ok(parts.length === 6 || parts.length === 7, 'a line has the facts, five answers and marks: ' + line);
  return { key: line.slice(0, line.indexOf(' | ')), answers: Object.fromEntries(COLUMNS.map((name, i) => [name, parts[i + 1]])), marks: parts[6] ?? '' };
}
export function readTable(text = readFileSync(TABLE, 'utf8')) {
  const sections = new Map(); let lines;
  for (const line of text.split('\n')) {
    if (line === '' || line.startsWith('#')) continue;
    if (line.startsWith('== ')) { assert.equal(sections.has(line.slice(3)), false, 'a section stands there once: ' + line); sections.set(line.slice(3), lines = []); } else lines.push(line);
  }
  return sections;
}

// ---------------------------------------------------------------- the marks

/** What an answer says about the call: NOT sent, SENT, or that it MAY have been. A run that sends without the owner's permit acts as if it was not sent. */
function says({ key, answers }) {
  const gateway = text => /^(NOT_|DELAYED)/.test(text) ? 'NOT' : /^(RESPONSE_RETAINED|RECONCILIATION_ONLY$|RECONCILIATION_ONLY x|RECONCILIATION_ONLY\/RECORDED_EVIDENCE)/.test(text) ? 'SENT' : 'MAY';
  const sends = / 1 call$/.test(answers.run);
  return { status: gateway(answers.status), sends, run: sends ? (/ unused /.test(key) ? 'PERMITTED' : 'NOT') : gateway(answers.run),
    fenced: /DISPATCH_STARTED|OUTCOME_UNKNOWN/.test(answers.fenced) ? 'MAY' : '-', list: answers.list === '-' ? '-' : /no record$/.test(answers.list) ? 'NOT' : 'MAY' };
}
export const claimsUnsent = line => { const s = says(line); return s.status === 'NOT' || s.run === 'NOT' || s.sends; };
/** The process that sent the job is asked again where neither the history nor an attempt, a reply or a used permit shows the sending: only its own memory does. */
export const onlyRemembered = key => !/ (evidence|attempt|reply|used) /.test(key);
/** With live anchoring the request is kept before the admission is signed, so here files are lost, perhaps those of a sending too. */
export const requestLost = (section, key) => section.startsWith('live anchoring') && key.startsWith('admitted ') && !key.endsWith(' request');
/** The answers of a line that became milder: one that did not say "not sent", send or give a permit now does. */
export function milder(before, now) {
  const mild = (name, text) => name === 'list' ? /no record$/.test(text) : /^(NOT_|DELAYED|RECOVERY_PERMIT_(ISSUED|RENEWED))|, \d+ calls?$/.test(text);
  return COLUMNS.filter(name => before[name] !== '-' && !mild(name, before[name]) && mild(name, now[name])).map(name => name + ': ' + before[name] + ' -> ' + now[name]);
}
/** The marks of a line follow from its facts and its answers; the legend is in the file. */
export function marksOf(line) {
  const { answers } = line, s = says(line), marks = [];
  const doubt = [s.status, s.run, s.fenced].some(one => one === 'MAY' || one === 'SENT'), reason = text => text.replace(/ [nmx]+$/, '');
  if ((s.status === 'NOT' || s.run === 'NOT') && doubt) marks.push('N');
  if (s.list === 'NOT' && doubt) marks.push('L');
  if (s.status === 'SENT' && s.run === 'MAY' || s.status === 'MAY' && s.run === 'SENT') marks.push('U');
  if (s.status === 'MAY' && s.run === 'MAY' && reason(answers.status) !== reason(answers.run)) marks.push('R');
  return marks.join(' ');
}

// ---------------------------------------------------------------- the job, and the questions

let copies = 0;
/** Another copy of the gateway's module stands for a newly started process: it doesn't know what another copy sent. */
const newProcess = async () => (await import('../../dist/gateway.js?process=' + ++copies)).createGateway;

export async function oneJob(t, label) {
  const f = await relayStorageFixture(t, { label, expectedStickyRollbackClose: true }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: label });
  const storage = f.config.storage, folder = dirname(f.local.historyFile), base = basename(f.local.historyFile), id = f.operationId, stem = id.slice(id.indexOf(':') + 1);

  // The history with its side files, and the folder of the attempts.
  const historyFiles = () => readdirSync(folder, { withFileTypes: true }).filter(e => e.isFile() && e.name.startsWith(base) && !e.name.includes('lock')).map(e => e.name);
  const keep = () => new Map(historyFiles().map(name => [name, readFileSync(join(folder, name))]));
  const putBack = kept => {
    for (const name of historyFiles()) if (!kept.has(name)) rmSync(join(folder, name));
    for (const [name, bytes] of kept) writeFileSync(join(folder, name), bytes, { mode: 0o600 });
  };
  const always = new Set(readdirSync(storage)), barrier = join('barriers', stem, 'barrier-0.json');
  const names = { attempt: stem + '.attempt.json', reply: stem + '.report.json', unused: stem + '.recovery-permit.json', used: stem + '.recovery-used.json' };
  const clear = () => { for (const name of readdirSync(storage)) if (!always.has(name)) rmSync(join(storage, name), { recursive: true }); };
  const read = name => readFileSync(join(storage, name), 'utf8'), put = (name, text) => writeFileSync(join(storage, name), text, { mode: 0o600 });

  const open = (createGateway, host) => createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner, anchoring: f.anchoring, ...HOSTS[host] });
  const once = async (createGateway, host) => { const g = await open(createGateway, host); try { return await g.run(JOB, relayTitle); } finally { await g.close(); } };
  const command = options => reconcileFencedAdmission({ configFile: f.configFile, operationId: id, ...options });

  // Before the admission; admitted, waiting for its report; the same with the relay's entry.
  const before = keep(); assert.equal((await once(await newProcess(), 'live anchoring')).reason, 'DELAYED');
  const admitted = keep(), request = readdirSync(storage).find(name => name.startsWith(stem + '.request-')), requestText = read(request);
  assert.equal((await once(await newProcess(), 'live anchoring and relay')).reason, 'DELAYED');
  const waiting = keep();
  putBack(admitted); f.persist(); // The report covers the admission, so it counts in every history that shows the job as admitted.
  /** A real sending: the history right before the call and after its reply was recorded, and the files. */
  const send = async (from, host) => {
    putBack(from); clear(); put(request, requestText); const sender = await newProcess(), sentAfter = Date.now(); let started, sent;
    setH2AwaitHook(name => { if (name === 'DISPATCH_START') started = keep(); }); try { sent = await once(sender, host); } finally { setH2AwaitHook(undefined); }
    assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent)); assert.notEqual(started, undefined);
    return { sender, sentAfter, admitted: started, evidence: keep(), files: { attempt: read(names.attempt), reply: read(names.reply), barrier: read(barrier) } };
  };
  const direct = await send(admitted, 'live anchoring'), relayed = await send(waiting, 'live anchoring and relay');
  // Sent without the relay; the files were away when the relay wrote its entry, and came back; the next run recorded the reply.
  putBack(waiting); clear(); put(request, requestText); put(names.attempt, direct.files.attempt); put(names.reply, direct.files.reply);
  assert.equal((await once(await newProcess(), 'live anchoring and relay')).status, 'RECONCILIATION_ONLY');
  const jobs = { none: direct, PENDING: { ...direct, admitted: waiting, evidence: keep() }, ANCHORED: relayed };
  for (const [entry, job] of Object.entries(jobs)) {
    // The owner's permit for one more send, as the command writes it.
    putBack(job.admitted); clear(); assert.equal((await command({ allowPossibleSecondSend: true })).status, 'RECOVERY_PERMIT_ISSUED'); job.permit = JSON.parse(read(names.unused));
    for (const evidence of yesNo) {
      putBack(evidence ? job.evidence : job.admitted); const state = f.state(); job[evidence ? 'evidenceHead' : 'admittedHead'] = state.head;
      assert.deepEqual([state.intentAdmissions.has(id), state.intentConsumptions.has(id), state.relays.get(id)?.status ?? 'none'], [true, evidence, entry], 'the history shows what it should');
    }
  }
  putBack(before); assert.equal(f.state().events.some(e => e.data?.intentId === id), false, 'before the admission the history says nothing about the job');

  /** Puts exactly these facts there. The permit fits the history and is not expired; for the process that sent the job it is from before the sending. */
  const make = (facts, entry, sameProcess) => {
    const job = jobs[entry]; putBack(!facts.admitted ? before : facts.evidence ? job.evidence : job.admitted); clear();
    if (facts.request) put(request, requestText);
    if (facts.attempt) put(names.attempt, job.files.attempt);
    if (facts.reply) put(names.reply, job.files.reply);
    if (facts.barrier) { mkdirSync(dirname(join(storage, barrier)), { recursive: true, mode: 0o700 }); put(barrier, job.files.barrier); }
    if (facts.permit !== '-') put(names[facts.permit], JSON.stringify({ ...job.permit, approvedHead: facts.evidence ? job.evidenceHead : job.admittedHead, expiresAt: (sameProcess ? job.sentAfter : Date.now()) + PERMIT_MS }));
  };
  /** What each command answers. Those that may write are asked last, each with the facts put there again. */
  async function ask(facts, host, entry, sameProcess) {
    const start = sameProcess ? jobs[entry].sender : await newProcess(); make(facts, entry, sameProcess);
    const history = f.historyBytes(), unchanged = () => assert.ok(f.historyBytes().equals(history), 'only a run may write into the history here');
    const g = await open(start, host); let status, own; try { status = answer(g.status(JOB)); own = g.relayQueue(); } finally { await g.close(); }
    const queue = await relayQueue({ configFile: f.configFile }), [list, ownList] = [queue, own].map(q => { assert.equal(q.health, 'OK'); return listed(q.rows.find(row => row.intentId === id)); });
    if (!sameProcess) assert.equal(ownList, list, 'the command and a gateway that sent nothing show the same list');
    const fenced = async options => { try { return permit(await command(options)); } catch (error) { return refused(error); } };
    const asked = await fenced({}); unchanged();
    make(facts, entry, sameProcess); const permitted = await fenced({ allowPossibleSecondSend: true }); unchanged();
    make(facts, entry, sameProcess); const calls = f.countCalls(), run = answer(await once(start, host)), sent = f.countCalls() - calls;
    assert.equal(f.state().admissionLapses.has(id), false, 'nothing signs that the job was not sent');
    return { status, list: ownList, fenced: asked, permitted, run: run + (sent === 0 ? '' : ', ' + sent + ' call' + (sent === 1 ? '' : 's')) };
  }
  return {
    /** Today's lines of one section, for these sets of facts. */
    async lines(host, entry, sameProcess, wanted = () => true) {
      const lines = [];
      for (const facts of factsFor(entry)) { const key = keyOf(facts); if (!wanted(key)) continue;
        const answers = await ask(facts, host, entry, sameProcess); lines.push(lineOf(key, answers, marksOf({ key, answers }))); }
      return lines;
    },
  };
}
