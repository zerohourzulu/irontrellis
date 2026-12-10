// f24 (SPEC-F24-06 section 4): the stand-in child of the injected tests, installed through #test-seams (never a public option).
// It answers each helper mode as the spec's R7 table says the real one would: approval mode writes a note of facts and records,
// check and publish return the statuses a test lists (one per call, the last repeating), and publish renames when asked.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// On Windows Node cannot rename over the open history (X1): the stand-in replaces it as the real helper does, by running the
// helper text in publish mode with its own gate removed (its exit status is then the stand-in's to choose).
let platform;
const replace = (values) => {
  if (process.platform !== 'win32') { fs.renameSync(values.IRX_ARMED, values.IRX_HIST); return; }
  platform ??= globalThis.__f24Platform;
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'f24s-'));
  try {
    const r = platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT.replace('if($g -eq 0){ Q 28 0 }', 'if($g -eq 0){ $g=1 }'), {...values, IRX_MODE: 'publish'}, temp);
    if (r.status !== 0) throw new Error('the stand-in could not replace the history: ' + JSON.stringify(r));
  } finally { fs.rmSync(temp, {recursive: true, force: true}); }
};
// MR-301 (3): on Windows the stand-in's approval note carries the REAL id lines of the history, read by the real helper's own
// approval-mode id check (the B2 check, SPEC-F26B-03): the product parses them exactly as from a real read, notes the verdict
// and passes IRX_VOL64 to the publication; nothing about the id check is bypassed.
export const realIdLines = (values) => {
  if (process.platform !== 'win32') return '';
  platform ??= globalThis.__f24Platform;
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'f24i-'));
  try {
    const out = path.join(temp, 'note.txt'), fd = fs.openSync(out, 'w');
    let r;
    try { r = platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT, {IRX_MODE: 'approval', IRX_SCOPE: values.IRX_SCOPE, IRX_SCOPE_OPEN: values.IRX_SCOPE_OPEN ?? values.IRX_SCOPE, IRX_HELPER_SHA: values.IRX_HELPER_SHA}, temp, {stdoutFd: fd}); }
    finally { fs.closeSync(fd); }
    if (r.status !== 0) throw new Error('the stand-in could not read the real id facts: ' + JSON.stringify(r));
    return fs.readFileSync(out, 'utf8').split(/\r?\n/).filter((l) => l.startsWith('id ')).map((l) => l + '\n').join('');
  } finally { fs.rmSync(temp, {recursive: true, force: true}); }
};
/** The real helper's record-create (MR-302 (2): the product's CREATE_NEW with the reparse flag, not a Node imitation). */
const realRecordCreate = (values, noteFd) => {
  platform ??= globalThis.__f24Platform;
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'f24r-'));
  // MR-339 (B): the product's note descriptor goes to the real helper, so its 'made' lines (the created file's identity) reach the product.
  try { return platform.runWindowsHelper(platform.WINDOWS_ROTATION_HELPER_TEXT, {IRX_MODE: 'record-create', IRX_RECORD: values.IRX_RECORD}, temp, noteFd === undefined ? undefined : {stdoutFd: noteFd}); }
  finally { fs.rmSync(temp, {recursive: true, force: true}); }
};
/** MR-388: the real helper text in request mode with only Windows' request call (Process.Start, runas) replaced by a long wait, so
 * Windows' prompt stays "pending" until the helper's OWN limit (the product's IRX_REQ_LIMIT_MS) ends it; the product's backstop
 * (timeoutMs) is given to the real spawn. Off Windows: what the helper then does (remove the argument file, end 29/1460), given directly. */
const ASK_CALL = '$b.p=[Diagnostics.Process]::Start($psi)';
// UNFINISHED(U-0019): on the Mac this stand-in supplies 1460 itself; nothing yet proves the native worker waited, removed an existing
// argument file or obeyed the step's last registry check.
const pendingRequest = (values, noteFd, timeoutMs) => {
  platform ??= globalThis.__f24Platform;
  if (process.platform !== 'win32') { if (values.IRX_ARG_FILE !== undefined) fs.rmSync(values.IRX_ARG_FILE, {force: true}); return {status: 2901460, signal: null}; }
  const text = platform.WINDOWS_ROTATION_HELPER_TEXT;
  if (text.split(ASK_CALL).length !== 2) throw new Error('the helper text does not hold exactly one request call: ' + ASK_CALL);
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'f24q-'));
  try {
    const r = platform.runWindowsHelper(text.replace(ASK_CALL, () => '[Threading.Thread]::Sleep(600000)'), {IRX_MODE: 'request', IRX_STEP: values.IRX_STEP, IRX_STEP_ARG: values.IRX_STEP_ARG, IRX_ARG_FILE: values.IRX_ARG_FILE, IRX_REQ_LIMIT_MS: values.IRX_REQ_LIMIT_MS}, temp, {...(noteFd === undefined ? {} : {stdoutFd: noteFd}), ...(timeoutMs === undefined ? {} : {timeoutMs})});
    return {status: r.status, signal: r.signal ?? null, ...(r.error === undefined ? {} : {error: r.error})};
  } finally { fs.rmSync(temp, {recursive: true, force: true}); }
};
/** MR-388: the record a late Yes's elevated step writes from the request's argument (hex of key=value lines), with its request id. */
const grantFrom = (argHex, method) => {
  const fields = Object.fromEntries(Buffer.from(argHex, 'hex').toString('utf8').split('\n').filter(Boolean).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
  return {records: [{kind: fields.kind, at: String(Date.now()), id: 'c'.repeat(32), method: method ?? 'consent', vol64: fields.vol64 ?? '', dir: fields.dir ?? '', ...(fields.request === undefined ? {} : {request: fields.request}), ...(fields.kind === 'once' ? {vol: fields.vol, fid: fields.fid, expires: String(Date.now() + 7 * 86400000)} : {})}]};
};
const aside = (values) => { const name = values.IRX_SCOPE; const other = name + '.third'; fs.writeFileSync(other, 'third\n');
  if (process.platform === 'win32') { fs.renameSync(name, name + '.aside'); fs.renameSync(other, name); } else fs.renameSync(other, values.IRX_HIST); };

const hex = (s) => Buffer.from(String(s), 'utf8').toString('hex');
export const SID = 'S-1-5-21-111-222-333-1001', OTHER_SID = 'S-1-5-21-111-222-333-1002', MACHINE = '11111111-2222-3333-4444-555555555555', COMPUTER = 'F24HOST';
/** One approval record as the approval step writes it (A5). */
export const record = (values, extra = {}) => ({version: '1', id: 'a'.repeat(32), kind: 'always', account: SID, accountName: 'F24HOST\\op', path: values.IRX_SCOPE,
  machine: MACHINE, computer: COMPUTER, helper: values.IRX_HELPER_SHA, approver: 'F24HOST\\admin', approverSid: 'S-1-5-32-544', method: 'already elevated', at: '1', itVersion: 'test', audit: 'unknown', auditAt: '0',
  // MR-308 (audit M4, M6): bound to the history's folder: the full volume serial the id lines report, and the folder's id.
  vol64: '$VOL64', dir: '$DIR', ...extra});
/** MR-339 (B): the record files' lines of an approval note, with identity facts as the real helper's Own() reports them. */
export function recordFileFacts(dir, given) {
  platform ??= globalThis.__f24Platform;
  const named = new Map(given.map((f) => [String(f.name).toLowerCase(), f]));
  let names = [];
  try { names = fs.readdirSync(dir).filter((n) => n.toLowerCase().endsWith('.jsonl')); } catch { /* no folder yet */ }
  const out = [];
  for (const n of names) {
    const g = named.get(n.toLowerCase()); named.delete(n.toLowerCase());
    let s; try { s = fs.lstatSync(path.join(dir, n), {bigint: true}); } catch { continue; }
    const parts = String(g?.owner ?? '').split('|');
    // A test that gives the identity facts itself (a planted or swapped file) keeps them as given.
    if (parts.length >= 4) { out.push(g); continue; }
    const exact = platform?.windowsInoExact === undefined || platform.windowsInoExact(s.dev, s.ino);
    out.push({name: n, owner: [parts[0] || SID, parts[1] || 'F24HOST\\op', s.isSymbolicLink() ? '1' : parts[2] || '0', s.dev.toString(), s.ino.toString(), exact ? '0' : '3'].join('|')});
  }
  return [...out, ...named.values()];
}
/** An approval-mode note: tag hex(key) hex(value) per line. */
export function note(facts) {
  const lines = [];
  for (const [k, v] of Object.entries({sid: SID, name: 'F24HOST\\op', session: 1, interactive: 'True', connect: 0, machine: MACHINE, computer: COMPUTER, now: Date.now(), programdata: '', ...facts.me})) lines.push('me ' + hex(k) + ' ' + hex(v));
  lines.push('store ' + hex('state') + ' ' + hex(facts.store ?? 'trusted'), 'store ' + hex('key') + ' ' + hex(facts.storeKey ?? ''));
  (facts.records ?? []).forEach((r, i) => { for (const [k, v] of Object.entries(r)) lines.push('r' + i + ' ' + hex(k) + ' ' + hex(v)); });
  for (const f of facts.folders ?? []) lines.push('folder ' + hex(f.path) + ' ' + hex(f.owner));
  for (const f of facts.files ?? []) lines.push('file ' + hex(f.name) + ' ' + hex(f.owner));
  if (facts.unlisted) lines.push('list ' + hex('unlisted') + ' ' + hex('1'));
  // B2 (SPEC-F26B-03): the helper's id check on its held handle of the history ({check, vol64, tagged, vol, ino}).
  if (facts.id !== undefined && facts.id !== 'real') for (const [k, v] of Object.entries(facts.id)) lines.push('id ' + hex(k) + ' ' + hex(v));
  return lines.join('\n') + '\n';
}
const next = (spec, key, fallback) => { const v = spec[key]; if (Array.isArray(v)) return v.length > 1 ? v.shift() : v[0] ?? fallback; return v ?? fallback; };
const status = (s) => typeof s === 'object' && s !== null ? {status: null, signal: null, ...s} : {status: s, signal: null};
/** The runner seam: spec.approval (a function of the values giving the note's facts, or 'valid', 'none', 'untrusted', 'class20'),
 * spec.check and spec.publish (statuses; publish 'rename' renames the armed copy over the history; {status, rename, third,
 * elsewhere} for the outcome tests), spec.request and spec.step (statuses), spec.onPublish (a callback). */
export function standIn(spec = {}, log = [], opts = {}) {
  return (mode, values, noteFd, timeoutMs) => {
    log.push({mode, values: {...values}, ...(timeoutMs === undefined ? {} : {timeoutMs})});
    if (mode === 'approval') {
      // MR-388: a late Yes: the elevated step of an abandoned request runs before the NEXT read of the store (a later preparation;
      // an older product re-read right after the request). It acts only while the request's argument file is there (an older
      // product named no file: its real file was always still there at that read, so the step acts).
      if (spec.lateArm !== undefined && spec.lateArm.skipReads > 0) spec.lateArm.skipReads -= 1;
      else if (spec.lateArm !== undefined) {
        // pastChecks: a step that had already passed its argument-file checks before the request ended writes its grant anyway.
        const {argFile, argHex, pastChecks} = spec.lateArm; spec.lateArm = undefined;
        if (pastChecks || argFile === undefined || fs.existsSync(argFile)) { spec.granted = grantFrom(argHex); spec.lateGranted = true; } else spec.lateGranted = false;
      }
      const a = spec.granted ?? next(spec, 'approval', 'valid');
      if (a === 'class20') return status(2000000);
      if (a !== null && typeof a === 'object' && a.exitStatus !== undefined) return status(a.exitStatus);
      // The id lines first: the facts' own, else the real helper's read (Windows), else an exact default (MR-308 M4/M6: an
      // approval is bound to the full volume serial these lines report).
      const raw0 = typeof a === 'function' ? a(values) : a === 'none' ? {} : a === 'untrusted' ? {store: 'untrusted', storeKey: 'SOFTWARE\\IronTrellis'} : a === 'valid' ? {records: [{}]} : a;
      // Known issue 128 (partial narrowing): spec.ids, the helper's id facts for each approval read in turn (the last repeats), over
      // whatever the read's facts say: a later read of the same history can report another id form.
      const raw = spec.ids === undefined ? raw0 : {...raw0, id: next(spec, 'ids', undefined)};
      const idText = raw.id !== undefined && raw.id !== 'real' ? '' : process.platform === 'win32' ? realIdLines(values)
        // Only the id lines of the default note (its me and store lines would override the facts' own: a session, a time, an untrusted store).
        : note({id: {check: '0', vol64: '1', tagged: '0', vol: '0', ino: '0'}}).split('\n').filter((l) => l.startsWith('id ')).map((l) => l + '\n').join('');
      const unh = (h) => Buffer.from(h ?? '', 'hex').toString('utf8');
      const idVol64 = raw.id !== undefined && raw.id !== 'real' ? String(raw.id.vol64 ?? '') : (idText.split('\n').map((l) => l.split(' ')).find(([t, k]) => t === 'id' && unh(k) === 'vol64')?.[2] ?? '');
      const vol64 = raw.id !== undefined && raw.id !== 'real' ? idVol64 : unh(idVol64);
      let dirId = ''; try { dirId = fs.statSync(path.dirname(values.IRX_SCOPE), {bigint: true}).ino.toString(); } catch { /* no folder: the record stays unbound */ }
      // '$NOW' is the time the stand-in answers (MR-308 M2: a revoke placed after the rotation's seal).
      const fill = (v) => typeof v === 'string' ? v.replaceAll('$SCOPE', values.IRX_SCOPE).replaceAll('$SHA', values.IRX_HELPER_SHA).replaceAll('$NOW', String(Date.now())).replaceAll('$VOL64', vol64).replaceAll('$DIR', dirId) : v;
      let facts = typeof a === 'function' || a === 'none' || a === 'untrusted' ? raw
        : {...raw, records: (raw.records ?? []).map((r) => Object.fromEntries(Object.entries({...record(values), ...r}).map(([k, v]) => [k, fill(v)])))};
      // MR-339 (B): each record file with its identity, as the real helper reports it ("sid|name|reparse|vol|ino|check", read on one
      // handle): here Node's dev and ino (on NTFS the volume serial and file index the helper reads) and check 0 when the id is exact.
      // Files the facts name keep their owner; the others in the record folder are this stand-in account's own.
      if (opts.recordsDir !== undefined && facts !== null && typeof facts === 'object') facts = {...facts, files: recordFileFacts(opts.recordsDir, facts.files ?? [])};
      // MR-351 row 23: padTo (bytes) fills the note to exactly that size with one line the parser skips (a tag without a key).
      if (noteFd !== undefined) { const text = note(facts) + idText, pad = typeof raw?.padTo === 'number' ? raw.padTo - Buffer.byteLength(text) : 0; fs.writeSync(noteFd, pad > 0 ? text + 'z'.repeat(pad) : text); }
      return status(0);
    }
    if (mode === 'check') return status(next(spec, 'check', 0));
    if (mode === 'request') {
      const s = next(spec, 'request', 0);
      // MR-388: {pending: true} holds Windows' prompt past the helper's own limit (pendingRequest); {late: true} is our backstop's
      // kill while Windows still waits, after which the elevated step of a late Yes runs at the next approval read.
      if (s !== null && typeof s === 'object' && s.pending === true) return pendingRequest(values, noteFd, timeoutMs);
      if (s !== null && typeof s === 'object' && s.late === true) { spec.lateArm = {argFile: values.IRX_ARG_FILE, argHex: values.IRX_STEP_ARG, pastChecks: s.pastChecks === true, skipReads: s.skipReads ?? 0}; return s.status !== undefined ? {status: s.status, signal: null} : {status: null, signal: 'SIGTERM'}; }
      // MR-388 (Astra H1): the step of a Yes at the boundary has written its grant BEFORE the parent's re-read, and the helper still
      // ended with its own limit (1460). (Astra H3): a concurrent approval (another request id, or none) appears while Windows declines.
      if (s !== null && typeof s === 'object' && s.boundary === true) { spec.granted = grantFrom(values.IRX_STEP_ARG); return {status: 2901460, signal: null}; }
      if (s !== null && typeof s === 'object' && s.concurrent !== undefined) { const g = grantFrom(values.IRX_STEP_ARG); g.records[0].request = s.concurrent === 'none' ? undefined : s.concurrent; if (s.concurrent === 'none') delete g.records[0].request; spec.granted = g; return {status: s.status ?? 2901223, signal: null}; }
      if (spec.grantOnRequest !== undefined) {
        const fields = Object.fromEntries(Buffer.from(values.IRX_STEP_ARG, 'hex').toString('utf8').split('\n').filter(Boolean).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
        // MR-308 (audit M4, M6): the granted record carries the binding the step argument gave (none given: an unbound record).
        spec.granted = {records: [{kind: fields.kind, at: String(Date.now()), id: 'b'.repeat(32), method: spec.grantMethod ?? 'consent', vol64: fields.vol64 ?? '', dir: fields.dir ?? '', ...(fields.request === undefined ? {} : {request: fields.request}), ...(fields.kind === 'once' ? {vol: fields.vol, fid: fields.fid, expires: String(Date.now() + 7 * 86400000)} : {})}]};
      }
      return status(s);
    }
    if (mode === 'approval-step') return status(next(spec, 'step', 0));
    // MR-230 N5: the helper's CREATE_NEW with the reparse flag (here: an exclusive, no-follow create).
    if (mode === 'record-create') {
      spec.onRecordCreate?.(values);
      if (process.platform === 'win32') { const r = realRecordCreate(values, noteFd); return {status: r.status, signal: r.signal ?? null}; }
      try { fs.closeSync(fs.openSync(values.IRX_RECORD, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW ?? 0), 0o644)); return status(0); }
      catch (e) { return status(2400000 + (e.code === 'EEXIST' ? 80 : 5)); }
    }
    if (mode === 'publish') {
      const p = next(spec, 'publish', 'rename');
      spec.onPublish?.(values);
      if (p === 'rename') { replace(values); return status(0); }
      if (typeof p === 'object' && p !== null && p.error !== undefined) return {status: null, signal: null, error: p.error};
      if (typeof p === 'object' && p !== null && p.signal !== undefined) return {status: null, signal: p.signal};
      if (typeof p === 'object' && p !== null) {
        if (p.rename) replace(values);
        if (p.third) aside(values);
        if (p.elsewhere) fs.renameSync(values.IRX_ARMED, path.join(path.dirname(values.IRX_SCOPE), 'elsewhere.jsonl'));
        if (p.sleepMs) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, p.sleepMs);
        return status(p.status ?? 0);
      }
      return status(p);
    }
    return status(2400000);
  };
}
